from __future__ import annotations

import copy
from datetime import datetime, timezone
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.error import URLError
from urllib.parse import parse_qs, urlsplit

from machine_bridge.analyst import Analyst
from machine_bridge.backup import backup_tenant, restore_tenant
from machine_bridge.core import analytics_path, ingest_snapshot, private_directory
from machine_bridge.demo import synthetic_snapshot
from machine_bridge.doctor import run_doctor
from machine_bridge.errors import BridgeError
from machine_bridge.money_spine import ingest_spine, reconcile_won_vs_paid, spine_path
from machine_bridge.private_files import write_private_json
from machine_bridge.runtime import initialize_runtime, run_once, runtime_status
from machine_bridge.share import publish_share, verify_analytics
from machine_bridge.yclients import (
    ACCEPT_HEADER,
    BINDING_FILE,
    CREDENTIALS_FILE,
    DEFAULT_API_BASE,
    MAX_BODY,
    PAGE_COUNT,
    SOURCE,
    YClientsClient,
    bind_yclients,
    extract_yclients_spine,
    load_yclients_settings,
    publish_snapshot,
    sync_yclients,
)

BRANCH_A = 104501
BRANCH_B = 104502
PARTNER_TOKEN = "yc_partner_secret_token_998877"
USER_TOKEN = "yc_user_secret_token_112233"
SECRET = "SYNTHETIC_PII_CLIENT_SMIRNOVA_79998887766"
SNAPSHOT_AT = "2026-11-20T12:00:00Z"


def make_record(
    rec_id: int,
    *,
    company_id: int = BRANCH_A,
    attendance: int = 1,
    services=None,
    create_date: str = "2026-11-01T10:00:00+03:00",
    last_change_date: str | None = "2026-11-05T18:05:00+03:00",
    visit_date: str = "2026-11-05 17:00:00",
    paid_full: int = 0,
    paid_amount=None,
    deleted: bool = False,
) -> dict:
    if services is None:
        services = [
            {"id": 11, "title": f"Haircut {SECRET}", "cost": 2500.00, "first_cost": 3000.00},
            {"id": 12, "title": f"Styling {SECRET}", "first_cost": 1200.50},
        ]
    rec: dict = {
        "id": rec_id,
        "company_id": company_id,
        "deleted": deleted,
        "attendance": attendance,
        "services": services,
        "create_date": create_date,
        "date": visit_date,
        "paid_full": paid_full,
        "comment": f"Client allergy note {SECRET}",
        "client": {
            "id": 701,
            "name": SECRET,
            "phone": f"+7999{rec_id:07d}_{SECRET}",
            "email": f"{SECRET}@client.example",
        },
        "staff": {"id": 301, "name": f"Master {SECRET}", "specialization": SECRET},
        "custom_fields": [{"code": "note", "value": SECRET}],
    }
    if last_change_date is not None:
        rec["last_change_date"] = last_change_date
    if paid_amount is not None:
        rec["paid_amount"] = paid_amount
    return rec


BRANCH_RECORDS = {
    BRANCH_A: [
        # Arrived (won) + paid_full == 1 (budget = 2500.00 + 1200.50 = 3700.50)
        make_record(
            5001,
            company_id=BRANCH_A,
            attendance=1,
            paid_full=1,
            create_date="2026-11-01T10:00:00+03:00",
            visit_date="2026-11-05 17:00:00",
            last_change_date="2026-11-05T18:05:00+03:00",
        ),
        # Confirmed (open) + online prepayment (paid_amount = 1000.00) for future visit 2026-11-28!
        make_record(
            5002,
            company_id=BRANCH_A,
            attendance=2,
            services=[{"id": 13, "title": SECRET, "cost": 4000.00}],
            paid_full=0,
            paid_amount="1000.00",
            create_date="2026-11-10T12:00:00+03:00",
            visit_date="2026-11-28 15:00:00",
            last_change_date="2026-11-10T12:05:00+03:00",
        ),
        # Deleted record -> counted in meta.total_count, skipped from deals & payments!
        make_record(
            5003,
            company_id=BRANCH_A,
            attendance=1,
            paid_full=1,
            deleted=True,
        ),
    ],
    BRANCH_B: [
        # Waiting (open), empty services -> 0 budget
        make_record(
            6001,
            company_id=BRANCH_B,
            attendance=0,
            services=[],
            paid_full=0,
            create_date="2026-11-08 09:00:00",
            visit_date="2026-11-25 11:00:00",
            last_change_date=None,
        ),
        # Arrived (won) but unpaid (e.g. subscription / deferred settlement)
        make_record(
            6002,
            company_id=BRANCH_B,
            attendance=1,
            services=[{"id": 14, "title": SECRET, "cost": 1800}],
            paid_full=0,
            create_date="2026-11-03T11:00:00+03:00",
            visit_date="2026-11-04 14:00:00",
            last_change_date="2026-11-04T15:00:00+03:00",
        ),
        # No-show / cancelled (lost)
        make_record(
            6003,
            company_id=BRANCH_B,
            attendance=-1,
            services=[{"id": 15, "title": SECRET, "cost": "950.25"}],
            paid_full=0,
            create_date="2026-11-02T09:00:00+03:00",
            visit_date="2026-11-06 13:00:00",
            last_change_date="2026-11-03T10:00:00+03:00",
        ),
    ],
}


def json_reply(document, status: int = 200):
    return status, {"Content-Type": "application/json"}, json.dumps(document).encode("utf-8")


def build_v2_replies(records_by_branch=None, *, page_size: int = 2):
    source_map = copy.deepcopy(BRANCH_RECORDS if records_by_branch is None else records_by_branch)
    replies = []
    for cid in sorted(source_map):
        records = source_map[cid]
        if not records:
            replies.append(json_reply({"success": True, "data": [], "meta": {"total_count": 0}}))
        else:
            for idx in range(0, len(records), page_size):
                batch = records[idx : idx + page_size]
                replies.append(
                    json_reply({
                        "success": True,
                        "data": batch,
                        "meta": {"total_count": len(records)},
                    })
                )
    return replies


class QueueTransport:
    def __init__(self, replies):
        self.replies = list(replies)
        self.requests = []

    def __call__(self, method, url, headers, body, timeout, max_body):
        self.requests.append((method, url, dict(headers), body, timeout, max_body))
        item = self.replies.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


class MockYClientsServer:
    def __init__(self):
        self.expected_auth = f"Bearer {PARTNER_TOKEN}, User {USER_TOKEN}"
        self.records_by_branch = copy.deepcopy(BRANCH_RECORDS)
        self.page_size = 2
        self.mode: str | None = None
        self.v1_raw_list: bool = False
        self.requests: list[tuple[str, str, dict, str]] = []


def start_local_server(state: MockYClientsServer):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def log_message(self, fmt, *args):
            return

        def do_GET(self):
            parsed = urlsplit(self.path)
            params = parse_qs(parsed.query)
            lower_headers = {k.lower(): v for k, v in self.headers.items()}
            state.requests.append((self.command, parsed.path, lower_headers, parsed.query))

            if state.mode == "redirect":
                self.send_response(301)
                self.send_header("Location", f"https://evil.example/?leak={SECRET}")
                self.end_headers()
                return
            if state.mode == "oversized":
                body = b'{"success":true,"data":[],"pad":"' + (b"x" * (MAX_BODY + 64)) + b'"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            if lower_headers.get("authorization") != state.expected_auth:
                body = json.dumps({"success": False, "meta": {"message": f"Auth error {SECRET}"}}).encode()
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            if state.mode == "forbidden":
                body = json.dumps({"success": False, "meta": {"message": f"Forbidden {SECRET}"}}).encode()
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return

            prefix = "/api/v1/records/"
            if not parsed.path.startswith(prefix):
                self.send_response(404)
                self.end_headers()
                return
            cid = int(parsed.path[len(prefix):])
            records = state.records_by_branch.get(cid, [])
            page = int(params.get("page", ["1"])[0])
            count = int(params.get("count", [str(PAGE_COUNT)])[0])
            eff_size = count if state.v1_raw_list else state.page_size
            start = (page - 1) * eff_size
            batch = records[start : start + eff_size]
            if state.v1_raw_list:
                payload = batch
            else:
                payload = {
                    "success": True,
                    "data": batch,
                    "meta": {"total_count": len(records)},
                }
            encoded = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/api/v1"


class YClientsTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "state"

    def tearDown(self):
        self._tmp.cleanup()

    def assert_safe_error(self, expected_code: str, fn):
        with self.assertRaises(BridgeError) as ctx:
            fn()
        exc = ctx.exception
        self.assertEqual(exc.code, expected_code)
        self.assertIsNone(exc.__context__)
        self.assertIsNone(exc.__cause__)
        for secret_val in (SECRET, PARTNER_TOKEN, USER_TOKEN):
            self.assertNotIn(secret_val, str(exc))
            self.assertNotIn(secret_val, repr(exc))
        return exc

    def default_settings(self, **overrides) -> dict:
        base = {
            "version": 1,
            "api_base": DEFAULT_API_BASE,
            "company_ids": [BRANCH_B, BRANCH_A, BRANCH_A],
            "currency": "RUB",
            "source_timezone": "Europe/Moscow",
        }
        base.update(overrides)
        return base

    def default_credentials(self, **overrides) -> dict:
        base = {
            "version": 1,
            "partner_token": PARTNER_TOKEN,
            "user_token": USER_TOKEN,
        }
        base.update(overrides)
        return base

    def test_settings_normalization_company_id_variants_idempotence_and_adversarial_inputs(self):
        cfg = load_yclients_settings(self.default_settings(api_base="https://api.yclients.com/api/v1/"))
        self.assertEqual(
            cfg,
            {
                "version": 1,
                "api_base": "https://api.yclients.com/api/v1",
                "company_ids": [104501, 104502],
                "scope": "104501,104502",
                "currency": "RUB",
                "source_timezone": "Europe/Moscow",
            },
        )
        # Idempotent re-loading of saved yclients.json (used by backup and money_spine).
        self.assertEqual(load_yclients_settings(cfg), cfg)

        single_cfg = load_yclients_settings({
            "version": 1,
            "company_id": BRANCH_A,
            "currency": "RUB",
            "source_timezone": "Europe/Moscow",
        })
        self.assertEqual(single_cfg["company_ids"], [BRANCH_A])
        self.assertEqual(single_cfg["scope"], str(BRANCH_A))
        self.assertEqual(single_cfg["api_base"], DEFAULT_API_BASE)

        # Loopback HTTP only on 127.0.0.1 with loopback_http=True.
        loop_cfg = load_yclients_settings(
            self.default_settings(api_base="http://127.0.0.1:9001/api/v1/"),
            loopback_http=True,
        )
        self.assertEqual(loop_cfg["api_base"], "http://127.0.0.1:9001/api/v1")
        self.assert_safe_error(
            "yc_invalid_base_url",
            lambda: load_yclients_settings(self.default_settings(api_base="http://127.0.0.1:9001/api/v1")),
        )

        invalid_cases = [
            (self.default_settings(version=0), "yc_settings_invalid"),
            (self.default_settings(version=True), "yc_settings_invalid"),
            (self.default_settings(company_id=BRANCH_A), "yc_settings_invalid"),  # both company_id & company_ids
            ({"version": 1, "currency": "RUB", "source_timezone": "Europe/Moscow"}, "yc_settings_invalid"),
            (self.default_settings(company_ids=[]), "yc_settings_invalid"),
            (self.default_settings(company_ids=[0]), "yc_settings_invalid"),
            (self.default_settings(company_ids=[-5]), "yc_settings_invalid"),
            (self.default_settings(company_ids=[True]), "yc_settings_invalid"),
            (self.default_settings(company_ids=list(range(1, 102))), "yc_settings_invalid"),  # > MAX_PIPELINES (100)
            (self.default_settings(scope="999999"), "yc_settings_invalid"),
            (self.default_settings(currency="GBP"), "yc_unsupported_currency"),
            (self.default_settings(source_timezone="Invalid/Zone"), "yc_invalid_timezone"),
            (self.default_settings(api_base="http://api.yclients.com/api/v1"), "yc_invalid_base_url"),
            (self.default_settings(api_base="http://127.0.0.1.evil.example/api/v1"), "yc_invalid_base_url"),
            (self.default_settings(api_base="https://api.yclients.com/api/v1?token=1"), "yc_invalid_base_url"),
        ]
        for bad_cfg, expected_code in invalid_cases:
            with self.subTest(bad_cfg=bad_cfg, expected_code=expected_code):
                self.assert_safe_error(
                    expected_code,
                    lambda c=bad_cfg: load_yclients_settings(c, loopback_http=True),
                )

    def test_v2_and_v1_traversal_auth_headers_pii_stripping_budgets_and_dates(self):
        # 1. Partner + User token with v2 envelope pagination.
        transport = QueueTransport(build_v2_replies(page_size=2))
        client = YClientsClient(
            [BRANCH_B, BRANCH_A],
            PARTNER_TOKEN,
            user_token=USER_TOKEN,
            currency="RUB",
            timezone="Europe/Moscow",
            transport=transport,
        )
        self.assertNotIn(PARTNER_TOKEN, repr(client))
        self.assertNotIn(USER_TOKEN, repr(client))
        snapshot = client.fetch_snapshot()

        self.assertEqual(len(transport.requests), 4)
        for method, url, headers, body, _, _ in transport.requests:
            self.assertEqual(method, "GET")
            self.assertIsNone(body)
            self.assertNotIn(PARTNER_TOKEN, url)
            self.assertNotIn(USER_TOKEN, url)
            self.assertEqual(
                headers["Authorization"],
                f"Bearer {PARTNER_TOKEN}, User {USER_TOKEN}",
            )
            self.assertEqual(headers["Accept"], ACCEPT_HEADER)

        # Zero client/staff/service/comment PII survives in snapshot!
        self.assertNotIn(SECRET, json.dumps(snapshot, ensure_ascii=False))

        # 2 deterministic branch pipelines with the 4 YCLIENTS attendance stages.
        self.assertEqual(
            [p["id"] for p in snapshot["pipelines"]],
            [f"branch_{BRANCH_A}", f"branch_{BRANCH_B}"],
        )
        for pipeline in snapshot["pipelines"]:
            self.assertEqual(
                pipeline["stages"],
                [
                    {"id": "att_0", "sort_order": 10, "outcome": "open"},
                    {"id": "att_2", "sort_order": 20, "outcome": "open"},
                    {"id": "att_1", "sort_order": 30, "outcome": "won"},
                    {"id": "att_neg1", "sort_order": 40, "outcome": "lost"},
                ],
            )

        # Record 5003 (deleted=True) is excluded -> 5 active deals across 2 branches.
        deals = {d["id"]: d for d in snapshot["deals"]}
        self.assertEqual(
            set(deals),
            {
                f"{BRANCH_A}:5001",
                f"{BRANCH_A}:5002",
                f"{BRANCH_B}:6001",
                f"{BRANCH_B}:6002",
                f"{BRANCH_B}:6003",
            },
        )
        # 5001: cost 2500.00 + first_cost 1200.50 = 370050 minor; att_1 (won)
        self.assertEqual(deals[f"{BRANCH_A}:5001"]["budget_minor"], 370050)
        self.assertEqual(deals[f"{BRANCH_A}:5001"]["stage_key" if "stage_key" in deals[f"{BRANCH_A}:5001"] else "stage_id"], "att_1")
        self.assertIsNotNone(deals[f"{BRANCH_A}:5001"]["closed_at"])
        # 5002: future visit 2026-11-28, att_2 (open) -> updated_at = max(created, last_change), closed_at = None!
        expected_5002_updated = int(datetime(2026, 11, 10, 9, 5, 0, tzinfo=timezone.utc).timestamp())
        self.assertEqual(deals[f"{BRANCH_A}:5002"]["updated_at"], expected_5002_updated)
        self.assertIsNone(deals[f"{BRANCH_A}:5002"]["closed_at"])
        # 6001: empty services -> 0 minor
        self.assertEqual(deals[f"{BRANCH_B}:6001"]["budget_minor"], 0)
        # 6003: att_neg1 (lost), cancelled Nov 3 before Nov 6 visit -> closed_at within [created_at, updated_at]
        d6003 = deals[f"{BRANCH_B}:6003"]
        self.assertLessEqual(d6003["created_at"], d6003["closed_at"])
        self.assertLessEqual(d6003["closed_at"], d6003["updated_at"])

        # 2. Partner-only token (user_token omitted) + v1 raw list response!
        v1_transport = QueueTransport([
            json_reply(copy.deepcopy(BRANCH_RECORDS[BRANCH_A])),
        ])
        v1_client = YClientsClient(
            BRANCH_A,
            PARTNER_TOKEN,
            currency="RUB",
            timezone="Europe/Moscow",
            transport=v1_transport,
        )
        v1_snap = v1_client.fetch_snapshot()
        self.assertEqual(
            v1_transport.requests[0][2]["Authorization"],
            f"Bearer {PARTNER_TOKEN}",
        )
        self.assertEqual(len(v1_snap["deals"]), 2)  # 5001, 5002 (5003 deleted)

    def test_pagination_consistency_money_and_record_adversarial_checks(self):
        # Mid-sync meta.total_count shift -> yc_incomplete_snapshot.
        replies = build_v2_replies({BRANCH_A: BRANCH_RECORDS[BRANCH_A]}, page_size=2)
        second_doc = json.loads(replies[1][2])
        second_doc["meta"]["total_count"] = 99
        replies[1] = json_reply(second_doc)
        client = YClientsClient(
            BRANCH_A, PARTNER_TOKEN, currency="RUB", timezone="Europe/Moscow",
            transport=QueueTransport(replies),
        )
        self.assert_safe_error("yc_incomplete_snapshot", client.fetch_snapshot)

        # Truncated response before reaching meta.total_count -> yc_incomplete_snapshot.
        trunc_replies = [
            json_reply({"success": True, "data": [make_record(1)], "meta": {"total_count": 2}}),
            json_reply({"success": True, "data": [], "meta": {"total_count": 2}}),
        ]
        client = YClientsClient(
            BRANCH_A, PARTNER_TOKEN, currency="RUB", timezone="Europe/Moscow",
            transport=QueueTransport(trunc_replies),
        )
        self.assert_safe_error("yc_incomplete_snapshot", client.fetch_snapshot)

        # Record company_id mismatch against requested branch -> yc_company_mismatch.
        wrong_branch_rec = make_record(7001, company_id=999999)
        client = YClientsClient(
            BRANCH_A, PARTNER_TOKEN, currency="RUB", timezone="Europe/Moscow",
            transport=QueueTransport([json_reply([wrong_branch_rec])]),
        )
        self.assert_safe_error("yc_company_mismatch", client.fetch_snapshot)

        # Duplicate record ID in branch -> yc_duplicate_id.
        client = YClientsClient(
            BRANCH_A, PARTNER_TOKEN, currency="RUB", timezone="Europe/Moscow",
            transport=QueueTransport([json_reply([make_record(7001), make_record(7001)])]),
        )
        self.assert_safe_error("yc_duplicate_id", client.fetch_snapshot)

        # Unknown attendance code (or boolean True!) -> yc_invalid_response.
        for bad_att in (99, "1", None):
            rec = make_record(7002, attendance=bad_att)
            client = YClientsClient(
                BRANCH_A, PARTNER_TOKEN, currency="RUB", timezone="Europe/Moscow",
                transport=QueueTransport([json_reply([rec])]),
            )
            self.assert_safe_error("yc_invalid_response", client.fetch_snapshot)
        bool_att_rec = make_record(7003)
        bool_att_rec["attendance"] = True
        client = YClientsClient(
            BRANCH_A, PARTNER_TOKEN, currency="RUB", timezone="Europe/Moscow",
            transport=QueueTransport([json_reply([bool_att_rec])]),
        )
        self.assert_safe_error("yc_invalid_response", client.fetch_snapshot)

        # Invalid service money (negative, >2 decimals, missing cost & first_cost, overflow).
        for bad_svc in (
            {"cost": "-100.00"},
            {"cost": "10.999"},
            {"cost": True},
            {"title": SECRET},
        ):
            rec = make_record(7010, services=[bad_svc])
            client = YClientsClient(
                BRANCH_A, PARTNER_TOKEN, currency="RUB", timezone="Europe/Moscow",
                transport=QueueTransport([json_reply([rec])]),
            )
            self.assert_safe_error("yc_invalid_money", client.fetch_snapshot)

    def test_zero_exception_context_and_cause_across_failure_modes(self):
        failing_transport = QueueTransport([
            URLError(f"https://api.yclients.com?secret={SECRET}"),
            URLError(f"https://api.yclients.com?secret={SECRET}"),
            URLError(f"https://api.yclients.com?secret={SECRET}"),
        ])
        with patch("time.sleep", return_value=None):
            client = YClientsClient(
                BRANCH_A, PARTNER_TOKEN, currency="RUB", timezone="Europe/Moscow",
                transport=failing_transport,
            )
            self.assert_safe_error("yc_network_error", client.fetch_snapshot)

        bad_json_transport = QueueTransport([(200, {}, f"{{corrupt {SECRET}".encode("utf-8"))])
        client = YClientsClient(
            BRANCH_A, PARTNER_TOKEN, currency="RUB", timezone="Europe/Moscow",
            transport=bad_json_transport,
        )
        self.assert_safe_error("yc_invalid_response", client.fetch_snapshot)

        # In-memory binary float rejected in extract_yclients_spine with zero __context__.
        bad_records = {
            BRANCH_A: [
                make_record(801, services=[{"cost": 0.29}], paid_full=1),
            ]
        }
        self.assert_safe_error(
            "yc_invalid_money",
            lambda: extract_yclients_spine(
                bad_records,
                currency="RUB",
                source_timezone="Europe/Moscow",
                snapshot_at=SNAPSHOT_AT,
                scope=str(BRANCH_A),
            ),
        )

    def test_live_loopback_http_transport_security_redirects_proxies_and_error_bodies(self):
        state = MockYClientsServer()
        server, api_base = start_local_server(state)
        try:
            with patch.dict(
                os.environ,
                {
                    "HTTP_PROXY": "http://127.0.0.1:9",
                    "HTTPS_PROXY": "http://127.0.0.1:9",
                    "ALL_PROXY": "http://127.0.0.1:9",
                    "http_proxy": "http://127.0.0.1:9",
                },
            ):
                bind_yclients(
                    self.root,
                    "salon",
                    self.default_settings(api_base=api_base),
                    self.default_credentials(),
                    loopback_http=True,
                )
                pub = sync_yclients(self.root, "salon", loopback_http=True)
                self.assertEqual(pub["deal_count"], 5)
                self.assertEqual(pub["pipeline_count"], 2)
                self.assertEqual(pub["source"], "yclients")

                # Verify Authorization & Accept headers on actual HTTP requests; zero secrets in query.
                self.assertTrue(state.requests)
                for _, _, req_headers, query in state.requests:
                    self.assertEqual(
                        req_headers.get("authorization"),
                        f"Bearer {PARTNER_TOKEN}, User {USER_TOKEN}",
                    )
                    self.assertEqual(req_headers.get("accept"), ACCEPT_HEADER)
                    self.assertNotIn(PARTNER_TOKEN, query)
                    self.assertNotIn(USER_TOKEN, query)

                # Also verify v1 raw list response over real HTTP socket.
                state.v1_raw_list = True
                pub_v1 = sync_yclients(self.root, "salon", loopback_http=True)
                self.assertEqual(pub_v1["deal_count"], 5)
                state.v1_raw_list = False

                # Redirect (301) rejected immediately; previous snapshot preserved.
                before_bytes = analytics_path(self.root, "salon").read_bytes()
                state.mode = "redirect"
                self.assert_safe_error(
                    "yc_redirect_rejected",
                    lambda: sync_yclients(self.root, "salon", loopback_http=True),
                )
                self.assertEqual(analytics_path(self.root, "salon").read_bytes(), before_bytes)

                # 401 and 403 error bodies with SECRET are never read or leaked.
                state.mode = None
                state.expected_auth = "Bearer rotated"
                self.assert_safe_error(
                    "yc_authorization_failed",
                    lambda: sync_yclients(self.root, "salon", loopback_http=True),
                )
                state.expected_auth = f"Bearer {PARTNER_TOKEN}, User {USER_TOKEN}"
                state.mode = "forbidden"
                self.assert_safe_error(
                    "yc_access_denied",
                    lambda: sync_yclients(self.root, "salon", loopback_http=True),
                )

                # Oversized response (> MAX_BODY) rejected cleanly.
                state.mode = "oversized"
                self.assert_safe_error(
                    "yc_response_too_large",
                    lambda: sync_yclients(self.root, "salon", loopback_http=True),
                )
                self.assertEqual(analytics_path(self.root, "salon").read_bytes(), before_bytes)
        finally:
            server.shutdown()
            server.server_close()

    def test_end_to_end_vitrine_share_analyst_money_spine_runtime_doctor_and_backup(self):
        bind_res = bind_yclients(
            self.root,
            "beauty",
            self.default_settings(),
            self.default_credentials(),
        )
        self.assertTrue(bind_res["bound"])
        self.assertEqual(bind_res["scope"], f"{BRANCH_A},{BRANCH_B}")
        self.assertTrue(bind_res["has_user_token"])

        # Immutable company_ids cannot change even with update=True; token rotation works with update=True.
        self.assert_safe_error(
            "yc_binding_mismatch",
            lambda: bind_yclients(
                self.root,
                "beauty",
                self.default_settings(company_ids=[BRANCH_A]),
                self.default_credentials(),
                update=True,
            ),
        )
        bind_yclients(
            self.root,
            "beauty",
            self.default_settings(),
            {"version": 1, "partner_token": PARTNER_TOKEN},
            update=True,
        )

        # Runtime sync + share + Analyst verification.
        initialize_runtime(self.root, "beauty", mode="yclients", interval_seconds=900)
        status = run_once(self.root, "beauty", transport=QueueTransport(build_v2_replies()))
        self.assertEqual(status["phase"], "ready")
        self.assertEqual(status["deal_count"], 5)

        db_path = analytics_path(self.root, "beauty")
        for marker in (SECRET, PARTNER_TOKEN, USER_TOKEN):
            self.assertNotIn(marker.encode("utf-8"), db_path.read_bytes())

        verified = verify_analytics(db_path)
        self.assertEqual(verified["source"], "yclients")
        self.assertEqual(verified["deal_count"], 5)

        share_dir = Path(self._tmp.name) / "shared-beauty"
        shared = publish_share(self.root, "beauty", share_dir)
        self.assertEqual(shared["status"], "published")
        shared_db = share_dir / "analytics.sqlite3"
        self.assertNotIn(SECRET.encode("utf-8"), shared_db.read_bytes())

        analyst = Analyst(shared_db)
        self.assertEqual(analyst.schema()["snapshot"]["source"], "yclients")
        outcomes_q = analyst.query(
            "SELECT s.outcome, COUNT(*), SUM(d.budget_minor) "
            "FROM deals d JOIN stages s ON s.stage_key = d.stage_key "
            "GROUP BY s.outcome ORDER BY s.outcome"
        )
        # lost: 6003 (95025); open: 5002 (400000) + 6001 (0); won: 5001 (370050) + 6002 (180000) = 550050
        self.assertEqual(
            outcomes_q["rows"],
            [
                ["lost", 1, 95025],
                ["open", 2, 400000],
                ["won", 2, 550050],
            ],
        )

        # Extract visit payments (5001 paid_full=1 -> 3700.50; 5002 prepaid open -> 1000.00; 5003 deleted skipped).
        parsed_branches = json.loads(json.dumps(BRANCH_RECORDS), parse_float=Decimal)
        spine_payload = extract_yclients_spine(
            parsed_branches,
            currency="RUB",
            source_timezone="Europe/Moscow",
            snapshot_at=SNAPSHOT_AT,
            scope=f"{BRANCH_A},{BRANCH_B}",
        )
        self.assertNotIn(SECRET, json.dumps(spine_payload))
        self.assertEqual(len(spine_payload["payments"]), 2)
        spine_res = ingest_spine(self.root, "beauty", spine_payload)
        self.assertEqual(spine_res["payment_count"], 2)
        self.assertNotIn(SECRET.encode("utf-8"), spine_path(self.root, "beauty").read_bytes())

        # Also verify extract_yclients_spine works directly on a fetched snapshot dict!
        snap = YClientsClient(
            [BRANCH_A, BRANCH_B], PARTNER_TOKEN, currency="RUB", timezone="Europe/Moscow",
            transport=QueueTransport(build_v2_replies()),
        ).fetch_snapshot()
        spine_from_snap = extract_yclients_spine(
            snap,
            currency="RUB",
            source_timezone="Europe/Moscow",
            snapshot_at=SNAPSHOT_AT,
            scope=f"{BRANCH_A},{BRANCH_B}",
        )
        self.assertEqual(spine_from_snap["payments"], spine_payload["payments"])

        rec = reconcile_won_vs_paid(db_path)
        # Won deals: 5001 (paid 3700.50), 6002 (unpaid). Open deals: 5002 (prepaid 1000.00), 6001 (unpaid).
        self.assertEqual(rec["won_deals_total"], 2)
        self.assertEqual(rec["paid_deals_total"], 2)
        self.assertEqual(rec["won_and_paid_count"], 1)
        self.assertEqual(rec["won_unpaid_count"], 1)
        self.assertEqual(rec["paid_not_won_count"], 1)
        self.assertEqual(rec["paid_not_won"]["open"], 1)
        self.assertEqual(rec["net_paid_minor"], 470050)

        # Foreign branch rejected by extract_yclients_spine.
        self.assert_safe_error(
            "yc_company_mismatch",
            lambda: extract_yclients_spine(
                {999999: []},
                currency="RUB",
                source_timezone="Europe/Moscow",
                snapshot_at=SNAPSHOT_AT,
                scope=f"{BRANCH_A},{BRANCH_B}",
            ),
        )

        # Doctor and Backup/Restore roundtrip.
        doc_report = run_doctor(self.root)
        self.assertTrue(doc_report["ok"], doc_report)

        backup_dir = Path(self._tmp.name) / "backups"
        backup_dir.mkdir(mode=0o700)
        archive = backup_dir / "beauty.tar"
        b_res = backup_tenant(self.root, "beauty", archive)
        self.assertEqual(b_res["mode"], "yclients")
        self.assertTrue(b_res["requires_authorization"])
        self.assertNotIn(PARTNER_TOKEN.encode("utf-8"), archive.read_bytes())

        restored_root = Path(self._tmp.name) / "restored"
        r_res = restore_tenant(archive, restored_root, expected_tenant="beauty", expected_mode="yclients")
        self.assertEqual(r_res["source"], "yclients")
        self.assertEqual(runtime_status(restored_root, "beauty")["phase"], "waiting_authorization")

    def test_cross_source_isolation_and_relative_state_path_uri_safety(self):
        cwd_before = os.getcwd()
        try:
            os.chdir(self._tmp.name)
            rel_amo = Path("rel-amo-state")
            ingest_snapshot(rel_amo, "sharedtenant", synthetic_snapshot())

            self.assert_safe_error(
                "yc_tenant_in_use",
                lambda: bind_yclients(
                    rel_amo,
                    "sharedtenant",
                    self.default_settings(),
                    self.default_credentials(),
                ),
            )

            snap = YClientsClient(
                [BRANCH_A, BRANCH_B], PARTNER_TOKEN, currency="RUB", timezone="Europe/Moscow",
                transport=QueueTransport(build_v2_replies()),
            ).fetch_snapshot()
            self.assert_safe_error(
                "yc_tenant_in_use",
                lambda: publish_snapshot(rel_amo, "sharedtenant", snap),
            )

            # Full bind + sync + re-bind + publish_snapshot over a RELATIVE --state path!
            rel_yc = Path("rel-yc-state")
            bind_yclients(
                rel_yc,
                "relsalon",
                self.default_settings(),
                self.default_credentials(),
            )
            res1 = sync_yclients(
                rel_yc,
                "relsalon",
                transport=QueueTransport(build_v2_replies()),
            )
            self.assertEqual(res1["deal_count"], 5)
            bind_yclients(
                rel_yc,
                "relsalon",
                self.default_settings(),
                self.default_credentials(),
                update=True,
            )
            res2 = publish_snapshot(rel_yc, "relsalon", snap)
            self.assertEqual(res2["deal_count"], 5)
        finally:
            os.chdir(cwd_before)

        # Foreign private marker (e.g. retailcrm.json) blocks yclients binding.
        foreign_priv = private_directory(self.root, "foreigntenant")
        write_private_json(foreign_priv / "retailcrm.json", {"version": 1})
        self.assert_safe_error(
            "yc_tenant_in_use",
            lambda: bind_yclients(
                self.root,
                "foreigntenant",
                self.default_settings(),
                self.default_credentials(),
            ),
        )

        # Corrupt private JSON check.
        bad_priv = private_directory(self.root, "corrupttenant")
        (bad_priv / BINDING_FILE).write_bytes(b"{not-json")
        (bad_priv / BINDING_FILE).chmod(0o600)
        (bad_priv / CREDENTIALS_FILE).write_bytes(b"{}")
        (bad_priv / CREDENTIALS_FILE).chmod(0o600)
        self.assert_safe_error("private_file_invalid", lambda: sync_yclients(self.root, "corrupttenant"))

    def test_snapshot_mutations_walkin_dates_retries_total_body_and_cli(self):
        from io import StringIO
        from machine_bridge.cli import main as cli_main
        import machine_bridge.yclients as yc_mod

        for bad_tenant in ("../evil", "UpperTenant", "", "1digit"):
            self.assert_safe_error(
                "yc_invalid_tenant",
                lambda t=bad_tenant: sync_yclients(self.root, t),
            )
        self.assert_safe_error("yc_not_bound", lambda: sync_yclients(self.root, "unbound"))

        # Walk-in record created AFTER scheduled visit slot start: closed_at stays within [created_at, updated_at]!
        walkin = make_record(
            9001,
            company_id=BRANCH_A,
            attendance=1,
            create_date="2026-11-05T17:30:00+03:00",
            visit_date="2026-11-05 17:00:00",
            last_change_date="2026-11-05T18:00:00+03:00",
            paid_full=1,
        )
        walkin_snap = YClientsClient(
            BRANCH_A, PARTNER_TOKEN, currency="RUB", timezone="Europe/Moscow",
            transport=QueueTransport([json_reply([walkin])]),
        ).fetch_snapshot()
        d_walkin = walkin_snap["deals"][0]
        self.assertLessEqual(d_walkin["created_at"], d_walkin["closed_at"])
        self.assertLessEqual(d_walkin["closed_at"], d_walkin["updated_at"])

        # Transient 429 & 502 recover within MAX_GET_RETRIES; persistent 503 fails cleanly.
        retry_ok = [(429, {}, b""), (502, {}, b""), *build_v2_replies()]
        with patch("time.sleep", return_value=None):
            snap = YClientsClient(
                [BRANCH_A, BRANCH_B], PARTNER_TOKEN, currency="RUB", timezone="Europe/Moscow",
                transport=QueueTransport(retry_ok),
            ).fetch_snapshot()
        self.assertEqual(len(snap["deals"]), 5)

        with patch("time.sleep", return_value=None):
            client_503 = YClientsClient(
                BRANCH_A, PARTNER_TOKEN, currency="RUB", timezone="Europe/Moscow",
                transport=QueueTransport([(503, {}, b"")] * 5),
            )
            self.assert_safe_error("yc_temporarily_unavailable", client_503.fetch_snapshot)

        # MAX_TOTAL_BODY cap across branch pages -> yc_snapshot_too_large.
        with patch.object(yc_mod, "MAX_TOTAL_BODY", 100):
            client_cap = YClientsClient(
                [BRANCH_A, BRANCH_B], PARTNER_TOKEN, currency="RUB", timezone="Europe/Moscow",
                transport=QueueTransport(build_v2_replies()),
            )
            self.assert_safe_error("yc_snapshot_too_large", client_cap.fetch_snapshot)

        # Direct publish_snapshot adversarial mutations preserve previous DB byte-for-byte.
        bind_yclients(self.root, "mutsalon", self.default_settings(), self.default_credentials())
        pub_ok = publish_snapshot(self.root, "mutsalon", snap)
        self.assertEqual(pub_ok["deal_count"], 5)
        good_bytes = analytics_path(self.root, "mutsalon").read_bytes()

        mutations = [
            (lambda s: s.update(complete=False), "yc_incomplete_snapshot"),
            (lambda s: s.update(source="amocrm"), "yc_invalid_snapshot"),
            (lambda s: s.update(company_ids=[BRANCH_A], scope=str(BRANCH_A), pipelines=[s["pipelines"][0]], deals=[d for d in s["deals"] if d["pipeline_id"] == f"branch_{BRANCH_A}"], payments=[]), "yc_company_mismatch"),
            (lambda s: s.update(currency="EUR"), "yc_currency_mismatch"),
            (lambda s: s.update(timezone="Asia/Tokyo"), "yc_timezone_mismatch"),
            (lambda s: s["deals"][1].update(closed_at=s["deals"][1]["updated_at"]), "yc_invalid_dates"),
            (lambda s: s["deals"][0].update(updated_at=s["deals"][0]["created_at"] - 1), "yc_invalid_dates"),
            (lambda s: s["deals"].append(dict(s["deals"][0])), "yc_duplicate_id"),
            (lambda s: s["deals"][0].update(pipeline_id=f"branch_{BRANCH_B}"), "yc_broken_reference"),
        ]
        for mutator, expected_code in mutations:
            candidate = copy.deepcopy(snap)
            mutator(candidate)
            self.assert_safe_error(
                expected_code,
                lambda c=candidate: publish_snapshot(self.root, "mutsalon", c),
            )
            self.assertEqual(analytics_path(self.root, "mutsalon").read_bytes(), good_bytes)

        # Conflicting paid_amount vs payment_amount & future payment_date > snapshot_at rejected in Spine.
        conflict_rec = make_record(9010, paid_amount="500.00")
        conflict_rec["payment_amount"] = "600.00"
        self.assert_safe_error(
            "yc_invalid_money",
            lambda: extract_yclients_spine(
                {BRANCH_A: json.loads(json.dumps([conflict_rec]), parse_float=Decimal)},
                currency="RUB",
                source_timezone="Europe/Moscow",
                snapshot_at=SNAPSHOT_AT,
                scope=str(BRANCH_A),
            ),
        )
        future_rec = make_record(9011, paid_amount="500.00")
        future_rec["paid_date"] = "2026-11-29 12:00:00"
        self.assert_safe_error(
            "yc_invalid_dates",
            lambda: extract_yclients_spine(
                {BRANCH_A: json.loads(json.dumps([future_rec]), parse_float=Decimal)},
                currency="RUB",
                source_timezone="Europe/Moscow",
                snapshot_at=SNAPSHOT_AT,
                scope=str(BRANCH_A),
            ),
        )

        # CLI yc-bind & yc-import roundtrip.
        cfg_file = Path(self._tmp.name) / "yc-settings.json"
        cred_file = Path(self._tmp.name) / "yc-creds.json"
        snap_file = Path(self._tmp.name) / "yc-snap.json"
        cfg_file.write_text(json.dumps(self.default_settings()), encoding="utf-8")
        cred_file.write_text(json.dumps(self.default_credentials()), encoding="utf-8")
        snap_file.write_text(json.dumps(snap), encoding="utf-8")
        cli_state = Path(self._tmp.name) / "cli-state"

        with patch("sys.stdout", new_callable=StringIO):
            self.assertEqual(
                cli_main([
                    "yc-bind", "--state", str(cli_state), "--tenant", "clisalon",
                    "--settings", str(cfg_file), "--credentials", str(cred_file),
                ]),
                0,
            )
            self.assertEqual(
                cli_main([
                    "yc-import", "--state", str(cli_state), "--tenant", "clisalon",
                    "--file", str(snap_file),
                ]),
                0,
            )
        self.assertEqual(verify_analytics(analytics_path(cli_state, "clisalon"))["deal_count"], 5)


if __name__ == "__main__":
    unittest.main()
