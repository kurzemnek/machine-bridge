from __future__ import annotations

import copy
from datetime import datetime, timezone
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.error import URLError
from urllib.parse import parse_qs, urlsplit

from machine_bridge.analyst import Analyst
from machine_bridge.backup import backup_tenant, restore_tenant
from machine_bridge.core import MAX_INTEGER, analytics_path, ingest_snapshot, private_directory
from machine_bridge.demo import synthetic_snapshot
from machine_bridge.doctor import run_doctor
from machine_bridge.errors import BridgeError
from machine_bridge.money_spine import ingest_spine, reconcile_won_vs_paid, spine_path
from machine_bridge.private_files import read_private_json, write_private_json
from machine_bridge.retailcrm import (
    BINDING_FILE,
    CREDENTIALS_FILE,
    MAX_BODY,
    PAGE_LIMIT,
    SOURCE,
    RetailCRMClient,
    bind_retailcrm,
    extract_retailcrm_spine,
    load_retailcrm_settings,
    publish_snapshot,
    sync_retailcrm,
)
from machine_bridge.runtime import initialize_runtime, run_once, runtime_status
from machine_bridge.share import publish_share, verify_analytics

DOMAIN = "shop.retailcrm.ru"
ACCOUNT_URL = f"https://{DOMAIN}"
API_KEY = "rcrm_secret_api_key_9988776655443322"
SECRET = "SYNTHETIC_PII_CUSTOMER_IVANOV_79991234567"
SNAPSHOT_AT = "2026-11-20T12:00:00Z"

SITES = {
    "main-shop": {
        "code": "main-shop",
        "name": SECRET,
        "url": f"https://{SECRET.lower()}.example",
        "currency": "RUB",
        "active": True,
    },
    "b2b-shop": {
        "code": "b2b-shop",
        "name": SECRET,
        "currency": "RUB",
        "active": True,
    },
    "archived-shop": {
        "code": "archived-shop",
        "name": SECRET,
        "currency": "RUB",
        "active": False,
    },
}

STATUSES = {
    "new": {"code": "new", "name": SECRET, "ordering": 10, "group": "new", "active": True},
    "assembling": {
        "code": "assembling",
        "name": SECRET,
        "ordering": 20,
        "group": "assembling",
        "active": True,
    },
    "complete": {
        "code": "complete",
        "name": SECRET,
        "ordering": 90,
        "group": "complete",
        "active": True,
    },
    "cancel-other": {
        "code": "cancel-other",
        "name": SECRET,
        "ordering": 100,
        "group": "cancel",
        "active": True,
    },
    "legacy-hidden": {
        "code": "legacy-hidden",
        "name": SECRET,
        "ordering": 999,
        "group": "cancel",
        "active": False,
    },
}


def make_order(
    order_id: int,
    *,
    site: str = "main-shop",
    status: str = "new",
    total_summ=4500.50,
    created_at: str = "2026-11-01 10:00:00",
    status_updated_at: str | None = "2026-11-05 14:20:00",
    payments=None,
    currency: str | None = "RUB",
) -> dict:
    order: dict = {
        "id": order_id,
        "number": f"{order_id}-A-{SECRET}",
        "externalId": f"ext-{SECRET}-{order_id}",
        "site": site,
        "status": status,
        "totalSumm": total_summ,
        "createdAt": created_at,
        "firstName": SECRET,
        "lastName": SECRET,
        "patronymic": SECRET,
        "phone": f"+7999000{order_id:04d}_{SECRET}",
        "email": f"{SECRET}@customer.example",
        "customerComment": f"Please ring bell {SECRET}",
        "managerComment": f"VIP {SECRET}",
        "customer": {"id": 91, "firstName": SECRET, "phones": [{"number": SECRET}]},
        "contact": {"id": 92, "email": SECRET},
        "delivery": {"code": "courier", "address": {"text": f"Moscow, {SECRET} st. 12"}},
        "items": [
            {
                "id": 1,
                "initialPrice": 4500.50,
                "offer": {"id": 77, "name": f"Product {SECRET}", "xmlId": SECRET},
            }
        ],
    }
    if status_updated_at is not None:
        order["statusUpdatedAt"] = status_updated_at
    if payments is not None:
        order["payments"] = payments
    if currency is not None:
        order["currency"] = currency
    return order


ORDERS = [
    make_order(
        101,
        site="main-shop",
        status="complete",
        total_summ=4500.00,
        created_at="2026-11-01 10:00:00",
        status_updated_at="2026-11-05 15:00:00",
        payments={
            "501": {
                "id": 501,
                "status": "paid",
                "amount": 4500.00,
                "paidAt": "2026-11-05 14:20:00",
                "comment": SECRET,
                "type": "bank-card",
            },
            "502": {
                "id": 502,
                "status": "not-paid",
                "amount": 100.00,
                "comment": SECRET,
            },
        },
    ),
    make_order(
        102,
        site="main-shop",
        status="assembling",
        total_summ=3000.00,
        created_at="2026-11-02 11:30:00",
        status_updated_at="2026-11-03 12:00:00",
        payments=[
            {
                "id": 503,
                "status": "paid",
                "amount": "1500.00",
                "paidAt": "2026-11-02 12:00:00",
                "comment": SECRET,
            },
            {
                "id": 504,
                "status": "paid",
                "amount": 0,
                "paidAt": "2026-11-02 12:05:00",
            },
        ],
    ),
    make_order(
        103,
        site="b2b-shop",
        status="complete",
        total_summ=12000.25,
        created_at="2026-11-04 09:00:00",
        status_updated_at="2026-11-06 18:00:00",
        payments={},
    ),
    make_order(
        104,
        site="b2b-shop",
        status="cancel-other",
        total_summ=None,
        created_at="2026-11-05 16:00:00",
        status_updated_at="2026-11-05 17:30:00",
        payments=[],
    ),
]


def json_reply(document: dict, status: int = 200):
    return status, {"Content-Type": "application/json"}, json.dumps(document).encode("utf-8")


def build_replies(*, orders=None, sites=None, statuses=None, page_size: int = 2, sites_status: int = 200):
    orders = copy.deepcopy(ORDERS if orders is None else orders)
    replies = []
    if sites_status != 200:
        replies.append(json_reply({"success": False, "errorMsg": SECRET}, status=sites_status))
    else:
        replies.append(
            json_reply({
                "success": True,
                "sites": copy.deepcopy(SITES if sites is None else sites),
            })
        )
    replies.append(
        json_reply({
            "success": True,
            "statuses": copy.deepcopy(STATUSES if statuses is None else statuses),
        })
    )
    if not orders:
        replies.append(
            json_reply({
                "success": True,
                "pagination": {
                    "limit": PAGE_LIMIT,
                    "currentPage": 1,
                    "totalCount": 0,
                    "totalPageCount": 0,
                },
                "orders": [],
            })
        )
    else:
        total_pages = (len(orders) + page_size - 1) // page_size
        for idx in range(total_pages):
            batch = orders[idx * page_size : (idx + 1) * page_size]
            replies.append(
                json_reply({
                    "success": True,
                    "pagination": {
                        "limit": PAGE_LIMIT,
                        "currentPage": idx + 1,
                        "totalCount": len(orders),
                        "totalPageCount": total_pages,
                    },
                    "orders": batch,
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


class MockRetailCRMServer:
    def __init__(self):
        self.api_key = API_KEY
        self.sites = copy.deepcopy(SITES)
        self.statuses = copy.deepcopy(STATUSES)
        self.orders = copy.deepcopy(ORDERS)
        self.page_size = 2
        self.mode: str | None = None
        self.requests: list[tuple[str, str, dict, str]] = []


def start_local_server(state: MockRetailCRMServer):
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
                self.send_response(302)
                self.send_header("Location", f"https://evil.example/?leak={SECRET}")
                self.end_headers()
                return
            if state.mode == "oversized":
                body = b'{"success":true,"pad":"' + (b"x" * (MAX_BODY + 64)) + b'"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            if lower_headers.get("x-api-key") != state.api_key:
                body = json.dumps({"success": False, "errorMsg": f"Denied {SECRET}"}).encode()
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            if state.mode == "forbidden_all":
                body = json.dumps({"success": False, "errorMsg": f"Forbidden {SECRET}"}).encode()
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            if parsed.path == "/api/v5/reference/sites":
                if state.mode == "sites_forbidden":
                    body = json.dumps({"success": False, "errorMsg": SECRET}).encode()
                    self.send_response(403)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                payload = {"success": True, "sites": state.sites}
            elif parsed.path == "/api/v5/reference/statuses":
                payload = {"success": True, "statuses": state.statuses}
            elif parsed.path == "/api/v5/orders":
                page = int(params.get("page", ["1"])[0])
                total = len(state.orders)
                total_pages = 0 if total == 0 else (total + state.page_size - 1) // state.page_size
                start = (page - 1) * state.page_size
                batch = state.orders[start : start + state.page_size]
                payload = {
                    "success": True,
                    "pagination": {
                        "limit": PAGE_LIMIT,
                        "currentPage": page,
                        "totalCount": total,
                        "totalPageCount": total_pages,
                    },
                    "orders": batch,
                }
            else:
                payload = {"success": False, "errorMsg": SECRET}
                self.send_response(404)
                self.end_headers()
                self.wfile.write(json.dumps(payload).encode())
                return

            encoded = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


class RetailCRMTests(unittest.TestCase):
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
        self.assertNotIn(SECRET, str(exc))
        self.assertNotIn(SECRET, repr(exc))
        self.assertNotIn(API_KEY, str(exc))
        self.assertNotIn(API_KEY, repr(exc))
        return exc

    def default_settings(self, **overrides) -> dict:
        base = {
            "version": 1,
            "account_url": ACCOUNT_URL,
            "currency": "RUB",
            "source_timezone": "Europe/Moscow",
        }
        base.update(overrides)
        return base

    def default_credentials(self, **overrides) -> dict:
        base = {
            "version": 1,
            "account_url": ACCOUNT_URL,
            "api_key": API_KEY,
        }
        base.update(overrides)
        return base

    def test_settings_normalization_defaults_idempotence_and_adversarial_inputs(self):
        cfg = load_retailcrm_settings(self.default_settings(account_url="https://SHOP.retailcrm.ru/"))
        self.assertEqual(
            cfg,
            {
                "version": 1,
                "account_url": "https://shop.retailcrm.ru",
                "domain": "shop.retailcrm.ru",
                "scope": "shop.retailcrm.ru",
                "currency": "RUB",
                "source_timezone": "Europe/Moscow",
                "won_groups": ["complete"],
                "lost_groups": ["cancel"],
            },
        )
        # Idempotent re-loading of persisted retailcrm.json (used by backup and money_spine).
        self.assertEqual(load_retailcrm_settings(cfg), cfg)

        loop_cfg = load_retailcrm_settings(
            self.default_settings(account_url="http://127.0.0.1:8088/"),
            loopback_http=True,
        )
        self.assertEqual(loop_cfg["domain"], "127.0.0.1")
        self.assertEqual(loop_cfg["scope"], "127.0.0.1")
        self.assert_safe_error(
            "rcrm_invalid_account_url",
            lambda: load_retailcrm_settings(self.default_settings(account_url="http://127.0.0.1:8088")),
        )

        invalid_cases = [
            (self.default_settings(version=2), "rcrm_settings_invalid"),
            (self.default_settings(version=True), "rcrm_settings_invalid"),
            (self.default_settings(extra="x"), "rcrm_settings_invalid"),
            (self.default_settings(won_groups=["complete"], lost_groups=["complete"]), "rcrm_settings_invalid"),
            (self.default_settings(won_groups=[]), "rcrm_settings_invalid"),
            (self.default_settings(won_groups="complete"), "rcrm_settings_invalid"),
            (self.default_settings(domain="other.retailcrm.ru"), "rcrm_settings_invalid"),
            (self.default_settings(scope="other.retailcrm.ru"), "rcrm_settings_invalid"),
            (self.default_settings(currency="KZT"), "rcrm_unsupported_currency"),
            (self.default_settings(source_timezone="Mars/Phobos"), "rcrm_invalid_timezone"),
            (self.default_settings(account_url="http://shop.retailcrm.ru"), "rcrm_invalid_account_url"),
            (self.default_settings(account_url="http://127.0.0.1.evil.example"), "rcrm_invalid_account_url"),
            (self.default_settings(account_url="https://user:pw@shop.retailcrm.ru"), "rcrm_invalid_account_url"),
            (self.default_settings(account_url="https://shop.retailcrm.ru/subpath"), "rcrm_invalid_account_url"),
            (self.default_settings(account_url="https://shop.retailcrm.ru?apiKey=1"), "rcrm_invalid_account_url"),
        ]
        for bad_cfg, expected_code in invalid_cases:
            with self.subTest(bad_cfg=bad_cfg, expected_code=expected_code):
                self.assert_safe_error(
                    expected_code,
                    lambda c=bad_cfg: load_retailcrm_settings(c, loopback_http=True),
                )

    def test_traversal_header_only_secret_pii_stripping_and_dates(self):
        transport = QueueTransport(build_replies())
        client = RetailCRMClient(
            ACCOUNT_URL,
            API_KEY,
            currency="RUB",
            timezone="Europe/Moscow",
            transport=transport,
        )
        self.assertNotIn(API_KEY, repr(client))
        snapshot = client.fetch_snapshot()

        # Verify API key is sent strictly via X-API-KEY header and NEVER in URL query string.
        self.assertEqual(len(transport.requests), 4)
        for method, url, headers, body, _, _ in transport.requests:
            self.assertEqual(method, "GET")
            self.assertIsNone(body)
            self.assertNotIn("apiKey", url)
            self.assertNotIn(API_KEY, url)
            self.assertEqual(headers["X-API-KEY"], API_KEY)

        # Zero PII survives anywhere in snapshot JSON.
        serialized = json.dumps(snapshot, ensure_ascii=False)
        self.assertNotIn(SECRET, serialized)

        # Active sites replicated with active statuses; inactive sites & statuses excluded.
        self.assertEqual([p["id"] for p in snapshot["pipelines"]], ["b2b-shop", "main-shop"])
        for pipeline in snapshot["pipelines"]:
            self.assertEqual(
                pipeline["stages"],
                [
                    {"id": "new", "sort_order": 10, "outcome": "open"},
                    {"id": "assembling", "sort_order": 20, "outcome": "open"},
                    {"id": "complete", "sort_order": 90, "outcome": "won"},
                    {"id": "cancel-other", "sort_order": 100, "outcome": "lost"},
                ],
            )

        deals_by_id = {d["id"]: d for d in snapshot["deals"]}
        self.assertEqual(set(deals_by_id), {"101", "102", "103", "104"})
        self.assertEqual(deals_by_id["101"]["budget_minor"], 450000)
        self.assertEqual(deals_by_id["103"]["budget_minor"], 1200025)
        self.assertEqual(deals_by_id["104"]["budget_minor"], 0)

        # Europe/Moscow is UTC+3: 2026-11-01 10:00:00 MSK == 2026-11-01 07:00:00 UTC.
        expected_created_101 = int(datetime(2026, 11, 1, 7, 0, 0, tzinfo=timezone.utc).timestamp())
        expected_closed_101 = int(datetime(2026, 11, 5, 12, 0, 0, tzinfo=timezone.utc).timestamp())
        self.assertEqual(deals_by_id["101"]["created_at"], expected_created_101)
        self.assertEqual(deals_by_id["101"]["updated_at"], expected_closed_101)
        self.assertEqual(deals_by_id["101"]["closed_at"], expected_closed_101)
        self.assertIsNone(deals_by_id["102"]["closed_at"])

    def test_empty_sites_or_omitted_sites_permission_falls_back_to_default_pipeline(self):
        for kwargs in ({"sites": {}}, {"sites": []}, {"sites_status": 403}):
            with self.subTest(kwargs=kwargs):
                transport = QueueTransport(build_replies(**kwargs))
                client = RetailCRMClient(
                    ACCOUNT_URL,
                    API_KEY,
                    currency="RUB",
                    timezone="Europe/Moscow",
                    transport=transport,
                )
                snapshot = client.fetch_snapshot()
                self.assertEqual([p["id"] for p in snapshot["pipelines"]], ["default"])
                self.assertTrue(all(d["pipeline_id"] == "default" for d in snapshot["deals"]))

    def test_pagination_consistency_money_and_reference_adversarial_checks(self):
        # Mid-sync totalCount shift -> rcrm_incomplete_snapshot.
        shifted = build_replies(page_size=2)
        second_page_doc = json.loads(shifted[3][2])
        second_page_doc["pagination"]["totalCount"] = 5
        shifted[3] = json_reply(second_page_doc)
        client = RetailCRMClient(
            ACCOUNT_URL, API_KEY, currency="RUB", timezone="Europe/Moscow",
            transport=QueueTransport(shifted),
        )
        self.assert_safe_error("rcrm_incomplete_snapshot", client.fetch_snapshot)

        # Truncated final count != totalCount -> rcrm_incomplete_snapshot.
        truncated = build_replies(page_size=4)
        only_page_doc = json.loads(truncated[2][2])
        only_page_doc["orders"].pop()
        truncated[2] = json_reply(only_page_doc)
        client = RetailCRMClient(
            ACCOUNT_URL, API_KEY, currency="RUB", timezone="Europe/Moscow",
            transport=QueueTransport(truncated),
        )
        self.assert_safe_error("rcrm_incomplete_snapshot", client.fetch_snapshot)

        # Site currency mismatch -> rcrm_currency_mismatch.
        usd_sites = copy.deepcopy(SITES)
        usd_sites["main-shop"]["currency"] = "USD"
        client = RetailCRMClient(
            ACCOUNT_URL, API_KEY, currency="RUB", timezone="Europe/Moscow",
            transport=QueueTransport(build_replies(sites=usd_sites)),
        )
        self.assert_safe_error("rcrm_currency_mismatch", client.fetch_snapshot)

        # Unknown status or site -> rcrm_broken_reference.
        for bad_order in (
            make_order(201, site="unknown-site", status="new"),
            make_order(202, site="main-shop", status="unknown-status"),
        ):
            client = RetailCRMClient(
                ACCOUNT_URL, API_KEY, currency="RUB", timezone="Europe/Moscow",
                transport=QueueTransport(build_replies(orders=[bad_order])),
            )
            self.assert_safe_error("rcrm_broken_reference", client.fetch_snapshot)

        # Duplicate order ID -> rcrm_duplicate_id.
        dup_orders = [make_order(301), make_order(301)]
        client = RetailCRMClient(
            ACCOUNT_URL, API_KEY, currency="RUB", timezone="Europe/Moscow",
            transport=QueueTransport(build_replies(orders=dup_orders)),
        )
        self.assert_safe_error("rcrm_duplicate_id", client.fetch_snapshot)

        # Exact money rejections (negative, >2 fractional digits, non-numeric, overflow).
        for bad_money in ("-10.00", "12.345", "abc", True, "92233720368547758.08"):
            client = RetailCRMClient(
                ACCOUNT_URL, API_KEY, currency="RUB", timezone="Europe/Moscow",
                transport=QueueTransport(build_replies(orders=[make_order(401, total_summ=bad_money)])),
            )
            self.assert_safe_error("rcrm_invalid_money", client.fetch_snapshot)

        # Sum overflow across two valid orders -> rcrm_invalid_money.
        overflow_orders = [
            make_order(410, total_summ="92233720368547758.07"),
            make_order(411, total_summ="0.01"),
        ]
        client = RetailCRMClient(
            ACCOUNT_URL, API_KEY, currency="RUB", timezone="Europe/Moscow",
            transport=QueueTransport(build_replies(orders=overflow_orders)),
        )
        self.assert_safe_error("rcrm_invalid_money", client.fetch_snapshot)

    def test_zero_exception_context_and_cause_across_failure_modes(self):
        # Network URLError containing secret URL/token must never stay chained on BridgeError.
        failing_transport = QueueTransport([
            URLError(f"https://shop.retailcrm.ru?secret={SECRET}"),
            URLError(f"https://shop.retailcrm.ru?secret={SECRET}"),
            URLError(f"https://shop.retailcrm.ru?secret={SECRET}"),
        ])
        with patch("time.sleep", return_value=None):
            client = RetailCRMClient(
                ACCOUNT_URL, API_KEY, currency="RUB", timezone="Europe/Moscow",
                transport=failing_transport,
            )
            self.assert_safe_error("rcrm_network_error", client.fetch_snapshot)

        # Malformed JSON containing secret must not leave JSONDecodeError in __context__.
        bad_json_transport = QueueTransport([(200, {}, f"{{bad json {SECRET}".encode("utf-8"))])
        client = RetailCRMClient(
            ACCOUNT_URL, API_KEY, currency="RUB", timezone="Europe/Moscow",
            transport=bad_json_transport,
        )
        self.assert_safe_error("rcrm_invalid_response", client.fetch_snapshot)

        # Direct in-memory float passed to extract_retailcrm_spine -> rcrm_invalid_money without context.
        raw_float_orders = [
            {
                "id": 101,
                "payments": {"1": {"id": 501, "status": "paid", "amount": 0.29, "paidAt": "2026-11-05 14:20:00"}},
            }
        ]
        self.assert_safe_error(
            "rcrm_invalid_money",
            lambda: extract_retailcrm_spine(
                raw_float_orders,
                currency="RUB",
                source_timezone="Europe/Moscow",
                snapshot_at=SNAPSHOT_AT,
                scope=DOMAIN,
            ),
        )

    def test_live_loopback_http_transport_security_redirects_proxies_and_error_bodies(self):
        state = MockRetailCRMServer()
        server, origin = start_local_server(state)
        try:
            # Ambient HTTP_PROXY / HTTPS_PROXY must be ignored by _stdlib_transport.
            with patch.dict(
                os.environ,
                {
                    "HTTP_PROXY": "http://127.0.0.1:9",
                    "HTTPS_PROXY": "http://127.0.0.1:9",
                    "ALL_PROXY": "http://127.0.0.1:9",
                    "http_proxy": "http://127.0.0.1:9",
                },
            ):
                bind_retailcrm(
                    self.root,
                    "rcrmshop",
                    self.default_settings(account_url=origin),
                    self.default_credentials(account_url=origin),
                    loopback_http=True,
                )
                pub = sync_retailcrm(self.root, "rcrmshop", loopback_http=True)
                self.assertEqual(pub["deal_count"], 4)
                self.assertEqual(pub["source"], "retailcrm")

                # Header-only auth verified on actual HTTP socket requests.
                self.assertTrue(state.requests)
                for _, _, req_headers, query in state.requests:
                    self.assertEqual(req_headers.get("x-api-key"), API_KEY)
                    self.assertNotIn("apikey", query.lower())
                    self.assertNotIn(API_KEY, query)

                # Omitted /reference/sites permission (403) falls back to 'default' pipeline.
                state.mode = "sites_forbidden"
                pub_fallback = sync_retailcrm(self.root, "rcrmshop", loopback_http=True)
                self.assertEqual(pub_fallback["pipeline_count"], 1)
                self.assertEqual(pub_fallback["deal_count"], 4)

                # Redirect (302) rejected immediately; previous snapshot preserved.
                before_bytes = analytics_path(self.root, "rcrmshop").read_bytes()
                state.mode = "redirect"
                self.assert_safe_error(
                    "rcrm_redirect_rejected",
                    lambda: sync_retailcrm(self.root, "rcrmshop", loopback_http=True),
                )
                self.assertEqual(analytics_path(self.root, "rcrmshop").read_bytes(), before_bytes)

                # 401 and 403 error bodies with SECRET are never read or leaked.
                state.mode = None
                state.api_key = "rotated_on_server"
                self.assert_safe_error(
                    "rcrm_authorization_failed",
                    lambda: sync_retailcrm(self.root, "rcrmshop", loopback_http=True),
                )
                state.api_key = API_KEY
                state.mode = "forbidden_all"
                self.assert_safe_error(
                    "rcrm_access_denied",
                    lambda: sync_retailcrm(self.root, "rcrmshop", loopback_http=True),
                )

                # Oversized response (> MAX_BODY) rejected cleanly.
                state.mode = "oversized"
                self.assert_safe_error(
                    "rcrm_response_too_large",
                    lambda: sync_retailcrm(self.root, "rcrmshop", loopback_http=True),
                )
                self.assertEqual(analytics_path(self.root, "rcrmshop").read_bytes(), before_bytes)
        finally:
            server.shutdown()
            server.server_close()

    def test_end_to_end_vitrine_share_analyst_money_spine_runtime_doctor_and_backup(self):
        bind_res = bind_retailcrm(
            self.root,
            "shop",
            self.default_settings(),
            self.default_credentials(),
        )
        self.assertTrue(bind_res["bound"])
        self.assertEqual(bind_res["scope"], DOMAIN)

        # Immutable identity cannot change even with update=True; won_groups can update with update=True.
        self.assert_safe_error(
            "rcrm_binding_mismatch",
            lambda: bind_retailcrm(
                self.root,
                "shop",
                self.default_settings(currency="USD"),
                self.default_credentials(),
                update=True,
            ),
        )
        self.assert_safe_error(
            "rcrm_account_mismatch",
            lambda: bind_retailcrm(
                self.root,
                "shop",
                self.default_settings(),
                self.default_credentials(account_url="https://other.retailcrm.ru"),
                update=True,
            ),
        )
        bind_retailcrm(
            self.root,
            "shop",
            self.default_settings(won_groups=["complete", "delivered"]),
            self.default_credentials(),
            update=True,
        )

        # Configure runtime, run_once, verify analytics, publish share, query via Analyst.
        initialize_runtime(self.root, "shop", mode="retailcrm", interval_seconds=600)
        status = run_once(self.root, "shop", transport=QueueTransport(build_replies()))
        self.assertEqual(status["phase"], "ready")
        self.assertEqual(status["deal_count"], 4)

        db_path = analytics_path(self.root, "shop")
        self.assertNotIn(SECRET.encode("utf-8"), db_path.read_bytes())
        self.assertNotIn(API_KEY.encode("utf-8"), db_path.read_bytes())

        verified = verify_analytics(db_path)
        self.assertEqual(verified["source"], "retailcrm")
        self.assertEqual(verified["deal_count"], 4)

        share_dir = Path(self._tmp.name) / "shared-shop"
        shared = publish_share(self.root, "shop", share_dir)
        self.assertEqual(shared["status"], "published")
        shared_db = share_dir / "analytics.sqlite3"
        self.assertNotIn(SECRET.encode("utf-8"), shared_db.read_bytes())

        analyst = Analyst(shared_db)
        self.assertEqual(analyst.schema()["snapshot"]["source"], "retailcrm")
        outcomes_q = analyst.query(
            "SELECT s.outcome, COUNT(*), SUM(d.budget_minor) "
            "FROM deals d JOIN stages s ON s.stage_key = d.stage_key "
            "GROUP BY s.outcome ORDER BY s.outcome"
        )
        self.assertEqual(
            outcomes_q["rows"],
            [
                ["lost", 1, 0],
                ["open", 1, 300000],
                ["won", 2, 1650025],
            ],
        )

        # Extract embedded payments (both dict-keyed and list-formatted!) -> Money Spine + reconcile!
        raw_orders_parsed = json.loads(json.dumps(ORDERS), parse_float=Decimal)
        spine_payload = extract_retailcrm_spine(
            raw_orders_parsed,
            currency="RUB",
            source_timezone="Europe/Moscow",
            snapshot_at=SNAPSHOT_AT,
            scope=DOMAIN,
        )
        self.assertNotIn(SECRET, json.dumps(spine_payload))
        self.assertEqual(len(spine_payload["payments"]), 2)
        spine_res = ingest_spine(self.root, "shop", spine_payload)
        self.assertEqual(spine_res["payment_count"], 2)
        self.assertNotIn(SECRET.encode("utf-8"), spine_path(self.root, "shop").read_bytes())

        # Also verify extract_retailcrm_spine works directly on a fetched snapshot dict!
        snap_client = RetailCRMClient(
            ACCOUNT_URL, API_KEY, currency="RUB", timezone="Europe/Moscow",
            transport=QueueTransport(build_replies()),
        )
        snap = snap_client.fetch_snapshot()
        spine_from_snap = extract_retailcrm_spine(
            snap,
            currency="RUB",
            source_timezone="Europe/Moscow",
            snapshot_at=SNAPSHOT_AT,
            scope=DOMAIN,
        )
        self.assertEqual(spine_from_snap["payments"], spine_payload["payments"])

        rec = reconcile_won_vs_paid(db_path)
        # Order 101 is won & paid (4500.00); Order 103 is won & unpaid; Order 102 is open & paid (1500.00); Order 104 is lost & unpaid.
        self.assertEqual(rec["won_deals_total"], 2)
        self.assertEqual(rec["paid_deals_total"], 2)
        self.assertEqual(rec["won_and_paid_count"], 1)
        self.assertEqual(rec["won_unpaid_count"], 1)
        self.assertEqual(rec["paid_not_won_count"], 1)
        self.assertEqual(rec["paid_not_won"]["open"], 1)
        self.assertEqual(rec["net_paid_minor"], 600000)

        # Doctor and Backup/Restore roundtrip (verifies retailcrm.json compatibility).
        doc_report = run_doctor(self.root)
        self.assertTrue(doc_report["ok"], doc_report)

        backup_dir = Path(self._tmp.name) / "backups"
        backup_dir.mkdir(mode=0o700)
        archive = backup_dir / "shop.tar"
        b_res = backup_tenant(self.root, "shop", archive)
        self.assertEqual(b_res["mode"], "retailcrm")
        self.assertTrue(b_res["requires_authorization"])
        self.assertNotIn(API_KEY.encode("utf-8"), archive.read_bytes())

        restored_root = Path(self._tmp.name) / "restored"
        r_res = restore_tenant(archive, restored_root, expected_tenant="shop", expected_mode="retailcrm")
        self.assertEqual(r_res["source"], "retailcrm")
        self.assertEqual(runtime_status(restored_root, "shop")["phase"], "waiting_authorization")

    def test_cross_source_isolation_and_relative_state_path_uri_safety(self):
        # 1. Existing amoCRM vitrine blocks bind_retailcrm and publish_snapshot even with relative --state!
        cwd_before = os.getcwd()
        try:
            os.chdir(self._tmp.name)
            rel_amo = Path("rel-amo-state")
            ingest_snapshot(rel_amo, "sharedtenant", synthetic_snapshot())

            self.assert_safe_error(
                "rcrm_tenant_in_use",
                lambda: bind_retailcrm(
                    rel_amo,
                    "sharedtenant",
                    self.default_settings(),
                    self.default_credentials(),
                ),
            )

            snap = RetailCRMClient(
                ACCOUNT_URL, API_KEY, currency="RUB", timezone="Europe/Moscow",
                transport=QueueTransport(build_replies()),
            ).fetch_snapshot()
            self.assert_safe_error(
                "rcrm_tenant_in_use",
                lambda: publish_snapshot(rel_amo, "sharedtenant", snap),
            )

            # 2. Full bind + sync + re-sync + publish_snapshot over a RELATIVE --state path!
            rel_rcrm = Path("rel-rcrm-state")
            bind_retailcrm(
                rel_rcrm,
                "relshop",
                self.default_settings(),
                self.default_credentials(),
            )
            res1 = sync_retailcrm(
                rel_rcrm,
                "relshop",
                transport=QueueTransport(build_replies()),
            )
            self.assertEqual(res1["deal_count"], 4)
            # Re-bind with update=True and re-publish over relative path exercises existing_db.absolute().as_uri().
            bind_retailcrm(
                rel_rcrm,
                "relshop",
                self.default_settings(),
                self.default_credentials(),
                update=True,
            )
            res2 = publish_snapshot(rel_rcrm, "relshop", snap)
            self.assertEqual(res2["deal_count"], 4)
        finally:
            os.chdir(cwd_before)

        # 3. Foreign private markers (e.g. yclients.json or b24.json) block retailcrm operations.
        foreign_priv = private_directory(self.root, "foreigntenant")
        write_private_json(foreign_priv / "yclients.json", {"version": 1})
        self.assert_safe_error(
            "rcrm_tenant_in_use",
            lambda: bind_retailcrm(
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
        self.assert_safe_error("private_file_invalid", lambda: sync_retailcrm(self.root, "corrupttenant"))

    def test_snapshot_mutations_retries_rate_limits_total_body_and_cli(self):
        from io import StringIO
        from machine_bridge.cli import main as cli_main
        import machine_bridge.retailcrm as rcrm_mod

        # Invalid tenant names and unbound sync.
        for bad_tenant in ("../evil", "UpperTenant", "", "1startsdigit"):
            self.assert_safe_error(
                "rcrm_invalid_tenant",
                lambda t=bad_tenant: sync_retailcrm(self.root, t),
            )
        self.assert_safe_error("rcrm_not_bound", lambda: sync_retailcrm(self.root, "unbound"))

        # Transient 429 & 503 recover within MAX_GET_RETRIES; persistent 429 fails cleanly.
        base_replies = build_replies()
        retry_ok = [(429, {}, b""), (503, {}, b""), *base_replies]
        with patch("time.sleep", return_value=None):
            snap = RetailCRMClient(
                ACCOUNT_URL, API_KEY, currency="RUB", timezone="Europe/Moscow",
                transport=QueueTransport(retry_ok),
            ).fetch_snapshot()
        self.assertEqual(len(snap["deals"]), 4)

        with patch("time.sleep", return_value=None):
            client_429 = RetailCRMClient(
                ACCOUNT_URL, API_KEY, currency="RUB", timezone="Europe/Moscow",
                transport=QueueTransport([(429, {}, b"")] * 5),
            )
            self.assert_safe_error("rcrm_temporarily_unavailable", client_429.fetch_snapshot)

        # MAX_TOTAL_BODY cap across requests -> rcrm_snapshot_too_large.
        with patch.object(rcrm_mod, "MAX_TOTAL_BODY", 120):
            client_cap = RetailCRMClient(
                ACCOUNT_URL, API_KEY, currency="RUB", timezone="Europe/Moscow",
                transport=QueueTransport(build_replies()),
            )
            self.assert_safe_error("rcrm_snapshot_too_large", client_cap.fetch_snapshot)

        # Backdated statusUpdatedAt < createdAt on won order -> rcrm_invalid_dates.
        backdated = [
            make_order(
                501,
                status="complete",
                created_at="2026-11-10 12:00:00",
                status_updated_at="2026-11-09 12:00:00",
            )
        ]
        client_bd = RetailCRMClient(
            ACCOUNT_URL, API_KEY, currency="RUB", timezone="Europe/Moscow",
            transport=QueueTransport(build_replies(orders=backdated)),
        )
        self.assert_safe_error("rcrm_invalid_dates", client_bd.fetch_snapshot)

        # Bind tenant and test direct publish_snapshot adversarial mutations + rollback preservation.
        bind_retailcrm(self.root, "mutshop", self.default_settings(), self.default_credentials())
        pub_ok = publish_snapshot(self.root, "mutshop", snap)
        self.assertEqual(pub_ok["deal_count"], 4)
        good_bytes = analytics_path(self.root, "mutshop").read_bytes()

        mutations = [
            (lambda s: s.update(complete=False), "rcrm_incomplete_snapshot"),
            (lambda s: s.update(source="amocrm"), "rcrm_invalid_snapshot"),
            (lambda s: s.update(domain="other.retailcrm.ru", scope="other.retailcrm.ru"), "rcrm_account_mismatch"),
            (lambda s: s.update(currency="USD"), "rcrm_currency_mismatch"),
            (lambda s: s.update(timezone="Asia/Tokyo"), "rcrm_timezone_mismatch"),
            (lambda s: s["deals"][1].update(closed_at=s["deals"][1]["updated_at"]), "rcrm_invalid_dates"),
            (lambda s: s["deals"][0].update(updated_at=s["deals"][0]["created_at"] - 1), "rcrm_invalid_dates"),
            (lambda s: s["deals"].append(dict(s["deals"][0])), "rcrm_duplicate_id"),
            (lambda s: s["deals"][0].update(stage_id="nonexistent"), "rcrm_broken_reference"),
        ]
        for mutator, expected_code in mutations:
            candidate = copy.deepcopy(snap)
            mutator(candidate)
            self.assert_safe_error(
                expected_code,
                lambda c=candidate: publish_snapshot(self.root, "mutshop", c),
            )
            self.assertEqual(analytics_path(self.root, "mutshop").read_bytes(), good_bytes)

        # Money Spine duplicate payment ID & future paidAt > snapshot_at rejected.
        dup_pay_orders = [
            {"id": 1, "payments": [{"id": 900, "status": "paid", "amount": "10.00", "paidAt": "2026-11-05 10:00:00"}]},
            {"id": 2, "payments": [{"id": 900, "status": "paid", "amount": "20.00", "paidAt": "2026-11-05 11:00:00"}]},
        ]
        self.assert_safe_error(
            "rcrm_duplicate_id",
            lambda: extract_retailcrm_spine(
                dup_pay_orders,
                currency="RUB",
                source_timezone="Europe/Moscow",
                snapshot_at=SNAPSHOT_AT,
                scope=DOMAIN,
            ),
        )
        future_pay_orders = [
            {"id": 1, "payments": [{"id": 901, "status": "paid", "amount": "10.00", "paidAt": "2026-11-25 10:00:00"}]},
        ]
        self.assert_safe_error(
            "rcrm_invalid_dates",
            lambda: extract_retailcrm_spine(
                future_pay_orders,
                currency="RUB",
                source_timezone="Europe/Moscow",
                snapshot_at=SNAPSHOT_AT,
                scope=DOMAIN,
            ),
        )

        # CLI rcrm-bind & rcrm-import roundtrip.
        cfg_file = Path(self._tmp.name) / "rcrm-settings.json"
        cred_file = Path(self._tmp.name) / "rcrm-creds.json"
        snap_file = Path(self._tmp.name) / "rcrm-snap.json"
        cfg_file.write_text(json.dumps(self.default_settings()), encoding="utf-8")
        cred_file.write_text(json.dumps(self.default_credentials()), encoding="utf-8")
        snap_file.write_text(json.dumps(snap), encoding="utf-8")
        cli_state = Path(self._tmp.name) / "cli-state"

        with patch("sys.stdout", new_callable=StringIO):
            self.assertEqual(
                cli_main([
                    "rcrm-bind", "--state", str(cli_state), "--tenant", "clishop",
                    "--settings", str(cfg_file), "--credentials", str(cred_file),
                ]),
                0,
            )
            self.assertEqual(
                cli_main([
                    "rcrm-import", "--state", str(cli_state), "--tenant", "clishop",
                    "--file", str(snap_file),
                ]),
                0,
            )
        self.assertEqual(verify_analytics(analytics_path(cli_state, "clishop"))["deal_count"], 4)


if __name__ == "__main__":
    unittest.main()
