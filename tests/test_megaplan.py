from __future__ import annotations

import ast
from contextlib import closing
import copy
from decimal import Decimal
import fcntl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.parse import unquote

from machine_bridge.analyst import Analyst
from machine_bridge.core import (
    MAX_INTEGER, MAX_LEADS, MAX_PIPELINES, MAX_STAGES_PER_PIPELINE,
    analytics_path, foreign_private_files, ingest_snapshot, private_directory,
)
from machine_bridge.demo import synthetic_snapshot
from machine_bridge.doctor import run_doctor
from machine_bridge.errors import BridgeError
import machine_bridge.megaplan as megaplan_mod
from machine_bridge.megaplan import (
    BINDING_FILE, CREDENTIALS_FILE, MAX_BODY, MAX_PAGES, MAX_TOTAL_BODY,
    PAGE_LIMIT, SOURCE, MegaplanClient, bind_megaplan, extract_megaplan_spine,
    load_megaplan_settings, publish_snapshot, sync_megaplan,
)
from machine_bridge.money_spine import ingest_spine, reconcile_won_vs_paid, spine_path
from machine_bridge.private_files import read_private_json, write_private_json
from machine_bridge.runtime import _lock as runtime_lock
from machine_bridge.share import publish_share, verify_analytics

HOST = "company.megaplan.ru"
ACCOUNT_URL = f"https://{HOST}"
TOKEN = "SYNTHETIC_MEGAPLAN_BEARER_TOKEN_9911"
SECRET_PII = "SYNTHETIC_PII_IVANOV_+79990001122_INN7701"

PROGRAMS = [
    {
        "contentType": "Program",
        "id": "1",
        "name": SECRET_PII,
        "description": SECRET_PII,
        "states": [
            {"contentType": "ProgramState", "id": "10", "name": SECRET_PII, "position": 10, "type": "initial", "result": None},
            {"contentType": "ProgramState", "id": "11", "name": SECRET_PII, "position": 20, "stateType": "intermediate"},
            {"contentType": "ProgramState", "id": "12", "name": SECRET_PII, "position": 30, "type": "final", "result": "positive"},
            {"contentType": "ProgramState", "id": "13", "name": SECRET_PII, "position": 40, "type": "final", "result": "negative"},
        ],
    },
    {
        "contentType": "DealProgram",
        "id": "2",
        "name": SECRET_PII,
        "statuses": [
            {"contentType": "State", "id": "20", "name": SECRET_PII, "sort": "5", "type": "regular"},
            {"contentType": "State", "id": "21", "name": SECRET_PII, "sort": "15", "result": "won"},
            {"contentType": "State", "id": "22", "name": SECRET_PII, "sort": "25", "stateType": "cancel"},
        ],
    },
]


def make_deal(
    deal_id: int | str,
    program_id: str = "1",
    state_id: str = "10",
    *,
    created={"contentType": "DateTime", "value": "2026-11-01T10:00:00Z"},
    updated={"contentType": "DateTime", "value": "2026-11-02T12:00:00Z"},
    close_time=None,
    state_updated=None,
    final_price=None,
    price=None,
):
    payload = {
        "contentType": "Deal",
        "id": str(deal_id),
        "program": {"contentType": "Program", "id": str(program_id), "name": SECRET_PII},
        "state": {"contentType": "ProgramState", "id": str(state_id), "name": SECRET_PII},
        "timeCreated": copy.deepcopy(created),
        "timeUpdated": copy.deepcopy(updated),
        "name": f"Deal {SECRET_PII}",
        "description": f"Notes {SECRET_PII}",
        "contractor": {"contentType": "ContractorHuman", "id": "77", "name": SECRET_PII, "phones": [SECRET_PII]},
        "manager": {"contentType": "Employee", "id": "3", "name": SECRET_PII},
        "auditors": [{"contentType": "Employee", "id": "4", "name": SECRET_PII}],
        "comments": [{"text": SECRET_PII}],
        "customFields": {"Category1000055CustomFieldInn": SECRET_PII},
    }
    if close_time is not None:
        payload["closeTime"] = copy.deepcopy(close_time)
    if state_updated is not None:
        payload["stateTimeUpdated"] = copy.deepcopy(state_updated)
    if final_price is not None:
        payload["finalPrice"] = copy.deepcopy(final_price)
    if price is not None:
        payload["price"] = copy.deepcopy(price)
    return payload


DEALS = [
    # 101: open deal with DateTime envelopes + Money finalPrice
    make_deal(
        101, "1", "10",
        created={"contentType": "DateTime", "value": "2026-11-01T10:00:00Z"},
        updated={"contentType": "DateTime", "value": "2026-11-02T10:00:00Z"},
        state_updated={"contentType": "DateTime", "value": "2026-11-02T09:00:00Z"},
        final_price={"contentType": "Money", "currency": "RUB", "value": 1500.50},
        price={"contentType": "Money", "currency": "RUB", "value": 2000.00},
    ),
    # 104: won deal with plain ISO-8601 +03:00 strings and closeTime
    make_deal(
        104, "1", "12",
        created="2026-11-03T12:00:00+03:00",
        updated="2026-11-05T15:00:00+03:00",
        close_time={"contentType": "DateTime", "value": "2026-11-05T14:00:00+03:00"},
        final_price={"contentType": "Money", "currency": "RUB", "value": 10000},
    ),
    # 105: lost deal falling back to stateTimeUpdated and price.valueInMain
    make_deal(
        105, "1", "13",
        created="2026-11-04T08:00:00Z",
        updated="2026-11-06T09:30:00Z",
        state_updated={"contentType": "DateTime", "value": "2026-11-06T09:00:00Z"},
        price={"contentType": "Money", "currency": "RUB", "valueInMain": 750.25},
    ),
    # 108: won deal in program 2 with None price -> 0 minor units
    make_deal(
        108, "2", "21",
        created="2026-11-05T10:00:00Z",
        updated="2026-11-05T18:00:00Z",
        close_time="2026-11-05",
        final_price=None,
        price=None,
    ),
    # 110: open deal in program 2 (with zero Money object without currency)
    make_deal(
        110, "2", "20",
        created="2026-11-06T10:00:00.250Z",
        updated="2026-11-07T13:00:00+0300",
        final_price={"contentType": "Money", "value": 0},
    ),
]


def json_reply(document: dict, status: int = 200) -> tuple[int, dict, bytes]:
    return status, {"Content-Type": "application/json"}, json.dumps(document).encode("utf-8")


class QueueTransport:
    def __init__(self, replies):
        self.replies = list(replies)
        self.requests: list[tuple[str, str, dict, bytes | None, int, int]] = []

    def __call__(self, method, url, headers, body, timeout, max_body):
        self.requests.append((method, url, dict(headers), body, timeout, max_body))
        if not self.replies:
            raise AssertionError(f"Unexpected extra HTTP call: {method} {url}")
        item = self.replies.pop(0)
        if isinstance(item, BaseException):
            raise item
        if callable(item):
            return item(method, url, headers, body, timeout, max_body)
        return item


class MockMegaplanServer:
    """Real loopback HTTP server implementing Мегаплан REST API v3 conventions."""

    def __init__(self, *, page_size: int = 2):
        self.token = TOKEN
        self.programs = copy.deepcopy(PROGRAMS)
        self.deals = copy.deepcopy(DEALS)
        self.page_size = page_size
        self.requests: list[tuple[str, str, dict]] = []
        self.forced_responses: list[tuple[int, dict, bytes]] = []
        self.error_body_reads = 0
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.origin = ""

    def __enter__(self):
        state = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                state.requests.append((self.command, self.path, hdrs))
                if state.forced_responses:
                    code, extra_headers, payload = state.forced_responses.pop(0)
                    self.send_response(code)
                    for hk, hv in extra_headers.items():
                        self.send_header(hk, hv)
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    if payload:
                        try:
                            self.wfile.write(payload)
                        except BrokenPipeError:
                            pass
                    return

                if hdrs.get("authorization") != f"Bearer {state.token}":
                    err = json.dumps({"meta": {"status": 401, "errors": [{"message": SECRET_PII}]}}).encode()
                    self.send_response(401)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(err)))
                    self.end_headers()
                    self.wfile.write(err)
                    return

                if self.path == "/api/v3/dealProgram":
                    body = json.dumps({"meta": {"status": 200}, "data": state.programs}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if self.path.startswith("/api/v3/deal?"):
                    raw_qs = self.path.split("?", 1)[1]
                    query = json.loads(unquote(raw_qs))
                    after_id = None
                    if "pageAfter" in query:
                        after_id = int(query["pageAfter"]["id"])
                    remaining = [
                        d for d in state.deals
                        if after_id is None or int(d["id"]) > after_id
                    ]
                    eff_size = min(int(query.get("limit", 100)), state.page_size)
                    batch = remaining[:eff_size]
                    has_more = len(remaining) > len(batch)
                    body = json.dumps({
                        "meta": {
                            "status": 200,
                            "pagination": {"count": len(state.deals), "hasMore": has_more},
                        },
                        "data": batch,
                    }).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                self.send_response(404)
                self.end_headers()

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = self._server.server_address[1]
        self.origin = f"http://127.0.0.1:{port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2)


class MegaplanAdapterTests(unittest.TestCase):
    def assert_safe_error(self, expected_code: str, fn) -> BridgeError:
        with self.assertRaises(BridgeError) as ctx:
            fn()
        err = ctx.exception
        self.assertEqual(err.code, expected_code)
        self.assertEqual(str(err), expected_code)
        self.assertEqual(err.args, (expected_code,))
        self.assertIsNone(err.__context__, f"Expected __context__ is None for {expected_code}, got {err.__context__!r}")
        self.assertIsNone(err.__cause__, f"Expected __cause__ is None for {expected_code}, got {err.__cause__!r}")
        for forbidden in (TOKEN, SECRET_PII, HOST, "megaplan.ru", "Bearer"):
            self.assertNotIn(forbidden, repr(err))
        return err

    def test_ast_zero_raises_inside_except_blocks(self):
        source_path = Path(megaplan_mod.__file__)
        tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=str(source_path))
        violations = []
        for node in ast.walk(tree):
            if isinstance(node, ast.ExceptHandler):
                for child in ast.walk(node):
                    if isinstance(child, ast.Raise):
                        violations.append(f"Line {child.lineno}: raise inside except handler")
                    if (isinstance(child, ast.Call)
                            and isinstance(child.func, ast.Name)
                            and child.func.id == "_fail"):
                        violations.append(f"Line {child.lineno}: _fail() inside except handler")
        self.assertEqual(violations, [])

    def test_load_megaplan_settings_normalizes_and_rejects_bad_inputs(self):
        normalized = load_megaplan_settings({
            "version": 1,
            "account_url": "https://Company.Megaplan.RU/",
            "currency": "RUB",
            "source_timezone": "Europe/Moscow",
            "outcomes": {"won": [12, "2:21"], "lost": ["13"], "open": []},
        })
        self.assertEqual(normalized, {
            "version": 1,
            "account_url": "https://company.megaplan.ru",
            "domain": "company.megaplan.ru",
            "scope": "company.megaplan.ru",
            "currency": "RUB",
            "source_timezone": "Europe/Moscow",
            "outcomes": {"won": ["12", "2:21"], "lost": ["13"], "open": []},
        })
        # Idempotent re-loading (critical for money_spine._verify_private_binding & sync_megaplan)
        self.assertEqual(load_megaplan_settings(normalized), normalized)

        # Bare hostname and custom HTTPS port
        bare = load_megaplan_settings({
            "version": 1,
            "account_url": "box.company.ru",
            "currency": "USD",
            "source_timezone": "UTC",
        })
        self.assertEqual(bare["account_url"], "https://box.company.ru")
        self.assertEqual(bare["domain"], "box.company.ru")
        self.assertEqual(bare["scope"], "box.company.ru")
        self.assertEqual(bare["outcomes"], {"won": [], "lost": [], "open": []})

        boxed = load_megaplan_settings({
            "version": 1,
            "account_url": "https://box.company.ru:8443/",
            "currency": "EUR",
            "source_timezone": "UTC",
        })
        self.assertEqual(boxed["account_url"], "https://box.company.ru:8443")
        self.assertEqual(boxed["domain"], "box.company.ru")
        self.assertEqual(boxed["scope"], "box.company.ru")

        # Loopback HTTP strictly limited to 127.0.0.1 when loopback_http=True
        loop = load_megaplan_settings({
            "version": 1,
            "account_url": "http://127.0.0.1:18080/",
            "currency": "RUB",
            "source_timezone": "Europe/Moscow",
        }, loopback_http=True)
        self.assertEqual((loop["account_url"], loop["domain"], loop["scope"]),
                         ("http://127.0.0.1:18080", "127.0.0.1", "127.0.0.1"))

        bad_urls = [
            ("http://company.megaplan.ru", True),
            ("http://127.0.0.1:18080", False),
            ("http://127.0.0.2:18080", True),
            ("http://localhost:18080", True),
            ("https://localhost", False),
            ("ftp://company.megaplan.ru", False),
            ("https://user:pass@company.megaplan.ru", False),
            ("https://company.megaplan.ru/api/v3", False),
            ("https://company.megaplan.ru?token=1", False),
            ("https://company.megaplan.ru#frag", False),
            ("https://999.0.0.1", False),
            ("", False),
            (None, False),
        ]
        for bad_url, allow_loop in bad_urls:
            with self.subTest(bad_url=bad_url, allow_loop=allow_loop):
                self.assert_safe_error("mp_invalid_account_url", lambda u=bad_url, l=allow_loop: load_megaplan_settings({
                    "version": 1,
                    "account_url": u,
                    "currency": "RUB",
                    "source_timezone": "Europe/Moscow",
                }, loopback_http=l))

        for bad_currency in ("KZT", "BYN", "rub", "", None, 643):
            self.assert_safe_error("mp_unsupported_currency", lambda c=bad_currency: load_megaplan_settings({
                "version": 1,
                "account_url": ACCOUNT_URL,
                "currency": c,
                "source_timezone": "Europe/Moscow",
            }))

        for bad_tz in ("Mars/Phobos", "MSK", "", None, 3):
            self.assert_safe_error("mp_invalid_timezone", lambda z=bad_tz: load_megaplan_settings({
                "version": 1,
                "account_url": ACCOUNT_URL,
                "currency": "RUB",
                "source_timezone": z,
            }))

        bad_settings = [
            "not-a-dict",
            {"version": 2, "account_url": ACCOUNT_URL, "currency": "RUB", "source_timezone": "UTC"},
            {"version": True, "account_url": ACCOUNT_URL, "currency": "RUB", "source_timezone": "UTC"},
            {"version": 1, "account_url": ACCOUNT_URL, "currency": "RUB"},
            {"version": 1, "account_url": ACCOUNT_URL, "currency": "RUB", "source_timezone": "UTC", "extra": 1},
            {"version": 1, "account_url": ACCOUNT_URL, "currency": "RUB", "source_timezone": "UTC", "domain": "other.megaplan.ru"},
            {"version": 1, "account_url": ACCOUNT_URL, "currency": "RUB", "source_timezone": "UTC", "scope": "other.megaplan.ru"},
            {"version": 1, "account_url": ACCOUNT_URL, "currency": "RUB", "source_timezone": "UTC",
             "outcomes": {"won": ["10"], "lost": ["10"]}},
            {"version": 1, "account_url": ACCOUNT_URL, "currency": "RUB", "source_timezone": "UTC",
             "outcomes": {"won": ["10", "10"]}},
            {"version": 1, "account_url": ACCOUNT_URL, "currency": "RUB", "source_timezone": "UTC",
             "outcomes": {"won": [True]}},
            {"version": 1, "account_url": ACCOUNT_URL, "currency": "RUB", "source_timezone": "UTC",
             "outcomes": {"unknown_bucket": ["10"]}},
        ]
        for doc in bad_settings:
            with self.subTest(doc=doc):
                self.assert_safe_error("mp_settings_invalid", lambda d=doc: load_megaplan_settings(d))

    def test_api_v3_traversal_urlencoded_json_cursor_and_pii_stripping(self):
        # Verify exact URL-encoded JSON query string with PAGE_LIMIT=100 across 2 pages via hasMore
        page1 = DEALS[:2]  # ends at id "104" -> let's also test id "105" cursor explicitly!
        page1_through_105 = DEALS[:3]  # ids 101, 104, 105
        page2_rest = DEALS[3:]         # ids 108, 110
        transport = QueueTransport([
            json_reply({"meta": {"status": 200}, "data": PROGRAMS}),
            json_reply({
                "meta": {"status": 200, "pagination": {"count": 5, "hasMore": True}},
                "data": page1_through_105,
            }),
            json_reply({
                "meta": {"status": 200, "pagination": {"count": 5, "hasMore": False}},
                "data": page2_rest,
            }),
        ])
        client = MegaplanClient(
            ACCOUNT_URL,
            TOKEN,
            currency="RUB",
            timezone="Europe/Moscow",
            transport=transport,
        )
        self.assertEqual(repr(client), f"<MegaplanClient host={HOST!r}>")
        self.assertNotIn(TOKEN, repr(client))

        snapshot = client.fetch_snapshot()
        self.assertEqual(len(transport.requests), 3)
        self.assertEqual(transport.requests[0][0], "GET")
        self.assertEqual(transport.requests[0][1], f"{ACCOUNT_URL}/api/v3/dealProgram")
        self.assertEqual(transport.requests[0][2]["Authorization"], f"Bearer {TOKEN}")
        self.assertEqual(
            transport.requests[1][1],
            f"{ACCOUNT_URL}/api/v3/deal?%7B%22limit%22%3A100%7D",
        )
        self.assertEqual(
            transport.requests[2][1],
            f"{ACCOUNT_URL}/api/v3/deal?%7B%22limit%22%3A100%2C%22pageAfter%22%3A%7B%22contentType%22%3A%22Deal%22%2C%22id%22%3A%22105%22%7D%7D",
        )

        # Verify PII never enters snapshot
        serialized = json.dumps(snapshot)
        self.assertNotIn(SECRET_PII, serialized)
        self.assertNotIn(TOKEN, serialized)

        self.assertEqual(snapshot["source"], "megaplan")
        self.assertIs(snapshot["complete"], True)
        self.assertEqual(snapshot["domain"], HOST)
        self.assertEqual(snapshot["scope"], HOST)
        self.assertEqual(snapshot["currency"], "RUB")
        self.assertEqual(snapshot["timezone"], "Europe/Moscow")

        by_id = {d["id"]: d for d in snapshot["deals"]}
        self.assertEqual(sorted(by_id), ["101", "104", "105", "108", "110"])
        # 101: open -> closed_at is None despite stateTimeUpdated, finalPrice=1500.50 -> 150050
        self.assertIsNone(by_id["101"]["closed_at"])
        self.assertEqual(by_id["101"]["budget_minor"], 150050)
        # 104: won -> closeTime used, 10000 -> 1000000
        self.assertEqual(by_id["104"]["closed_at"], 1793876400)
        self.assertEqual(by_id["104"]["budget_minor"], 1_000_000)
        # 105: lost -> fallback to stateTimeUpdated, valueInMain 750.25 -> 75025
        self.assertEqual(by_id["105"]["closed_at"], 1793955600)
        self.assertEqual(by_id["105"]["budget_minor"], 75025)
        # 108: won -> same-day date-only closeTime clamped to created_at, None price -> 0
        self.assertEqual(by_id["108"]["closed_at"], by_id["108"]["created_at"])
        self.assertEqual(by_id["108"]["budget_minor"], 0)
        # 110: open -> 0 minor units
        self.assertEqual(by_id["110"]["budget_minor"], 0)

    def test_program_aliases_semantics_and_explicit_outcome_overrides(self):
        aliased_programs = {
            "programs": [
                {
                    "contentType": "DealProgram",
                    "id": 7,
                    "states": [
                        {"id": 70, "type": "open"},
                        {"id": 71, "result": "win"},
                        {"id": 72, "stateType": "success"},
                        {"id": 73, "result": "lose"},
                        {"id": 74, "type": "lost"},
                        {"id": 75, "stateType": "failure"},
                        {"id": 76, "type": "final"},  # ambiguous without result unless overridden!
                    ],
                }
            ]
        }
        # Without override, bare "final" without positive/negative result rejects
        bad_transport = QueueTransport([json_reply({"data": aliased_programs})])
        self.assert_safe_error(
            "mp_invalid_response",
            lambda: MegaplanClient(ACCOUNT_URL, TOKEN, currency="RUB", timezone="UTC", transport=bad_transport).fetch_snapshot(),
        )

        # With explicit outcomes override, "76" -> "won" and "71" -> "open" override API semantics!
        ok_transport = QueueTransport([
            json_reply({"data": aliased_programs}),
            json_reply({"data": []}),
        ])
        snap = MegaplanClient(
            ACCOUNT_URL,
            TOKEN,
            currency="RUB",
            timezone="UTC",
            outcomes={"won": ["76"], "open": ["7:71"], "lost": []},
            transport=ok_transport,
        ).fetch_snapshot()
        outcomes = {s["id"]: s["outcome"] for s in snap["pipelines"][0]["stages"]}
        self.assertEqual(outcomes, {
            "70": "open",
            "71": "open",  # overridden from "win" -> "open"
            "72": "won",
            "73": "lost",
            "74": "lost",
            "75": "lost",
            "76": "won",   # overridden from bare "final" -> "won"
        })

        # Contradictory terminal semantics without override -> mp_invalid_response
        contradictory = [{"id": "1", "states": [{"id": "10", "type": "won", "result": "negative"}]}]
        self.assert_safe_error(
            "mp_invalid_response",
            lambda: MegaplanClient(
                ACCOUNT_URL, TOKEN, currency="RUB", timezone="UTC",
                transport=QueueTransport([json_reply({"data": contradictory})]),
            ).fetch_snapshot(),
        )

    def test_pagination_monotonicity_and_bounds(self):
        # Full page_limit batch without meta.pagination triggers follow-up pageAfter until < page_limit
        d1 = make_deal(10, "1", "10")
        d2 = make_deal(20, "1", "10")
        t_exact = QueueTransport([
            json_reply({"data": PROGRAMS}),
            json_reply({"data": [d1, d2]}),
            json_reply({"data": []}),
        ])
        snap = MegaplanClient(
            ACCOUNT_URL, TOKEN, currency="RUB", timezone="UTC", page_limit=2, transport=t_exact
        ).fetch_snapshot()
        self.assertEqual([d["id"] for d in snap["deals"]], ["10", "20"])
        self.assertIn("pageAfter", unquote(t_exact.requests[2][1]))

        # Duplicate deal ID across pageAfter cursor -> mp_invalid_pagination
        for second_id in (20, 15):
            t_bad = QueueTransport([
                json_reply({"data": PROGRAMS}),
                json_reply({"data": [d1, d2]}),
                json_reply({"data": [make_deal(second_id, "1", "10")]}),
            ])
            self.assert_safe_error(
                "mp_invalid_pagination",
                lambda tr=t_bad: MegaplanClient(
                    ACCOUNT_URL, TOKEN, currency="RUB", timezone="UTC", page_limit=2, transport=tr
                ).fetch_snapshot(),
            )

        # Duplicate deal ID within the same page -> mp_invalid_pagination
        t_same_page = QueueTransport([
            json_reply({"data": PROGRAMS}),
            json_reply({"data": [d1, make_deal(10, "1", "10")]}),
        ])
        self.assert_safe_error(
            "mp_invalid_pagination",
            lambda: MegaplanClient(
                ACCOUNT_URL, TOKEN, currency="RUB", timezone="UTC", transport=t_same_page
            ).fetch_snapshot(),
        )

        # Empty batch claiming hasMore=True -> mp_invalid_pagination
        t_infinite_empty = QueueTransport([
            json_reply({"data": PROGRAMS}),
            json_reply({"meta": {"status": 200, "pagination": {"hasMore": True}}, "data": []}),
        ])
        self.assert_safe_error(
            "mp_invalid_pagination",
            lambda: MegaplanClient(
                ACCOUNT_URL, TOKEN, currency="RUB", timezone="UTC", transport=t_infinite_empty
            ).fetch_snapshot(),
        )

        # Page limit exceeded -> mp_page_limit
        with patch.object(megaplan_mod, "MAX_PAGES", 3):
            t_pages = QueueTransport([
                json_reply({"data": PROGRAMS}),
                json_reply({"data": [make_deal(1, "1", "10")]}),
                json_reply({"data": [make_deal(2, "1", "10")]}),
                json_reply({"data": [make_deal(3, "1", "10")]}),
            ])
            self.assert_safe_error(
                "mp_page_limit",
                lambda: MegaplanClient(
                    ACCOUNT_URL, TOKEN, currency="RUB", timezone="UTC", page_limit=1, transport=t_pages
                ).fetch_snapshot(),
            )

        # MAX_LEADS exceeded -> mp_snapshot_too_large
        with patch.object(megaplan_mod, "MAX_LEADS", 2):
            t_many = QueueTransport([
                json_reply({"data": PROGRAMS}),
                json_reply({"data": [
                    make_deal(1, "1", "10"),
                    make_deal(2, "1", "10"),
                    make_deal(3, "1", "10"),
                ]}),
            ])
            self.assert_safe_error(
                "mp_snapshot_too_large",
                lambda: MegaplanClient(
                    ACCOUNT_URL, TOKEN, currency="RUB", timezone="UTC", transport=t_many
                ).fetch_snapshot(),
            )

    def test_money_and_datetime_adversarial_envelopes(self):
        def fetch_one(deal_payload):
            tr = QueueTransport([
                json_reply({"data": PROGRAMS}),
                json_reply({"data": [deal_payload]}),
            ])
            return MegaplanClient(
                ACCOUNT_URL, TOKEN, currency="RUB", timezone="Europe/Moscow", transport=tr
            ).fetch_snapshot()["deals"][0]

        # Exact max 63-bit integer money
        d_max = fetch_one(make_deal(
            1, "1", "10",
            final_price={"contentType": "Money", "currency": "RUB", "value": "92233720368547758.07"},
        ))
        self.assertEqual(d_max["budget_minor"], MAX_INTEGER)

        # Empty finalPrice shell falls back to price
        d_shell = fetch_one(make_deal(
            2, "1", "10",
            final_price={"contentType": "Money", "currency": "RUB", "value": None},
            price={"contentType": "Money", "currency": {"contentType": "Currency", "code": "RUB"}, "value": "42.15"},
        ))
        self.assertEqual(d_shell["budget_minor"], 4215)

        # Currency mismatch cases
        mismatch_cases = [
            {"contentType": "Money", "currency": "USD", "value": 100},
            {"contentType": "Money", "currency": "USD", "value": 0},
            {"contentType": "Money", "value": 100},  # amount > 0 with missing currency!
            {"contentType": "Money", "currency": "", "value": 10},
        ]
        for bad_price in mismatch_cases:
            with self.subTest(bad_price=bad_price):
                self.assert_safe_error(
                    "mp_currency_mismatch",
                    lambda p=bad_price: fetch_one(make_deal(1, "1", "10", final_price=p)),
                )

        # Invalid money cases
        invalid_money_cases = [
            {"contentType": "Money", "currency": "RUB", "value": -1},
            {"contentType": "Money", "currency": "RUB", "value": "10.005"},
            {"contentType": "Money", "currency": "RUB", "value": "abc"},
            {"contentType": "Money", "currency": "RUB", "value": True},
            {"contentType": "NotMoney", "currency": "RUB", "value": 10},
            {"arbitrary": "dict"},
            "92233720368547758.08",
        ]
        for bad_money in invalid_money_cases:
            with self.subTest(bad_money=bad_money):
                self.assert_safe_error(
                    "mp_invalid_money",
                    lambda m=bad_money: fetch_one(make_deal(1, "1", "10", final_price=m)),
                )

        # Cumulative total overflow across two deals -> mp_invalid_money
        tr_overflow = QueueTransport([
            json_reply({"data": PROGRAMS}),
            json_reply({"data": [
                make_deal(1, "1", "10", final_price={"contentType": "Money", "currency": "RUB", "value": "92233720368547758.07"}),
                make_deal(2, "1", "10", final_price={"contentType": "Money", "currency": "RUB", "value": "0.01"}),
            ]}),
        ])
        self.assert_safe_error(
            "mp_invalid_money",
            lambda: MegaplanClient(ACCOUNT_URL, TOKEN, currency="RUB", timezone="UTC", transport=tr_overflow).fetch_snapshot(),
        )

        # Invalid DateTime cases
        bad_dates = [
            make_deal(1, "1", "10", created=None),
            make_deal(1, "1", "10", created="2026-11-01T10:00:00"),  # naive without offset
            make_deal(1, "1", "10", created={"contentType": "Wrong", "value": "2026-11-01T10:00:00Z"}),
            make_deal(1, "1", "10", created="1999-12-31T23:59:59Z"),
            make_deal(1, "1", "10", created="2026-02-30T10:00:00Z"),
            make_deal(1, "1", "10", created="2026-11-05T10:00:00Z", updated="2026-11-04T10:00:00Z"),
            make_deal(1, "1", "12", close_time="not-a-date"),
        ]
        for bad_deal in bad_dates:
            with self.subTest(bad_deal=bad_deal["timeCreated"]):
                self.assert_safe_error("mp_invalid_dates", lambda d=bad_deal: fetch_one(d))

        # Broken program / state reference -> mp_broken_reference
        self.assert_safe_error(
            "mp_broken_reference",
            lambda: fetch_one(make_deal(1, "1", "999")),
        )
        self.assert_safe_error(
            "mp_broken_reference",
            lambda: fetch_one(make_deal(1, "999", "10")),
        )

    def test_live_loopback_http_transport_redirects_errors_and_limits(self):
        with tempfile.TemporaryDirectory() as tmp, MockMegaplanServer(page_size=2) as srv:
            root = Path(tmp) / "state"
            settings = {
                "version": 1,
                "account_url": srv.origin,
                "currency": "RUB",
                "source_timezone": "Europe/Moscow",
            }
            creds = {
                "version": 1,
                "account_url": srv.origin,
                "access_token": TOKEN,
            }
            bound = bind_megaplan(root, "acme", settings, creds, loopback_http=True)
            self.assertEqual(bound, {
                "ok": True,
                "bound": True,
                "tenant": "acme",
                "source": "megaplan",
                "currency": "RUB",
            })

            # Ambient proxy env vars are ignored by ProxyHandler({})
            with patch.dict(os.environ, {
                "HTTP_PROXY": "http://127.0.0.1:1",
                "HTTPS_PROXY": "http://127.0.0.1:1",
                "ALL_PROXY": "http://127.0.0.1:1",
            }):
                published = sync_megaplan(root, "acme", loopback_http=True)

            self.assertEqual(published["status"], "published")
            self.assertEqual(published["source"], "megaplan")
            self.assertEqual(published["deal_count"], 5)
            self.assertEqual(published["pipeline_count"], 2)
            self.assertEqual(published["stage_count"], 7)

            db_path = analytics_path(root, "acme")
            saved_bytes = db_path.read_bytes()
            self.assertNotIn(SECRET_PII.encode(), saved_bytes)
            self.assertNotIn(TOKEN.encode(), saved_bytes)

            # 3xx redirects are rejected immediately with mp_redirect_rejected and preserve DB
            for code in (301, 302, 307, 308):
                srv.forced_responses.append((code, {"Location": f"{srv.origin}/evil"}, b"SECRET_REDIRECT"))
                self.assert_safe_error(
                    "mp_redirect_rejected",
                    lambda: sync_megaplan(root, "acme", loopback_http=True),
                )
                self.assertEqual(db_path.read_bytes(), saved_bytes)

            # 401, 403, 400, 404 HTTP error bodies are never leaked and preserve DB
            for status_code, expected in (
                (401, "mp_authorization_failed"),
                (403, "mp_access_denied"),
                (400, "mp_api_error"),
                (404, "mp_http_error"),
            ):
                srv.forced_responses.append((status_code, {}, f"ERR_{SECRET_PII}_{TOKEN}".encode()))
                self.assert_safe_error(
                    expected,
                    lambda: sync_megaplan(root, "acme", loopback_http=True),
                )
                self.assertEqual(db_path.read_bytes(), saved_bytes)

            # Transient 503 retries and succeeds on retry
            with patch.object(megaplan_mod.time, "sleep"):
                srv.forced_responses.append((503, {}, b"temporary overload"))
                recovered = sync_megaplan(root, "acme", loopback_http=True)
                self.assertEqual(recovered["deal_count"], 5)

                # Persistent 429 exhausts retries -> mp_temporarily_unavailable
                for _ in range(3):
                    srv.forced_responses.append((429, {}, b"rate limit"))
                self.assert_safe_error(
                    "mp_temporarily_unavailable",
                    lambda: sync_megaplan(root, "acme", loopback_http=True),
                )

            # Oversized body > MAX_BODY -> mp_response_too_large
            srv.forced_responses.append((200, {"Content-Type": "application/json"}, b" " * (MAX_BODY + 1)))
            self.assert_safe_error(
                "mp_response_too_large",
                lambda: sync_megaplan(root, "acme", loopback_http=True),
            )

        # Cumulative MAX_TOTAL_BODY enforcement
        chunk = json_reply({"data": PROGRAMS})
        with patch.object(megaplan_mod, "MAX_TOTAL_BODY", 20):
            self.assert_safe_error(
                "mp_snapshot_too_large",
                lambda: MegaplanClient(ACCOUNT_URL, TOKEN, currency="RUB", timezone="UTC",
                                       transport=QueueTransport([chunk])).fetch_snapshot(),
            )

        # Malformed JSON / NaN / duplicate keys -> mp_invalid_response
        for bad_bytes in (b"{bad", b'{"data": NaN}', b'{"data": [], "data": []}', b"[1,2,3]", b"\xff\xfe"):
            self.assert_safe_error(
                "mp_invalid_response",
                lambda b=bad_bytes: MegaplanClient(
                    ACCOUNT_URL, TOKEN, currency="RUB", timezone="UTC",
                    transport=QueueTransport([(200, {}, b)]),
                ).fetch_snapshot(),
            )

    def test_binding_isolation_permissions_update_and_locking(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "state"
            settings = {
                "version": 1,
                "account_url": ACCOUNT_URL,
                "currency": "RUB",
                "source_timezone": "Europe/Moscow",
            }
            creds = {
                "version": 1,
                "account_url": ACCOUNT_URL,
                "access_token": TOKEN,
            }

            # Invalid tenant rejected cleanly
            for bad_tenant in ("", "UPPER", "../escape", "1starts_digit"):
                self.assert_safe_error(
                    "mp_invalid_tenant",
                    lambda t=bad_tenant: bind_megaplan(root, t, settings, creds),
                )
                self.assert_safe_error(
                    "mp_invalid_tenant",
                    lambda t=bad_tenant: sync_megaplan(root, t),
                )

            # Unbound sync -> mp_not_bound
            self.assert_safe_error("mp_not_bound", lambda: sync_megaplan(root, "acme"))

            # Account mismatch between settings and credentials -> mp_account_mismatch
            self.assert_safe_error(
                "mp_account_mismatch",
                lambda: bind_megaplan(root, "acme", settings, {
                    "version": 1,
                    "account_url": "https://other.megaplan.ru",
                    "access_token": TOKEN,
                }),
            )

            # Bad credentials (whitespace in token, wrong keys) -> mp_invalid_credentials
            for bad_cred in (
                {"version": 1, "account_url": ACCOUNT_URL, "access_token": "bad token\r\n"},
                {"version": 1, "account_url": ACCOUNT_URL, "access_token": ""},
                {"version": 2, "account_url": ACCOUNT_URL, "access_token": TOKEN},
                {"version": 1, "account_url": ACCOUNT_URL},
            ):
                self.assert_safe_error(
                    "mp_invalid_credentials",
                    lambda c=bad_cred: bind_megaplan(root, "acme", settings, c),
                )

            bind_megaplan(root, "acme", settings, creds)
            priv = root / "private" / "acme"
            self.assertEqual(stat.S_IMODE((priv / BINDING_FILE).stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((priv / CREDENTIALS_FILE).stat().st_mode), 0o600)

            # Mutable outcomes cannot change when update=False -> mp_binding_mismatch
            updated_settings = {**settings, "outcomes": {"won": ["11"]}}
            self.assert_safe_error(
                "mp_binding_mismatch",
                lambda: bind_megaplan(root, "acme", updated_settings, creds, update=False),
            )
            # Succeeds when update=True
            bind_megaplan(root, "acme", updated_settings, {**creds, "access_token": "ROTATED_TOKEN"}, update=True)
            self.assertEqual(read_private_json(priv / CREDENTIALS_FILE)["access_token"], "ROTATED_TOKEN")
            self.assertEqual(read_private_json(priv / BINDING_FILE)["outcomes"]["won"], ["11"])

            # Immutable identity fields never change even with update=True
            for field, new_val in (
                ("account_url", "https://another.megaplan.ru"),
                ("currency", "USD"),
                ("source_timezone", "UTC"),
            ):
                self.assert_safe_error(
                    "mp_binding_mismatch",
                    lambda f=field, v=new_val: bind_megaplan(
                        root, "acme", {**updated_settings, f: v},
                        {**creds, "account_url": v if f == "account_url" else ACCOUNT_URL},
                        update=True,
                    ),
                )

            # Cross-source private markers isolation for EVERY foreign marker
            for idx, marker_name in enumerate(foreign_private_files(SOURCE)):
                tenant_name = f"foreign-{idx}"
                t_priv = private_directory(root, tenant_name)
                write_private_json(t_priv / marker_name, {"marker": 1})
                self.assert_safe_error(
                    "mp_tenant_in_use",
                    lambda tn=tenant_name: bind_megaplan(root, tn, settings, creds),
                )

            # Existing amocrm database prevents hijacking tenant -> mp_tenant_in_use
            ingest_snapshot(root, "amo-tenant", synthetic_snapshot())
            self.assert_safe_error(
                "mp_tenant_in_use",
                lambda: bind_megaplan(root, "amo-tenant", settings, creds),
            )

            # _locked=True allows sync while caller holds runtime._lock(priv)
            tr = QueueTransport([
                json_reply({"data": PROGRAMS}),
                json_reply({"data": DEALS}),
            ])
            with runtime_lock(priv):
                res = sync_megaplan(root, "acme", transport=tr, _locked=True)
                self.assertEqual(res["deal_count"], 5)

            # _locked=False detects active lock held by another file descriptor
            lock_fd = os.open(priv / ".runtime.lock", os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.assert_safe_error(
                    "runtime_busy",
                    lambda: sync_megaplan(root, "acme", transport=tr, _locked=False),
                )
            finally:
                os.close(lock_fd)

    def test_end_to_end_share_analyst_money_spine_doctor_and_relative_state(self):
        with tempfile.TemporaryDirectory() as tmp, MockMegaplanServer(page_size=3) as srv:
            prev_cwd = Path.cwd()
            os.chdir(tmp)
            try:
                # Relative --state directory exercises existing_db.absolute().as_uri() + "?mode=ro"!
                rel_root = Path("rel-bridge-state")
                host = "127.0.0.1"
                settings = {
                    "version": 1,
                    "account_url": srv.origin,
                    "currency": "RUB",
                    "source_timezone": "Europe/Moscow",
                }
                creds = {
                    "version": 1,
                    "account_url": srv.origin,
                    "access_token": TOKEN,
                }
                bind_megaplan(rel_root, "reltenant", settings, creds, loopback_http=True)
                first_pub = sync_megaplan(rel_root, "reltenant", loopback_http=True)
                self.assertEqual(first_pub["deal_count"], 5)

                # Re-sync over existing DB on relative path (triggers SQLite URI check on existing_db!)
                second_pub = sync_megaplan(rel_root, "reltenant", loopback_http=True)
                self.assertEqual(second_pub["deal_count"], 5)

                db_file = analytics_path(rel_root, "reltenant")

                # 1. share.verify_analytics & share.publish_share
                verified = verify_analytics(db_file)
                self.assertEqual(verified["source"], "megaplan")
                self.assertEqual(verified["currency"], "RUB")
                self.assertEqual(verified["deal_count"], 5)

                share_dir = Path("rel-share-out")
                shared = publish_share(rel_root, "reltenant", share_dir)
                self.assertEqual(shared["status"], "published")
                self.assertEqual(shared["source"], "megaplan")
                shared_bytes = (share_dir / "analytics.sqlite3").read_bytes()
                self.assertNotIn(SECRET_PII.encode(), shared_bytes)

                # 2. Analyst read-only queries & write rejection
                analyst = Analyst(db_file)
                schema = analyst.schema()
                self.assertEqual(schema["snapshot"]["source"], "megaplan")
                outcome_rows = analyst.query(
                    "SELECT s.outcome, COUNT(*), SUM(d.budget_minor) "
                    "FROM deals d JOIN stages s ON s.stage_key = d.stage_key "
                    "GROUP BY s.outcome ORDER BY s.outcome"
                )
                self.assertEqual(outcome_rows["rows"], [
                    ["lost", 1, 75025],
                    ["open", 2, 150050],
                    ["won", 2, 1000000],
                ])
                self.assert_safe_error("query_invalid", lambda: analyst.query("DROP TABLE deals"))

                # 3. Money Spine extraction, ingestion, and won-vs-paid reconciliation
                invoices_and_deals = [
                    # Paid invoice for won deal 104 (10000.00 RUB)
                    {
                        "contentType": "Invoice",
                        "id": "9001",
                        "number": f"INV-{SECRET_PII}",
                        "contractor": {"name": SECRET_PII},
                        "deal": {"contentType": "Deal", "id": "104"},
                        "paid": {"contentType": "Money", "currency": "RUB", "value": Decimal("10000.00")},
                        "paidAt": {"contentType": "DateTime", "value": "2026-11-05T12:00:00Z"},
                    },
                    # Partial refund on won deal 104 (1000.00 RUB) -> net 9000.00 RUB
                    {
                        "contentType": "Payment",
                        "id": "9002",
                        "dealId": 104,
                        "kind": "refund",
                        "payedAmount": "1000.00",
                        "paidAt": "2026-11-06T10:00:00Z",
                    },
                    # Advance payment directly on open deal 101 (500.50 RUB -> paid_not_won!)
                    {
                        "contentType": "Deal",
                        "id": "101",
                        "name": SECRET_PII,
                        "payedAmount": {"contentType": "Money", "currency": "RUB", "value": Decimal("500.50")},
                        "paidAt": "2026-11-02",
                    },
                    # Unpaid deal 108 (won_unpaid!) -> skipped
                    {
                        "contentType": "Deal",
                        "id": "108",
                        "paid": {"contentType": "Money", "currency": "RUB", "value": 0},
                    },
                    # Unlinked standalone invoice -> skipped
                    {
                        "contentType": "Invoice",
                        "id": "9099",
                        "deal": None,
                        "paid": {"contentType": "Money", "currency": "RUB", "value": Decimal("999.00")},
                        "paidAt": "2026-11-05T12:00:00Z",
                    },
                ]
                spine_payload = extract_megaplan_spine(
                    invoices_and_deals,
                    currency="RUB",
                    source_timezone="Europe/Moscow",
                    snapshot_at=second_pub["snapshot_at"],
                    scope=host,
                )
                self.assertNotIn(SECRET_PII, json.dumps(spine_payload))
                self.assertEqual(spine_payload["source"], "megaplan")
                self.assertEqual(spine_payload["scope"], host)
                self.assertEqual(len(spine_payload["payments"]), 3)
                self.assertTrue(all(p["vat_mode"] == "none" for p in spine_payload["payments"]))

                spine_res = ingest_spine(rel_root, "reltenant", spine_payload)
                self.assertEqual(spine_res["status"], "published")
                self.assertEqual(spine_res["source"], "megaplan")
                self.assertEqual(spine_res["payment_count"], 3)
                self.assertNotIn(SECRET_PII.encode(), spine_path(rel_root, "reltenant").read_bytes())

                rec = reconcile_won_vs_paid(db_file)
                self.assertEqual(rec["currency"], "RUB")
                self.assertEqual(rec["vat_mode"], "none")
                self.assertEqual(rec["created"], 5)
                self.assertEqual(rec["won"], 2)          # deals 104, 108
                self.assertEqual(rec["paid"], 2)         # deals 104, 101
                self.assertEqual(rec["won_and_paid"], 1) # deal 104
                self.assertEqual(rec["won_unpaid_count"], 1)   # deal 108
                self.assertEqual(rec["paid_not_won_count"], 1) # deal 101 (open)
                self.assertEqual(rec["paid_not_won"]["open"], 1)
                self.assertEqual(rec["gross_paid_minor"], 1_050_050)
                self.assertEqual(rec["refunded_minor"], 100_000)
                self.assertEqual(rec["net_paid_minor"], 950_050)

                # 4. Doctor inspection passes cleanly with megaplan.json + megaplan-auth.json + spine
                doc_report = run_doctor(rel_root)
                self.assertTrue(doc_report["ok"], doc_report)
                self.assertEqual(doc_report["summary"]["snapshots"], 1)
                self.assertEqual(doc_report["summary"]["spines"], 1)
            finally:
                os.chdir(prev_cwd)

    def test_publish_snapshot_in_envelope_errors_network_retries_and_nul_framing(self):
        # Network exceptions containing PII/URLs retry and never chain __context__
        with patch.object(megaplan_mod.time, "sleep"):
            flaky = QueueTransport([
                OSError(f"DNS lookup failed for {HOST} with {TOKEN}"),
                OSError(f"TLS reset {SECRET_PII}"),
                json_reply({"data": PROGRAMS}),
                json_reply({"data": []}),
            ])
            snap = MegaplanClient(
                ACCOUNT_URL, TOKEN, currency="RUB", timezone="Europe/Moscow", transport=flaky
            ).fetch_snapshot()
            self.assertEqual(snap["deals"], [])

            dead = QueueTransport([
                OSError(f"socket leak {TOKEN} {SECRET_PII}"),
                OSError(f"socket leak {TOKEN} {SECRET_PII}"),
                OSError(f"socket leak {TOKEN} {SECRET_PII}"),
            ])
            self.assert_safe_error(
                "mp_network_error",
                lambda: MegaplanClient(
                    ACCOUNT_URL, TOKEN, currency="RUB", timezone="Europe/Moscow", transport=dead
                ).fetch_snapshot(),
            )

            # In-envelope meta errors on HTTP 200 never expose error text
            for meta_doc, expected in (
                ({"status": 401, "errors": [{"message": SECRET_PII}]}, "mp_authorization_failed"),
                ({"status": 403, "errors": [{"message": SECRET_PII}]}, "mp_access_denied"),
                ({"status": 422, "errors": [{"message": SECRET_PII}]}, "mp_api_error"),
                ({"status": 200, "errors": [{"message": SECRET_PII}]}, "mp_api_error"),
            ):
                self.assert_safe_error(
                    expected,
                    lambda m=meta_doc: MegaplanClient(
                        ACCOUNT_URL, TOKEN, currency="RUB", timezone="Europe/Moscow",
                        transport=QueueTransport([json_reply({"meta": m, "data": []})]),
                    ).fetch_snapshot(),
                )

        # Direct publish_snapshot adversarial mutations & bound-tenant mismatch checks
        base_snapshot = {
            "source": "megaplan",
            "complete": True,
            "snapshot_at": "2026-11-10T12:00:00Z",
            "domain": HOST,
            "scope": HOST,
            "currency": "RUB",
            "timezone": "Europe/Moscow",
            "pipelines": [
                {
                    "id": "Program_1",
                    "stages": [
                        {"id": "State:10", "sort_order": 0, "outcome": "open"},
                        {"id": "State:12", "sort_order": 1, "outcome": "won"},
                    ],
                },
                {
                    "id": "Program_1:State",
                    "stages": [
                        {"id": "10", "sort_order": 0, "outcome": "lost"},
                    ],
                },
            ],
            "deals": [
                {
                    "id": "101",
                    "pipeline_id": "Program_1",
                    "stage_id": "State:12",
                    "created_at": 1793527200,
                    "updated_at": 1793613600,
                    "closed_at": 1793613600,
                    "budget_minor": 250000,
                },
                {
                    "id": "102",
                    "pipeline_id": "Program_1:State",
                    "stage_id": "10",
                    "created_at": 1793527200,
                    "updated_at": 1793613600,
                    "closed_at": None,
                    "budget_minor": 0,
                },
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "state"
            pub = publish_snapshot(root, "coloncheck", base_snapshot)
            self.assertEqual(pub["stage_count"], 3)
            self.assertEqual(pub["unknown_close_dates"], 1)

            # Verify NUL-framing kept ("Program_1", "State:10") != ("Program_1:State", "10") distinct
            with closing(sqlite3.connect(analytics_path(root, "coloncheck"))) as con:
                stage_keys = [r[0] for r in con.execute("SELECT stage_key FROM stages").fetchall()]
            self.assertEqual(len(set(stage_keys)), 3)

            # Bind a tenant and verify publish_snapshot enforces scope/currency/timezone pins
            bind_megaplan(
                root, "pinned",
                {"version": 1, "account_url": ACCOUNT_URL, "currency": "RUB", "source_timezone": "Europe/Moscow"},
                {"version": 1, "account_url": ACCOUNT_URL, "access_token": TOKEN},
            )
            self.assert_safe_error(
                "mp_account_mismatch",
                lambda: publish_snapshot(root, "pinned", {**base_snapshot, "domain": "evil.megaplan.ru", "scope": "evil.megaplan.ru"}),
            )
            self.assert_safe_error(
                "mp_currency_mismatch",
                lambda: publish_snapshot(root, "pinned", {**base_snapshot, "currency": "USD"}),
            )
            self.assert_safe_error(
                "mp_timezone_mismatch",
                lambda: publish_snapshot(root, "pinned", {**base_snapshot, "timezone": "UTC"}),
            )

            mutations = [
                (lambda s: s.update(complete=False), "mp_incomplete_snapshot"),
                (lambda s: s.update(source="amocrm"), "mp_invalid_snapshot"),
                (lambda s: s.update(scope="other.megaplan.ru"), "mp_invalid_snapshot"),
                (lambda s: s.update(extra_key=1), "mp_invalid_snapshot"),
                (lambda s: s["pipelines"].append(copy.deepcopy(s["pipelines"][0])), "mp_duplicate_id"),
                (lambda s: s["deals"].append(copy.deepcopy(s["deals"][0])), "mp_duplicate_id"),
                (lambda s: s["deals"][0].update(stage_id="State:999"), "mp_broken_reference"),
                (lambda s: s["deals"][0].update(stage_id="State:10"), "mp_invalid_dates"),  # open deal with closed_at!
                (lambda s: s["deals"][0].update(closed_at=1793613601), "mp_invalid_dates"),
                (lambda s: s["deals"][0].update(budget_minor=-5), "mp_invalid_money"),
            ]
            for mutator, expected_code in mutations:
                mutated = copy.deepcopy(base_snapshot)
                mutator(mutated)
                self.assert_safe_error(
                    expected_code,
                    lambda m=mutated: publish_snapshot(root, "coloncheck", m),
                )

            # Symlinked destination SQLite DB is rejected without following symlink
            victim = Path(tmp) / "victim.sqlite3"
            victim.write_bytes(b"precious")
            sym_db = analytics_path(root, "pinned")
            sym_db.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sym_db.symlink_to(victim)
            self.assert_safe_error(
                "mp_publication_failed",
                lambda: publish_snapshot(root, "pinned", base_snapshot),
            )
            self.assertEqual(victim.read_bytes(), b"precious")

    def test_extract_megaplan_spine_adversarial_validation(self):
        base_kwargs = {
            "currency": "RUB",
            "source_timezone": "Europe/Moscow",
            "snapshot_at": "2026-11-10T00:00:00Z",
            "scope": HOST,
        }
        # Missing paidAt when paid > 0 -> mp_invalid_dates
        self.assert_safe_error(
            "mp_invalid_dates",
            lambda: extract_megaplan_spine([{"id": "101", "paid": "100.00"}], **base_kwargs),
        )
        # paidAt after snapshot_at -> mp_invalid_dates
        self.assert_safe_error(
            "mp_invalid_dates",
            lambda: extract_megaplan_spine(
                [{"id": "101", "paid": "100.00", "paidAt": "2026-11-11T00:00:00Z"}],
                **base_kwargs,
            ),
        )
        # Currency mismatch on Money object -> mp_currency_mismatch
        self.assert_safe_error(
            "mp_currency_mismatch",
            lambda: extract_megaplan_spine(
                [{
                    "id": "101",
                    "paid": {"contentType": "Money", "currency": "USD", "value": "100.00"},
                    "paidAt": "2026-11-05T00:00:00Z",
                }],
                **base_kwargs,
            ),
        )
        # Duplicate invoice ID -> mp_duplicate_id
        self.assert_safe_error(
            "mp_duplicate_id",
            lambda: extract_megaplan_spine(
                [
                    {"contentType": "Invoice", "id": "500", "dealId": 101, "paid": "10.00", "paidAt": "2026-11-05T00:00:00Z"},
                    {"contentType": "Invoice", "id": "500", "dealId": 104, "paid": "20.00", "paidAt": "2026-11-05T00:00:00Z"},
                ],
                **base_kwargs,
            ),
        )
        # Boolean paid=True rejected as mp_invalid_money
        self.assert_safe_error(
            "mp_invalid_money",
            lambda: extract_megaplan_spine(
                [{"id": "101", "paid": True, "paidAt": "2026-11-05T00:00:00Z"}],
                **base_kwargs,
            ),
        )


if __name__ == "__main__":
    unittest.main()
