from __future__ import annotations

import base64
import contextlib
import gzip
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from urllib.parse import parse_qs, urlsplit

from machine_bridge.analyst import Analyst
from machine_bridge.backup import backup_tenant, restore_tenant
from machine_bridge.core import analytics_path, ingest_snapshot, private_directory
from machine_bridge.demo import synthetic_snapshot
from machine_bridge.doctor import run_doctor
from machine_bridge.errors import BridgeError
from machine_bridge.money_spine import ingest_spine, reconcile_won_vs_paid, spine_path
from machine_bridge.moysklad import (
    DEFAULT_API_BASE,
    MAX_BODY,
    SOURCE,
    MoySkladClient,
    bind_moysklad,
    fetch_moysklad_spine,
    load_moysklad_settings,
    normalize_moysklad_payments,
    publish_snapshot,
    sync_moysklad,
)
from machine_bridge.private_files import write_private_json
from machine_bridge.runtime import initialize_runtime, run_once
from machine_bridge.share import publish_share, verify_analytics

PII_SENTINEL = "SYNTHETIC_MS_PII_MARKER ООО Ромашка ИНН 7700000000 +79998887766 manager@example.invalid"
BEARER_TOKEN = "ms_bearer_token_SYNTHETIC_0011223344"
BASIC_USER = "админ@компания"
BASIC_PASS = "Секретный-Пароль-123"
ACCOUNT_UUID = "acc00000-1111-4222-8333-444444444444"
WRONG_ACCOUNT_UUID = "acc99999-1111-4222-8333-444444444444"
CUR_RUB = "c0000643-0000-4000-8000-000000000643"
CUR_USD = "c0000840-0000-4000-8000-000000000840"
ST_OPEN = "10000000-0000-4000-8000-000000000010"
ST_WON = "10000000-0000-4000-8000-000000000020"
ST_LOST = "10000000-0000-4000-8000-000000000030"


def ORDER(num: int) -> str:
    return f"0de0a100-0000-4000-8000-{num:012x}"


def PAYDOC(num: int) -> str:
    return f"8ca50000-0000-4000-8000-{num:012x}"


def base_settings(**overrides) -> dict:
    cfg = {
        "version": 1,
        "account_pin": ACCOUNT_UUID,
        "currency": "RUB",
        "source_timezone": "Europe/Moscow",
    }
    cfg.update(overrides)
    return cfg


def bearer_creds(token: str = BEARER_TOKEN) -> dict:
    return {"version": 1, "auth": {"type": "bearer", "token": token}}


def basic_creds() -> dict:
    return {
        "version": 1,
        "auth": {"type": "basic", "username": BASIC_USER, "password": BASIC_PASS},
    }


def make_ms_dataset(api_base: str) -> dict:
    rub_href = f"{api_base}/entity/currency/{CUR_RUB}"
    usd_href = f"{api_base}/entity/currency/{CUR_USD}"
    st_open_href = f"{api_base}/entity/customerorder/metadata/states/{ST_OPEN}"
    st_won_href = f"{api_base}/entity/customerorder/metadata/states/{ST_WON}"
    st_lost_href = f"{api_base}/entity/customerorder/metadata/states/{ST_LOST}"

    currencies = [
        {
            "id": CUR_RUB,
            "accountId": ACCOUNT_UUID,
            "name": "руб",
            "code": "643",
            "isoCode": "RUB",
            "meta": {"href": rub_href, "type": "currency"},
        },
        {
            "id": CUR_USD,
            "accountId": ACCOUNT_UUID,
            "name": "доллар",
            "code": "840",
            "isoCode": "USD",
            "meta": {"href": usd_href, "type": "currency"},
        },
    ]

    states = [
        {
            "id": ST_OPEN,
            "accountId": ACCOUNT_UUID,
            "name": "Новый " + PII_SENTINEL,
            "stateType": "Regular",
            "meta": {"href": st_open_href, "type": "state"},
        },
        {
            "id": ST_WON,
            "accountId": ACCOUNT_UUID,
            "name": "Отгружен " + PII_SENTINEL,
            "stateType": "Successful",
            "meta": {"href": st_won_href, "type": "state"},
        },
        {
            "id": ST_LOST,
            "accountId": ACCOUNT_UUID,
            "name": "Отменен " + PII_SENTINEL,
            "stateType": "Unsuccessful",
            "meta": {"href": st_lost_href, "type": "state"},
        },
    ]

    def mk_order(num: int, state_href: str, kopeks, created: str, updated: str, **extra) -> dict:
        row = {
            "id": ORDER(num),
            "accountId": ACCOUNT_UUID,
            "applicable": True,
            "name": f"000{num} {PII_SENTINEL}",
            "description": PII_SENTINEL,
            "shipmentAddress": PII_SENTINEL,
            "agent": {"meta": {"href": f"{api_base}/entity/counterparty/1"}, "name": PII_SENTINEL},
            "moment": created,
            "created": created,
            "updated": updated,
            "sum": kopeks,
            "rate": {"currency": {"meta": {"href": rub_href, "type": "currency"}}},
            "state": {"meta": {"href": state_href, "type": "state"}},
        }
        row.update(extra)
        return row

    orders = [
        # Order 1: Won, 1000.00 RUB (100_000 kopeks), paid via split bank payment
        mk_order(1, st_won_href, 100_000, "2026-11-10 10:00:00.123", "2026-11-12 15:00:00.456"),
        # Order 2: Won, 2000.00 RUB (200_000 kopeks), paid 30% bank + 70% cash, then 500.00 RUB refunded
        mk_order(2, st_won_href, 200_000.0, "2026-11-10 11:00:00", "2026-11-13 18:30:00"),
        # Order 3: Open, 500.50 RUB (50_050 kopeks), pre-paid via split bank payment (paid_not_won!)
        mk_order(3, st_open_href, 50_050, "2026-11-11 09:15:00.000", "2026-11-11 09:20:00.000"),
        # Order 4: Won, 750.00 RUB (75_000 kopeks), unpaid (won_unpaid!)
        mk_order(4, st_won_href, 75_000, "2026-11-11 14:00:00", "2026-11-14 10:00:00"),
        # Order 5: Lost, 300.00 RUB (30_000 kopeks)
        mk_order(5, st_lost_href, 30_000, "2026-11-12 08:00:00", "2026-11-12 19:00:00"),
        # Order 6: Unposted draft (applicable=False) -> skipped
        mk_order(6, st_open_href, 999_999, "2026-11-12 09:00:00", "2026-11-12 09:00:00", applicable=False),
        # Order 7: Soft-deleted -> skipped
        mk_order(
            7, st_open_href, 888_888, "2026-11-12 09:30:00", "2026-11-12 09:35:00",
            deleted="2026-11-12 09:35:00.000",
        ),
    ]

    # Payments & refunds:
    # 1) One bank paymentin split across 3 orders (Order 1: 1000.00, Order 2: 600.00 [30%], Order 3: 500.50)
    paymentin = [
        {
            "id": PAYDOC(1),
            "accountId": ACCOUNT_UUID,
            "applicable": True,
            "name": PII_SENTINEL,
            "paymentPurpose": PII_SENTINEL,
            "moment": "2026-11-12 12:00:00.000",
            "sum": 210_050,
            "vatSum": 0,
            "rate": {"currency": {"meta": {"href": rub_href}}},
            "operations": [
                {
                    "meta": {"href": f"{api_base}/entity/customerorder/{ORDER(1)}", "type": "customerorder"},
                    "sum": 100_000,
                },
                {
                    "meta": {"href": f"{api_base}/entity/customerorder/{ORDER(2)}", "type": "customerorder"},
                    "sum": 60_000,
                },
                {
                    "meta": {"href": f"{api_base}/entity/customerorder/{ORDER(3)}", "type": "customerorder"},
                    "sum": 50_050,
                },
            ],
        },
        # Unposted draft paymentin -> skipped
        {
            "id": PAYDOC(2),
            "accountId": ACCOUNT_UUID,
            "applicable": False,
            "moment": "2026-11-12 13:00:00",
            "sum": 75_000,
            "vatSum": 0,
            "operations": [
                {
                    "meta": {"href": f"{api_base}/entity/customerorder/{ORDER(4)}"},
                    "sum": 75_000,
                }
            ],
        },
    ]

    # 2) Cashin for remaining 70% of Order 2 (1400.00 RUB = 140_000 kopeks, using linkedSum)
    cashin = [
        {
            "id": PAYDOC(10),
            "accountId": ACCOUNT_UUID,
            "applicable": True,
            "moment": "2026-11-13 10:00:00",
            "sum": 140_000,
            "vatSum": 0,
            "rate": {"currency": {"meta": {"href": rub_href}}},
            "operations": [
                {
                    "meta": {"href": f"{api_base}/entity/customerorder/{ORDER(2)}"},
                    "linkedSum": 140_000,
                }
            ],
        }
    ]

    # 3) Paymentout: 1 supplier USD payment (unlinked to customerorder -> ignored) + 1 customer refund on Order 2 (500.00 RUB)
    paymentout = [
        {
            "id": PAYDOC(20),
            "accountId": ACCOUNT_UUID,
            "applicable": True,
            "moment": "2026-11-13 11:00:00",
            "sum": 500_000,
            "vatSum": 50_000,
            "rate": {"currency": {"meta": {"href": usd_href}}},
            "operations": [
                {"meta": {"href": f"{api_base}/entity/supply/{ORDER(99)}"}, "sum": 500_000}
            ],
        },
        {
            "id": PAYDOC(21),
            "accountId": ACCOUNT_UUID,
            "applicable": True,
            "moment": "2026-11-14 16:00:00",
            "sum": 50_000,
            "vatSum": 0,
            "rate": {"currency": {"meta": {"href": rub_href}}},
            "operations": [
                {"meta": {"href": f"{api_base}/entity/customerorder/{ORDER(2)}"}, "sum": 50_000}
            ],
        },
    ]

    cashout: list[dict] = []

    return {
        "currencies": currencies,
        "states": states,
        "customerorder": orders,
        "paymentin": paymentin,
        "cashin": cashin,
        "paymentout": paymentout,
        "cashout": cashout,
    }


@contextlib.contextmanager
def loopback_ms_server(handler_fn):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            status, headers, payload = handler_fn("GET", self.path, dict(self.headers))
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, fmt, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address
        yield f"http://{host}:{port}/api/remap/1.2"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


class MoySkladAdapterTests(unittest.TestCase):
    def assertCleanBridgeError(self, expected_code: str, callable_obj, *args, **kwargs) -> BridgeError:
        with self.assertRaises(BridgeError) as ctx:
            callable_obj(*args, **kwargs)
        exc = ctx.exception
        self.assertEqual(exc.code, expected_code)
        self.assertIsNone(exc.__context__)
        self.assertIsNone(exc.__cause__)
        self.assertNotIn(BEARER_TOKEN, str(exc))
        self.assertNotIn(BASIC_PASS, str(exc))
        self.assertNotIn(PII_SENTINEL, str(exc))
        return exc

    def test_settings_and_credentials_validation_and_idempotence(self):
        cfg = load_moysklad_settings(base_settings(account_pin=ACCOUNT_UUID.upper()))
        self.assertEqual(cfg["api_base"], DEFAULT_API_BASE)
        self.assertEqual(cfg["account_pin"], ACCOUNT_UUID)
        self.assertEqual(cfg["scope"], ACCOUNT_UUID)
        self.assertEqual(load_moysklad_settings(cfg), cfg)

        slug_cfg = load_moysklad_settings(base_settings(account_pin="my-retail-store_01"))
        self.assertEqual(slug_cfg["scope"], "my-retail-store_01")

        self.assertCleanBridgeError(
            "ms_invalid_base_url",
            load_moysklad_settings,
            base_settings(api_base="http://api.moysklad.ru/api/remap/1.2"),
            loopback_http=True,
        )
        self.assertCleanBridgeError(
            "ms_invalid_base_url",
            load_moysklad_settings,
            base_settings(api_base="http://127.0.0.1:9000/api/remap/1.2"),
            loopback_http=False,
        )
        self.assertCleanBridgeError(
            "ms_invalid_base_url",
            load_moysklad_settings,
            base_settings(api_base="https://api.moysklad.ru/wrong/path"),
        )
        self.assertCleanBridgeError(
            "ms_unsupported_currency",
            load_moysklad_settings,
            base_settings(currency="CNY"),
        )
        self.assertCleanBridgeError(
            "ms_invalid_timezone",
            load_moysklad_settings,
            base_settings(source_timezone="Invalid/Zone"),
        )

        # Verify UTF-8 Basic auth header encoding & safe __repr__
        seen_headers: list[dict] = []

        def check_basic_transport(method, url, headers, body, timeout, max_body):
            seen_headers.append(dict(headers))
            return 401, {}, b""

        client = MoySkladClient(base_settings(), basic_creds(), transport=check_basic_transport)
        self.assertNotIn(BASIC_PASS, repr(client))
        self.assertCleanBridgeError("ms_authorization_failed", client.fetch_snapshot)
        expected_b64 = base64.b64encode(f"{BASIC_USER}:{BASIC_PASS}".encode("utf-8")).decode("ascii")
        self.assertEqual(seen_headers[0]["Authorization"], f"Basic {expected_b64}")
        self.assertEqual(seen_headers[0]["Accept-Encoding"], "gzip")
        self.assertEqual(seen_headers[0]["Accept"], "application/json;charset=utf-8")

    def test_gzip_bomb_10mib_immunity_and_corrupt_gzip_rejection(self):
        # 10 MiB zero-filled gzip bomb (~10 KiB compressed, well below 8 MiB on the wire!)
        ten_mib_bomb = gzip.compress(b"\x00" * (10 * 1024 * 1024), compresslevel=9)
        self.assertLess(len(ten_mib_bomb), 32 * 1024)
        self.assertGreater(10 * 1024 * 1024, MAX_BODY)

        with loopback_ms_server(
            lambda m, p, h: (
                200,
                {"Content-Type": "application/json", "Content-Encoding": "gzip"},
                ten_mib_bomb,
            )
        ) as api_base:
            client = MoySkladClient(
                base_settings(api_base=api_base),
                bearer_creds(),
                loopback_http=True,
            )
            self.assertCleanBridgeError("ms_response_too_large", client.fetch_snapshot)

        # Truncated gzip stream -> ms_invalid_response
        valid_gz = gzip.compress(b'{"rows":[]}')
        truncated_gz = valid_gz[:-4]
        client_trunc = MoySkladClient(
            base_settings(),
            bearer_creds(),
            transport=lambda m, u, h, b, t, mb: (200, {"Content-Encoding": "gzip"}, truncated_gz),
        )
        self.assertCleanBridgeError("ms_invalid_response", client_trunc.fetch_snapshot)

        # Unsupported Content-Encoding -> ms_invalid_response
        client_br = MoySkladClient(
            base_settings(),
            bearer_creds(),
            transport=lambda m, u, h, b, t, mb: (200, {"Content-Encoding": "br"}, b"{}"),
        )
        self.assertCleanBridgeError("ms_invalid_response", client_br.fetch_snapshot)

    def test_full_gzip_loopback_traversal_split_payments_reconcile_and_backup(self):
        dataset_holder: dict = {}
        request_headers_seen: list[dict] = []

        def handler(method, path, headers):
            request_headers_seen.append({k.lower(): v for k, v in headers.items()})
            parsed = urlsplit(path)
            qs = parse_qs(parsed.query)
            ds = dataset_holder["data"]

            if parsed.path == "/api/remap/1.2/entity/currency":
                body = {"rows": ds["currencies"]}
            elif parsed.path == "/api/remap/1.2/entity/customerorder/metadata":
                body = {"states": ds["states"]}
            elif parsed.path.startswith("/api/remap/1.2/entity/"):
                entity = parsed.path.rsplit("/", 1)[-1]
                rows_all = ds[entity]
                limit = int(qs.get("limit", ["1000"])[0])
                offset = int(qs.get("offset", ["0"])[0])
                page = rows_all[offset:offset + limit]
                body = {
                    "meta": {"size": len(rows_all), "limit": limit, "offset": offset},
                    "rows": page,
                }
            else:
                return 404, {}, b""

            compressed = gzip.compress(json.dumps(body, ensure_ascii=False).encode("utf-8"))
            return (
                200,
                {"Content-Type": "application/json;charset=utf-8", "Content-Encoding": "gzip"},
                compressed,
            )

        with tempfile.TemporaryDirectory() as tmp, loopback_ms_server(handler) as api_base:
            dataset_holder["data"] = make_ms_dataset(api_base)
            root = Path(tmp) / "state"
            root.mkdir(mode=0o700)
            settings = base_settings(api_base=api_base)
            creds = bearer_creds()

            # Test multi-page traversal with page_limit=2 directly first
            paged_client = MoySkladClient(
                settings, creds, loopback_http=True, page_limit=2
            )
            snap = paged_client.fetch_snapshot()
            # 7 total rows, 2 skipped (applicable=False, deleted!=None) -> 5 active deals
            self.assertEqual(len(snap["deals"]), 5)

            # Full bind + sync + spine sync
            bind_res = bind_moysklad(root, "retail", settings, creds, loopback_http=True)
            self.assertTrue(bind_res["ok"])
            self.assertEqual(bind_res["auth_type"], "bearer")

            sync_res = sync_moysklad(
                root, "retail", loopback_http=True, sync_spine=True
            )
            self.assertEqual(sync_res["status"], "published")
            self.assertEqual(sync_res["source"], SOURCE)
            self.assertEqual(sync_res["deal_count"], 5)
            # 3 split ops from paymentin + 1 cashin + 1 refund paymentout = 5 spine records
            self.assertEqual(sync_res["spine_payment_count"], 5)

            # Verify client always sent gzip & auth headers
            self.assertTrue(all(h.get("accept-encoding") == "gzip" for h in request_headers_seen))
            self.assertTrue(
                all(h.get("authorization") == f"Bearer {BEARER_TOKEN}" for h in request_headers_seen)
            )

            vitrine_db = analytics_path(root, "retail")
            sidecar_db = spine_path(root, "retail")

            # Verify zero PII in SQLite files
            for db_file in (vitrine_db, sidecar_db):
                raw_bytes = db_file.read_bytes()
                for forbidden in (
                    b"SYNTHETIC_MS_PII_MARKER",
                    "Ромашка".encode("utf-8"),
                    b"7700000000",
                    b"manager@example.invalid",
                    BEARER_TOKEN.encode("utf-8"),
                ):
                    self.assertNotIn(forbidden, raw_bytes)

            # Verify exact kopek amounts (NOT multiplied by 100!)
            # Active deals: 100_000 + 200_000 + 50_050 + 75_000 + 30_000 = 455_050 kopeks
            verified = verify_analytics(vitrine_db)
            self.assertEqual(verified["source"], "moysklad")
            self.assertEqual(verified["deal_count"], 5)

            share_dir = Path(tmp) / "share"
            publish_share(root, "retail", share_dir)
            analyst = Analyst(share_dir / "analytics.sqlite3")
            self.assertEqual(
                analyst.query("SELECT SUM(budget_minor), COUNT(*) FROM deals")["rows"],
                [[455_050, 5]],
            )

            # Verify Money Spine reconciliation:
            # Order 1 (won): +100_000 -> won & paid
            # Order 2 (won): +60_000 + 140_000 - 50_000 = +150_000 -> won & paid
            # Order 3 (open): +50_050 -> paid_not_won
            # Order 4 (won): 0 -> won_unpaid
            # Order 5 (lost): 0
            rec = reconcile_won_vs_paid(vitrine_db)
            self.assertEqual(rec["won_deals_total"], 3)
            self.assertEqual(rec["paid_deals_total"], 3)
            self.assertEqual(rec["won_and_paid_count"], 2)
            self.assertEqual(rec["won_unpaid_count"], 1)
            self.assertEqual(rec["paid_not_won_count"], 1)
            self.assertEqual(rec["gross_paid_minor"], 100_000 + 60_000 + 140_000 + 50_050)
            self.assertEqual(rec["refunded_minor"], 50_000)
            self.assertEqual(rec["net_paid_minor"], 300_050)

            # Test vatSum > 0 -> vat_mode == "incl"
            vat_spine = normalize_moysklad_payments(
                {
                    "paymentin": [
                        {
                            "id": PAYDOC(77),
                            "accountId": ACCOUNT_UUID,
                            "applicable": True,
                            "moment": "2026-11-12 12:00:00",
                            "sum": 120_000,
                            "vatSum": 20_000,
                            "operations": [
                                {
                                    "meta": {"href": f"{api_base}/entity/customerorder/{ORDER(1)}"},
                                    "sum": 120_000,
                                }
                            ],
                        }
                    ]
                },
                settings,
                snapshot_at="2026-12-01T00:00:00Z",
            )
            self.assertEqual(vat_spine["payments"][0]["vat_mode"], "incl")
            self.assertEqual(vat_spine["payments"][0]["amount"], "1200.00")

            # Standalone fetch_moysklad_spine(root, tenant, ...)
            fetched_spine = fetch_moysklad_spine(
                root, "retail", loopback_http=True, snapshot_at="2026-12-01T00:00:00Z"
            )
            self.assertEqual(len(fetched_spine["payments"]), 5)
            ingest_spine(root, "retail", fetched_spine)

            # Doctor report
            doc_report = run_doctor(root)
            self.assertTrue(doc_report["ok"], doc_report)

        # Backup & restore roundtrip on HTTPS settings
        with tempfile.TemporaryDirectory() as tmp:
            https_root = Path(tmp) / "https_state"
            https_root.mkdir(mode=0o700)
            https_settings = base_settings()
            bind_moysklad(https_root, "prod_ms", https_settings, bearer_creds())
            initialize_runtime(https_root, "prod_ms", mode="moysklad", interval_seconds=1800)
            https_ds = make_ms_dataset(DEFAULT_API_BASE)

            def mock_https(method, url, headers, body, timeout, max_body):
                parsed = urlsplit(url)
                if parsed.path.endswith("/entity/currency"):
                    doc = {"rows": https_ds["currencies"]}
                elif parsed.path.endswith("/entity/customerorder/metadata"):
                    doc = {"states": https_ds["states"]}
                else:
                    rows = https_ds["customerorder"]
                    doc = {"meta": {"size": len(rows), "limit": 1000, "offset": 0}, "rows": rows}
                return 200, {"Content-Encoding": "gzip"}, gzip.compress(json.dumps(doc).encode())

            rt_res = run_once(https_root, "prod_ms", transport=mock_https)
            self.assertEqual(rt_res["phase"], "ready")
            self.assertEqual(rt_res["deal_count"], 5)

            b_dir = Path(tmp) / "bkp"
            b_dir.mkdir(mode=0o700)
            archive = b_dir / "prod_ms.tar"
            self.assertTrue(backup_tenant(https_root, "prod_ms", archive)["ok"])
            r_parent = Path(tmp) / "restored_parent"
            r_parent.mkdir(mode=0o700)
            restored = restore_tenant(archive, r_parent / "state", expected_mode="moysklad")
            self.assertEqual(restored["source"], "moysklad")

    def test_adversarial_pagination_account_mismatch_redirects_relative_state_and_isolation(self):
        ds = make_ms_dataset(DEFAULT_API_BASE)

        # 1. Redirect rejected, 403 access_denied, 503 retries exhausted -> ms_temporarily_unavailable
        with loopback_ms_server(
            lambda m, p, h: (301, {"Location": "https://evil.example/leak"}, PII_SENTINEL.encode("utf-8"))
        ) as api_base:
            c = MoySkladClient(base_settings(api_base=api_base), bearer_creds(), loopback_http=True)
            self.assertCleanBridgeError("ms_redirect_rejected", c.fetch_snapshot)

        with loopback_ms_server(
            lambda m, p, h: (403, {"Content-Type": "application/json"}, PII_SENTINEL.encode("utf-8"))
        ) as api_base:
            c = MoySkladClient(base_settings(api_base=api_base), bearer_creds(), loopback_http=True)
            self.assertCleanBridgeError("ms_access_denied", c.fetch_snapshot)

        c_503 = MoySkladClient(
            base_settings(),
            bearer_creds(),
            transport=lambda m, u, h, b, t, mb: (503, {}, b""),
            sleep=lambda _: None,
        )
        self.assertCleanBridgeError("ms_temporarily_unavailable", c_503.fetch_snapshot)

        # 2. accountId mismatch -> ms_account_mismatch
        def wrong_acc_transport(method, url, headers, body, timeout, max_body):
            bad_cur = [{**ds["currencies"][0], "accountId": WRONG_ACCOUNT_UUID}]
            return 200, {}, json.dumps({"rows": bad_cur}).encode("utf-8")

        c_acc = MoySkladClient(base_settings(), bearer_creds(), transport=wrong_acc_transport)
        self.assertCleanBridgeError("ms_account_mismatch", c_acc.fetch_snapshot)

        # 3. Changing meta.size mid-pagination -> ms_incomplete_snapshot
        def shifting_size_transport(method, url, headers, body, timeout, max_body):
            if url.endswith("/entity/currency"):
                return 200, {}, json.dumps({"rows": ds["currencies"]}).encode()
            if url.endswith("/entity/customerorder/metadata"):
                return 200, {}, json.dumps({"states": ds["states"]}).encode()
            if "offset=0" in url:
                return 200, {}, json.dumps({
                    "meta": {"size": 4, "limit": 2, "offset": 0},
                    "rows": ds["customerorder"][:2],
                }).encode()
            return 200, {}, json.dumps({
                "meta": {"size": 5, "limit": 2, "offset": 2},
                "rows": ds["customerorder"][2:4],
            }).encode()

        c_shift = MoySkladClient(
            base_settings(), bearer_creds(), transport=shifting_size_transport, page_limit=2
        )
        self.assertCleanBridgeError("ms_incomplete_snapshot", c_shift.fetch_snapshot)

        # 4. Out-of-order UUID pagination -> ms_invalid_pagination
        def unordered_transport(method, url, headers, body, timeout, max_body):
            if url.endswith("/entity/currency"):
                return 200, {}, json.dumps({"rows": ds["currencies"]}).encode()
            if url.endswith("/entity/customerorder/metadata"):
                return 200, {}, json.dumps({"states": ds["states"]}).encode()
            bad_orders = [ds["customerorder"][1], ds["customerorder"][0]]
            return 200, {}, json.dumps({
                "meta": {"size": 2, "limit": 1000, "offset": 0},
                "rows": bad_orders,
            }).encode()

        c_order = MoySkladClient(base_settings(), bearer_creds(), transport=unordered_transport)
        self.assertCleanBridgeError("ms_invalid_pagination", c_order.fetch_snapshot)

        # 5. USD order on RUB tenant -> ms_currency_mismatch; fractional kopek -> ms_invalid_money
        def bad_order_transport(override: dict):
            def _t(method, url, headers, body, timeout, max_body):
                if url.endswith("/entity/currency"):
                    return 200, {}, json.dumps({"rows": ds["currencies"]}).encode()
                if url.endswith("/entity/customerorder/metadata"):
                    return 200, {}, json.dumps({"states": ds["states"]}).encode()
                row = {**ds["customerorder"][0], **override}
                return 200, {}, json.dumps({
                    "meta": {"size": 1, "limit": 1000, "offset": 0},
                    "rows": [row],
                }).encode()
            return _t

        c_usd = MoySkladClient(
            base_settings(),
            bearer_creds(),
            transport=bad_order_transport({
                "rate": {"currency": {"meta": {"href": f"{DEFAULT_API_BASE}/entity/currency/{CUR_USD}"}}}
            }),
        )
        self.assertCleanBridgeError("ms_currency_mismatch", c_usd.fetch_snapshot)

        c_frac = MoySkladClient(
            base_settings(),
            bearer_creds(),
            transport=bad_order_transport({"sum": 100.5}),
        )
        self.assertCleanBridgeError("ms_invalid_money", c_frac.fetch_snapshot)

        # 6. Relative --state path, repeated unbound publish_snapshot, atomic rollback & source isolation
        with tempfile.TemporaryDirectory() as tmp:
            old_cwd = os.getcwd()
            os.chdir(tmp)
            try:
                rel_root = Path("rel-ms-state")
                rel_root.mkdir(mode=0o700)
                snap1 = {
                    "source": "moysklad",
                    "complete": True,
                    "snapshot_at": "2026-11-20T10:00:00Z",
                    "account_pin": ACCOUNT_UUID,
                    "currency": "RUB",
                    "timezone": "Europe/Moscow",
                    "pipelines": [{
                        "id": "customerorder",
                        "stages": [{"id": ST_OPEN, "sort_order": 0, "outcome": "open"}],
                    }],
                    "deals": [{
                        "id": ORDER(1),
                        "pipeline_id": "customerorder",
                        "stage_id": ST_OPEN,
                        "created_at": 1_763_630_000,
                        "updated_at": 1_763_630_100,
                        "closed_at": None,
                        "budget_minor": 150_000,
                    }],
                }
                publish_snapshot(rel_root, "unbound_ms", snap1)
                snap2 = {**snap1, "snapshot_at": "2026-11-21T10:00:00Z"}
                publish_snapshot(rel_root, "unbound_ms", snap2)
                self.assertEqual(
                    Analyst(analytics_path(rel_root, "unbound_ms")).info()["snapshot_at"],
                    "2026-11-21T10:00:00Z",
                )

                # Invalid snapshot fails closed and preserves snap2
                bad_snap = {**snap2, "snapshot_at": "2026-11-22T10:00:00Z", "complete": False}
                self.assertCleanBridgeError(
                    "ms_incomplete_snapshot", publish_snapshot, rel_root, "unbound_ms", bad_snap
                )
                self.assertEqual(
                    Analyst(analytics_path(rel_root, "unbound_ms")).info()["snapshot_at"],
                    "2026-11-21T10:00:00Z",
                )

                # Cross-source isolation against amoCRM DB and foreign private marker
                ingest_snapshot(rel_root, "amo_only", synthetic_snapshot())
                self.assertCleanBridgeError(
                    "ms_tenant_in_use", publish_snapshot, rel_root, "amo_only", snap1
                )
                self.assertCleanBridgeError(
                    "ms_tenant_in_use",
                    bind_moysklad,
                    rel_root,
                    "amo_only",
                    base_settings(),
                    bearer_creds(),
                )

                gc_priv = private_directory(rel_root, "gc_bound")
                write_private_json(gc_priv / "getcourse.json", {"version": 1})
                self.assertCleanBridgeError(
                    "ms_tenant_in_use",
                    bind_moysklad,
                    rel_root,
                    "gc_bound",
                    base_settings(),
                    bearer_creds(),
                )
            finally:
                os.chdir(old_cwd)

    def test_metadata_errors_cashout_refunds_binding_immutability_and_cli(self):
        ds = make_ms_dataset(DEFAULT_API_BASE)

        # Empty states -> ms_invalid_response
        c_empty_states = MoySkladClient(
            base_settings(),
            bearer_creds(),
            transport=lambda m, u, h, b, t, mb: (
                (200, {}, json.dumps({"rows": ds["currencies"]}).encode())
                if u.endswith("/entity/currency")
                else (200, {}, json.dumps({"states": []}).encode())
            ),
        )
        self.assertCleanBridgeError("ms_invalid_response", c_empty_states.fetch_snapshot)

        # Broken state reference on order -> ms_broken_reference; updated < created -> ms_invalid_dates
        def order_override_transport(override: dict):
            def _t(method, url, headers, body, timeout, max_body):
                if url.endswith("/entity/currency"):
                    return 200, {}, json.dumps({"rows": ds["currencies"]}).encode()
                if url.endswith("/entity/customerorder/metadata"):
                    return 200, {}, json.dumps({"states": ds["states"]}).encode()
                row = {**ds["customerorder"][0], **override}
                return 200, {}, json.dumps({
                    "meta": {"size": 1, "limit": 1000, "offset": 0},
                    "rows": [row],
                }).encode()
            return _t

        c_broken = MoySkladClient(
            base_settings(),
            bearer_creds(),
            transport=order_override_transport({
                "state": {"meta": {"href": f"{DEFAULT_API_BASE}/entity/customerorder/metadata/states/{ORDER(99)}"}}
            }),
        )
        self.assertCleanBridgeError("ms_broken_reference", c_broken.fetch_snapshot)

        c_dates = MoySkladClient(
            base_settings(),
            bearer_creds(),
            transport=order_override_transport({
                "created": "2026-11-15 12:00:00",
                "updated": "2026-11-14 12:00:00",
            }),
        )
        self.assertCleanBridgeError("ms_invalid_dates", c_dates.fetch_snapshot)

        # Cashout refund normalization + binding immutability + CLI ms-bind / ms-import
        cashout_spine = normalize_moysklad_payments(
            {
                "cashin": [{
                    "id": PAYDOC(31),
                    "accountId": ACCOUNT_UUID,
                    "applicable": True,
                    "moment": "2026-11-15 10:00:00",
                    "sum": 90_000,
                    "operations": [{"meta": {"href": f"{DEFAULT_API_BASE}/entity/customerorder/{ORDER(1)}"}, "sum": 90_000}],
                }],
                "cashout": [{
                    "id": PAYDOC(32),
                    "accountId": ACCOUNT_UUID,
                    "applicable": True,
                    "moment": "2026-11-15 11:00:00",
                    "sum": 25_000,
                    "operations": [{"meta": {"href": f"{DEFAULT_API_BASE}/entity/customerorder/{ORDER(1)}"}, "sum": 25_000}],
                }],
            },
            base_settings(),
            snapshot_at="2026-12-01T00:00:00Z",
        )
        self.assertEqual([(p["kind"], p["amount"]) for p in cashout_spine["payments"]], [
            ("payment", "900.00"),
            ("refund", "250.00"),
        ])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "state"
            root.mkdir(mode=0o700)
            bind_moysklad(root, "ms_imm", base_settings(), bearer_creds())
            self.assertCleanBridgeError(
                "ms_binding_mismatch",
                bind_moysklad,
                root,
                "ms_imm",
                base_settings(account_pin=WRONG_ACCOUNT_UUID),
                bearer_creds(),
                update=True,
            )
            # Token rotation with update=True preserves binding
            bind_moysklad(root, "ms_imm", base_settings(), basic_creds(), update=True)

            # CLI ms-bind + ms-import
            from io import StringIO
            from unittest.mock import patch
            from machine_bridge.cli import main as cli_main

            cli_state = Path(tmp) / "cli_state"
            cli_state.mkdir(mode=0o700)
            s_file = Path(tmp) / "ms-settings.json"
            c_file = Path(tmp) / "ms-creds.json"
            f_file = Path(tmp) / "ms-snap.json"
            s_file.write_text(json.dumps(base_settings()), encoding="utf-8")
            c_file.write_text(json.dumps(bearer_creds()), encoding="utf-8")
            f_file.write_text(
                json.dumps({
                    "source": "moysklad",
                    "complete": True,
                    "snapshot_at": "2026-11-25T10:00:00Z",
                    "account_pin": ACCOUNT_UUID,
                    "currency": "RUB",
                    "timezone": "Europe/Moscow",
                    "pipelines": [{
                        "id": "customerorder",
                        "stages": [{"id": ST_WON, "sort_order": 0, "outcome": "won"}],
                    }],
                    "deals": [{
                        "id": ORDER(1),
                        "pipeline_id": "customerorder",
                        "stage_id": ST_WON,
                        "created_at": 1_763_630_000,
                        "updated_at": 1_763_630_500,
                        "closed_at": 1_763_630_500,
                        "budget_minor": 250_000,
                    }],
                }),
                encoding="utf-8",
            )
            with patch("sys.stdout", new_callable=StringIO):
                self.assertEqual(
                    cli_main([
                        "ms-bind",
                        "--state", str(cli_state),
                        "--tenant", "cli_ms",
                        "--settings", str(s_file),
                        "--credentials", str(c_file),
                    ]),
                    0,
                )
                self.assertEqual(
                    cli_main([
                        "ms-import",
                        "--state", str(cli_state),
                        "--tenant", "cli_ms",
                        "--file", str(f_file),
                    ]),
                    0,
                )
            self.assertEqual(Analyst(analytics_path(cli_state, "cli_ms")).info()["deal_count"], 1)


if __name__ == "__main__":
    unittest.main()
