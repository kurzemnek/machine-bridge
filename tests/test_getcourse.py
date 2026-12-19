from __future__ import annotations

import contextlib
import fcntl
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
from machine_bridge.getcourse import (
    BINDING_FILE,
    BUDGET_FILE,
    CREDENTIALS_FILE,
    EXPORT_LOCK_FILE,
    MAX_BODY,
    MAX_REQUESTS_PER_2H,
    SOURCE,
    WINDOW_SECONDS,
    GetCourseClient,
    bind_getcourse,
    extract_getcourse_spine,
    import_getcourse_snapshot,
    load_getcourse_settings,
    publish_snapshot,
    sync_getcourse,
)
from machine_bridge.money_spine import ingest_spine, reconcile_won_vs_paid, spine_path
from machine_bridge.private_files import read_private_json, write_private_json
from machine_bridge.runtime import import_getcourse_runtime, initialize_runtime, run_once
from machine_bridge.share import publish_share, verify_analytics

PII_SENTINEL = "SYNTHETIC_GC_PII_MARKER student@example.invalid +79990001122 Анна Петрова Курс Python"
API_KEY = "gc_secret_key_SYNTHETIC_9988776655"
ACCOUNT_URL = "https://School.GetCourse.ru"


def base_settings(**overrides) -> dict:
    cfg = {
        "version": 1,
        "account_url": ACCOUNT_URL,
        "currency": "RUB",
        "source_timezone": "Europe/Moscow",
    }
    cfg.update(overrides)
    return cfg


def base_credentials(account_url: str = "https://school.getcourse.ru", key: str = API_KEY) -> dict:
    return {
        "version": 1,
        "account_url": account_url,
        "auth": {"type": "api_key", "key": key},
    }


def tabular_export_payload() -> dict:
    return {
        "success": True,
        "error": False,
        "info": {
            "fields": [
                "ID заказа",
                "Номер",
                "Пользователь",
                "Имя",
                "Фамилия",
                "Email",
                "Телефон",
                "Состав заказа",
                "Статус",
                "Стоимость, руб.",
                "Оплачено",
                "Валюта",
                "Дата создания",
                "Дата оплаты",
                "Дата завершения",
                "Комментарий",
                "Менеджер",
                "UTM",
            ],
            "items": [
                [
                    1001,
                    "GC-1001",
                    PII_SENTINEL,
                    "Анна",
                    "Петрова",
                    "student@example.invalid",
                    "+79990001122",
                    "Тариф Профессионал",
                    "Завершен",
                    "15 000.00",
                    "15\u00a0000,00",
                    "RUB",
                    "2026-11-10 12:00:00",
                    "2026-11-10 12:15:00",
                    "2026-11-10 12:20:00",
                    PII_SENTINEL,
                    "Иванов",
                    "utm_source=vk",
                ],
                [
                    "1002",
                    "GC-1002",
                    PII_SENTINEL,
                    "Борис",
                    "Сидоров",
                    "b@example.invalid",
                    "+79990003344",
                    "Рассрочка",
                    "Частично оплачен",
                    "30000 RUB",
                    "10 000,50 RUB",
                    "руб.",
                    "2026-11-11 09:30:00",
                    "2026-11-11",
                    "",
                    PII_SENTINEL,
                    "Иванов",
                    "utm_source=tg",
                ],
                [
                    1003,
                    "GC-1003",
                    PII_SENTINEL,
                    "Вера",
                    "Кузнецова",
                    "v@example.invalid",
                    "+79990005566",
                    "Мини-курс",
                    "Отменен",
                    "4990,00",
                    "",
                    "RUB",
                    "2026-11-12 18:00:00",
                    "",
                    "2026-11-13 10:00:00",
                    PII_SENTINEL,
                    "Петров",
                    "utm_medium=cpc",
                ],
                [
                    1004,
                    "GC-1004",
                    PII_SENTINEL,
                    "Глеб",
                    "Орлов",
                    "g@example.invalid",
                    "+79990007788",
                    "Бонусный доступ",
                    "payed",
                    "0",
                    "0",
                    "643",
                    "2026-11-14",
                    "",
                    "2026-11-14",
                    PII_SENTINEL,
                    "",
                    "",
                ],
            ],
        },
    }


@contextlib.contextmanager
def loopback_gc_server(handler_fn):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length) if length > 0 else b""
            status, headers, payload = handler_fn("POST", self.path, dict(self.headers), raw_body)
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self):
            status, headers, payload = handler_fn("GET", self.path, dict(self.headers), b"")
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
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


class GetCourseAdapterTests(unittest.TestCase):
    def assertCleanBridgeError(self, expected_code: str, callable_obj, *args, **kwargs) -> BridgeError:
        with self.assertRaises(BridgeError) as ctx:
            callable_obj(*args, **kwargs)
        exc = ctx.exception
        self.assertEqual(exc.code, expected_code)
        self.assertIsNone(exc.__context__)
        self.assertIsNone(exc.__cause__)
        self.assertNotIn(API_KEY, str(exc))
        self.assertNotIn(PII_SENTINEL, str(exc))
        return exc

    def test_settings_validation_defaults_and_idempotence(self):
        loaded = load_getcourse_settings(base_settings())
        self.assertEqual(loaded["account_url"], "https://school.getcourse.ru")
        self.assertEqual(loaded["scope"], "school.getcourse.ru")
        self.assertEqual(loaded["created_from"], "2020-01-01")
        self.assertIn("Завершен", loaded["outcomes"]["won"])
        self.assertIn("payed", loaded["outcomes"]["won"])
        self.assertIn("Частично оплачен", loaded["outcomes"]["open"])
        self.assertEqual(load_getcourse_settings(loaded), loaded)

        # Reject plain HTTP unless loopback_http=True on 127.0.0.1
        self.assertCleanBridgeError(
            "gc_invalid_account_url",
            load_getcourse_settings,
            base_settings(account_url="http://school.getcourse.ru"),
            loopback_http=True,
        )
        self.assertCleanBridgeError(
            "gc_invalid_account_url",
            load_getcourse_settings,
            base_settings(account_url="http://127.0.0.1:8080"),
            loopback_http=False,
        )
        loop_cfg = load_getcourse_settings(
            base_settings(account_url="http://127.0.0.1:8080/"), loopback_http=True
        )
        self.assertEqual(loop_cfg["account_url"], "http://127.0.0.1:8080")
        self.assertEqual(loop_cfg["scope"], "127.0.0.1")

        # Reject path, query, userinfo, duplicate status across outcomes, bad dates/tz/currency
        for bad_url in (
            "https://school.getcourse.ru/pl/api",
            "https://school.getcourse.ru?key=1",
            "https://user:pass@school.getcourse.ru",
            "https://localhost",
        ):
            self.assertCleanBridgeError(
                "gc_invalid_account_url",
                load_getcourse_settings,
                base_settings(account_url=bad_url),
            )
        self.assertCleanBridgeError(
            "gc_unsupported_currency",
            load_getcourse_settings,
            base_settings(currency="KZT"),
        )
        self.assertCleanBridgeError(
            "gc_invalid_timezone",
            load_getcourse_settings,
            base_settings(source_timezone="Mars/Olympus"),
        )
        self.assertCleanBridgeError(
            "gc_settings_invalid",
            load_getcourse_settings,
            base_settings(created_from="2026-02-30"),
        )
        self.assertCleanBridgeError(
            "gc_settings_invalid",
            load_getcourse_settings,
            base_settings(outcomes={"won": ["Новый"], "lost": [], "open": ["Новый"]}),
        )

    def test_two_step_export_loopback_http_and_post_body_secret_isolation(self):
        observed_requests: list[tuple[str, str, str, dict]] = []
        poll_counter = [0]

        def handler(method, path, headers, raw_body):
            parsed = urlsplit(path)
            form = parse_qs(raw_body.decode("utf-8"), keep_blank_values=True)
            observed_requests.append((method, parsed.path, parsed.query, form))
            if parsed.path == "/pl/api/account/deals":
                return (
                    200,
                    {"Content-Type": "application/json"},
                    json.dumps({"success": True, "info": {"export_id": 7755}}).encode("utf-8"),
                )
            if parsed.path == "/pl/api/account/exports/7755":
                poll_counter[0] += 1
                if poll_counter[0] == 1:
                    return (
                        200,
                        {"Content-Type": "application/json"},
                        json.dumps({
                            "success": False,
                            "error": True,
                            "error_code": 909,
                            "error_message": PII_SENTINEL,
                        }).encode("utf-8"),
                    )
                if poll_counter[0] == 2:
                    return (
                        200,
                        {"Content-Type": "application/json"},
                        json.dumps({"success": True, "info": {}}).encode("utf-8"),
                    )
                return (
                    200,
                    {"Content-Type": "application/json"},
                    json.dumps(tabular_export_payload(), ensure_ascii=False).encode("utf-8"),
                )
            return 404, {}, b"not found"

        with tempfile.TemporaryDirectory() as tmp, loopback_gc_server(handler) as origin:
            root = Path(tmp) / "state"
            root.mkdir(mode=0o700)
            settings = base_settings(account_url=origin, created_from="2024-05-01")
            creds = base_credentials(account_url=origin)
            bind_res = bind_getcourse(root, "school", settings, creds, loopback_http=True)
            self.assertTrue(bind_res["ok"])
            self.assertEqual(bind_res["auth_type"], "api_key")

            client = GetCourseClient(settings, creds, loopback_http=True, poll_interval=0.0)
            self.assertNotIn(API_KEY, repr(client))

            sync_res = sync_getcourse(
                root,
                "school",
                loopback_http=True,
                poll_interval=0.0,
                sync_spine=True,
            )
            self.assertEqual(sync_res["status"], "published")
            self.assertEqual(sync_res["source"], SOURCE)
            self.assertEqual(sync_res["deal_count"], 4)
            self.assertEqual(sync_res["spine_payment_count"], 2)

            # Verify POST body secret isolation: key NEVER sent in URL query string
            self.assertEqual(len(observed_requests), 4)  # 1 start + 3 polls
            for method, req_path, query, form in observed_requests:
                self.assertEqual(method, "POST")
                self.assertEqual(query, "")
                self.assertNotIn(API_KEY, req_path)
                self.assertEqual(form.get("key"), [API_KEY])
            self.assertEqual(observed_requests[0][3].get("created_at[from]"), ["2024-05-01"])

            # Verify 4 calls were recorded in getcourse-budget.json (0600)
            budget_path = root / "private" / "school" / BUDGET_FILE
            budget_doc = read_private_json(budget_path)
            self.assertEqual(len(budget_doc["calls"]), 4)

            # Verify zero PII in published SQLite vitrine and spine sidecar
            vitrine_db = analytics_path(root, "school")
            sidecar_db = spine_path(root, "school")
            for db_file in (vitrine_db, sidecar_db):
                raw_bytes = db_file.read_bytes()
                for forbidden in (
                    b"SYNTHETIC_GC_PII_MARKER",
                    b"student@example.invalid",
                    b"+79990001122",
                    "Анна".encode("utf-8"),
                    "Петрова".encode("utf-8"),
                    "Завершен".encode("utf-8"),
                    API_KEY.encode("utf-8"),
                ):
                    self.assertNotIn(forbidden, raw_bytes)

            # Verify share.verify_analytics, share.publish_share, Analyst, doctor, and Money Spine reconcile
            verified = verify_analytics(vitrine_db)
            self.assertEqual(verified["source"], "getcourse")
            self.assertEqual(verified["deal_count"], 4)

            share_dir = Path(tmp) / "share"
            shared = publish_share(root, "school", share_dir)
            self.assertEqual(shared["status"], "published")
            analyst = Analyst(share_dir / "analytics.sqlite3")
            q = analyst.query("SELECT SUM(budget_minor), COUNT(*) FROM deals")
            # 15000.00 + 30000.00 + 4990.00 + 0 = 49990.00 RUB = 4_999_000 kopeks
            self.assertEqual(q["rows"], [[4_999_000, 4]])

            reconciled = reconcile_won_vs_paid(vitrine_db)
            # Won deals: 1001 (paid 15000.00) and 1004 (paid 0 -> won_unpaid)
            # Open deal 1002: partially paid 10000.50 -> paid_not_won
            self.assertEqual(reconciled["won_deals_total"], 2)
            self.assertEqual(reconciled["paid_deals_total"], 2)
            self.assertEqual(reconciled["won_and_paid_count"], 1)
            self.assertEqual(reconciled["won_unpaid_count"], 1)
            self.assertEqual(reconciled["paid_not_won_count"], 1)
            self.assertEqual(reconciled["net_paid_minor"], 1_500_000 + 1_000_050)

            doc_report = run_doctor(root)
            self.assertTrue(doc_report["ok"], doc_report)

    def test_rate_budget_guard_and_single_flight_export_lock(self):
        now_box = [1_765_500_000]
        network_hits = [0]

        def transport(method, url, headers, body, timeout, max_body):
            network_hits[0] += 1
            if url.endswith("/pl/api/account/deals"):
                return 200, {}, json.dumps({"success": True, "info": {"export_id": "exp1"}}).encode()
            return 200, {}, json.dumps({
                "success": False,
                "error": True,
                "error_code": 909,
            }).encode()

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "state"
            root.mkdir(mode=0o700)
            bind_getcourse(root, "school", base_settings(), base_credentials())
            private = private_directory(root, "school")

            # 1. Pre-fill 89 calls inside the 2h window -> len(calls) + 2 = 91 > 90
            write_private_json(
                private / BUDGET_FILE,
                {"version": 1, "calls": [now_box[0] - 100] * (MAX_REQUESTS_PER_2H - 1)},
            )
            client = GetCourseClient(
                base_settings(),
                base_credentials(),
                private_dir=private,
                transport=transport,
                poll_interval=0.0,
                clock=lambda: now_box[0],
            )
            self.assertCleanBridgeError("gc_rate_budget_exhausted", client.fetch_snapshot)
            self.assertEqual(network_hits[0], 0)

            # 2. Advance clock past WINDOW_SECONDS (7200s): old calls expire, mid-poll budget cap works
            write_private_json(
                private / BUDGET_FILE,
                {
                    "version": 1,
                    "calls": [now_box[0] - WINDOW_SECONDS - 5] * 50 + [now_box[0] - 10] * 88,
                },
            )
            # 88 recent calls: Step 1 takes #89, Poll 1 takes #90 (returns 909 pending),
            # Poll 2 needs #91 -> fails closed BEFORE hitting network on Poll 2!
            self.assertCleanBridgeError("gc_rate_budget_exhausted", client.fetch_snapshot)
            self.assertEqual(network_hits[0], 2)

            # 3. Export timeout when max_polls exhausted under budget
            write_private_json(private / BUDGET_FILE, {"version": 1, "calls": []})
            client_timeout = GetCourseClient(
                base_settings(),
                base_credentials(),
                private_dir=private,
                transport=transport,
                poll_interval=0.0,
                max_polls=3,
                clock=lambda: now_box[0],
            )
            self.assertCleanBridgeError("gc_export_timeout", client_timeout.fetch_snapshot)

            # 4. Single-flight export lock (.getcourse-export.lock) raises gc_export_busy
            network_hits[0] = 0
            lock_fd = os.open(private / EXPORT_LOCK_FILE, os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.assertCleanBridgeError(
                    "gc_export_busy",
                    sync_getcourse,
                    root,
                    "school",
                    transport=transport,
                    poll_interval=0.0,
                )
                self.assertEqual(network_hits[0], 0)
            finally:
                os.close(lock_fd)

    def test_file_export_webhook_dict_import_backup_and_relative_state(self):
        webhook_payload = {
            "source": "getcourse",
            "complete": True,
            "account_url": "https://school.getcourse.ru",
            "snapshot_at": "2026-12-01T12:00:00Z",
            "deals": [
                {
                    "id": 501,
                    "number": "W-501",
                    "status": "payed",
                    "created_at": "2026-11-20 10:00:00",
                    "payed_at": "2026-11-20 10:05:00",
                    "status_changed_at": "2026-11-20 10:06:00",
                    "cost_money": "12 500,25",
                    "payed_money": "12 500,25",
                    "currency": "RUB",
                    "Email": "secret@example.invalid",
                    "Телефон": "+70001112233",
                    "Комментарий": PII_SENTINEL,
                },
                {
                    "id": 502,
                    "status": "Новый",
                    "created_at": "2026-11-21 15:00:00",
                    "status_changed_at": "2026-11-21 16:00:00",
                    "price": "5000",
                    "paid": "0",
                    "Пользователь": PII_SENTINEL,
                },
            ],
        }

        with tempfile.TemporaryDirectory() as tmp:
            old_cwd = os.getcwd()
            os.chdir(tmp)
            try:
                rel_state = Path("rel-gc-state")
                rel_state.mkdir(mode=0o700)

                # Bind in file_export mode (credentials=None) using relative --state
                bind_res = bind_getcourse(rel_state, "academy", base_settings(), None)
                self.assertEqual(bind_res["auth_type"], "file_export")

                # Network sync must fail closed in file_export mode
                self.assertCleanBridgeError("gc_file_import_required", sync_getcourse, rel_state, "academy")

                # First import via runtime helper + second import directly over existing DB on relative path
                rt_status = import_getcourse_runtime(rel_state, "academy", webhook_payload)
                self.assertEqual(rt_status["phase"], "ready")
                self.assertEqual(rt_status["deal_count"], 2)

                imp_res = import_getcourse_snapshot(
                    rel_state, "academy", webhook_payload, sync_spine=True
                )
                self.assertEqual(imp_res["deal_count"], 2)
                self.assertEqual(imp_res["spine_payment_count"], 1)

                # Standalone extract_getcourse_spine works and validates cleanly
                spine_pkg = extract_getcourse_spine(
                    webhook_payload, base_settings(), snapshot_at="2026-12-01T12:00:00Z"
                )
                self.assertEqual(len(spine_pkg["payments"]), 1)
                self.assertEqual(spine_pkg["payments"][0]["id"], "gc_pay_501")
                self.assertEqual(spine_pkg["payments"][0]["amount"], "12500.25")
                ingest_spine(rel_state, "academy", spine_pkg)

                # Backup & restore roundtrip verifies idempotent load_getcourse_settings
                archive_dir = Path("backups")
                archive_dir.mkdir(mode=0o700)
                archive_file = archive_dir / "academy.tar"
                b_res = backup_tenant(rel_state, "academy", archive_file)
                self.assertTrue(b_res["ok"])
                restored_root = Path("restored-dir")
                restored_parent = Path(".")
                os.chmod(restored_parent, 0o700)
                r_res = restore_tenant(archive_file, restored_root, expected_mode="getcourse")
                self.assertEqual(r_res["source"], "getcourse")
            finally:
                os.chdir(old_cwd)

    def test_adversarial_http_errors_redirects_money_isolation_and_atomic_rollback(self):
        # 1. Redirect 302 rejected without following; 500 error body never read/leaked
        with loopback_gc_server(
            lambda m, p, h, b: (302, {"Location": "https://evil.example/steal"}, PII_SENTINEL.encode("utf-8"))
        ) as origin:
            client = GetCourseClient(
                base_settings(account_url=origin),
                base_credentials(account_url=origin),
                loopback_http=True,
                poll_interval=0.0,
            )
            self.assertCleanBridgeError("gc_redirect_rejected", client.fetch_snapshot)

        with loopback_gc_server(
            lambda m, p, h, b: (401, {"Content-Type": "text/plain"}, PII_SENTINEL.encode("utf-8"))
        ) as origin:
            client = GetCourseClient(
                base_settings(account_url=origin),
                base_credentials(account_url=origin),
                loopback_http=True,
                poll_interval=0.0,
            )
            self.assertCleanBridgeError("gc_authorization_failed", client.fetch_snapshot)

        # Oversized body > MAX_BODY
        def huge_transport(method, url, headers, body, timeout, max_body):
            return 200, {}, b"x" * (MAX_BODY + 1)

        client_huge = GetCourseClient(
            base_settings(), base_credentials(), transport=huge_transport, poll_interval=0.0
        )
        self.assertCleanBridgeError("gc_response_too_large", client_huge.fetch_snapshot)

        # GetCourse API-level error codes (never echoing error_message)
        for err_code, expected in (
            (901, "gc_authorization_failed"),
            (903, "gc_rate_budget_exhausted"),
            (905, "gc_export_busy"),
            (999, "gc_api_error"),
        ):
            def api_err_transport(method, url, headers, body, timeout, max_body, code=err_code):
                return 200, {}, json.dumps({
                    "success": False,
                    "error": True,
                    "error_code": code,
                    "error_message": PII_SENTINEL,
                }).encode("utf-8")

            c = GetCourseClient(
                base_settings(), base_credentials(), transport=api_err_transport, poll_interval=0.0
            )
            self.assertCleanBridgeError(expected, c.fetch_snapshot)

        # 2. Money edge cases & currency mismatch & atomic rollback preserving previous snapshot
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "state"
            root.mkdir(mode=0o700)
            bind_getcourse(root, "school", base_settings(), None)
            good_import = {
                "source": "getcourse",
                "complete": True,
                "scope": "school.getcourse.ru",
                "snapshot_at": "2026-11-15T10:00:00Z",
                "info": tabular_export_payload()["info"],
            }
            import_getcourse_snapshot(root, "school", good_import)
            before_info = Analyst(analytics_path(root, "school")).info()

            for bad_money, expected_err in (
                ("15,000", "gc_invalid_money"),       # comma followed by 3 digits is ambiguous
                ("15,000.00", "gc_invalid_money"),    # mixed comma and dot
                ("10.005", "gc_invalid_money"),       # sub-kopek precision
                ("-100", "gc_invalid_money"),         # negative
                ("15000 USD", "gc_currency_mismatch"),
            ):
                bad_payload = {
                    "source": "getcourse",
                    "complete": True,
                    "scope": "school.getcourse.ru",
                    "snapshot_at": "2026-11-16T10:00:00Z",
                    "deals": [{
                        "id": 1,
                        "status": "Новый",
                        "created_at": "2026-11-15 10:00:00",
                        "cost_money": bad_money,
                    }],
                }
                self.assertCleanBridgeError(
                    expected_err, import_getcourse_snapshot, root, "school", bad_payload
                )

            # Previous snapshot and snapshot_at remain completely intact
            after_info = Analyst(analytics_path(root, "school")).info()
            self.assertEqual(after_info["snapshot_at"], before_info["snapshot_at"])
            self.assertEqual(after_info["deal_count"], 4)

            # 3. Cross-source tenant isolation
            ingest_snapshot(root, "amo_tenant", synthetic_snapshot())
            self.assertCleanBridgeError(
                "gc_tenant_in_use",
                bind_getcourse,
                root,
                "amo_tenant",
                base_settings(),
                base_credentials(),
            )
            self.assertCleanBridgeError(
                "gc_tenant_in_use",
                publish_snapshot,
                root,
                "amo_tenant",
                {
                    "source": "getcourse",
                    "complete": True,
                    "snapshot_at": "2026-11-15T10:00:00Z",
                    "account_url": "https://school.getcourse.ru",
                    "scope": "school.getcourse.ru",
                    "currency": "RUB",
                    "timezone": "Europe/Moscow",
                    "pipelines": [{"id": "orders", "stages": [{"id": "new", "sort_order": 10, "outcome": "open"}]}],
                    "deals": [],
                },
            )

            # Foreign private marker isolation (e.g. moysklad.json in private/<tenant>)
            foreign_priv = private_directory(root, "foreign_ms")
            write_private_json(foreign_priv / "moysklad.json", {"version": 1})
            self.assertCleanBridgeError(
                "gc_tenant_in_use",
                bind_getcourse,
                root,
                "foreign_ms",
                base_settings(),
                base_credentials(),
            )

            # Runtime run_once integration in API mode
            api_root = Path(tmp) / "rt_state"
            api_root.mkdir(mode=0o700)
            bind_getcourse(api_root, "live_gc", base_settings(), base_credentials())
            initialize_runtime(api_root, "live_gc", mode="getcourse", interval_seconds=3600)

            def ok_transport(method, url, headers, body, timeout, max_body):
                if url.endswith("/pl/api/account/deals"):
                    return 200, {}, json.dumps({"success": True, "info": {"export_id": 1}}).encode()
                return 200, {}, json.dumps(tabular_export_payload()).encode("utf-8")

            rt_res = run_once(api_root, "live_gc", transport=ok_transport)
            self.assertEqual(rt_res["phase"], "ready")
            self.assertEqual(rt_res["deal_count"], 4)

    def test_custom_cyrillic_outcomes_update_stability_and_cli_integration(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "state"
            root.mkdir(mode=0o700)
            custom_outcomes = {
                "won": ["Завершен"],
                "lost": ["Отменен"],
                "open": ["Новый", "Рассрочка банка"],
            }
            settings_v1 = base_settings(created_from="2023-01-01", outcomes=custom_outcomes)
            bind_getcourse(root, "custom_gc", settings_v1, base_credentials())

            # Mutable change without update=True -> gc_binding_mismatch
            settings_v2 = base_settings(created_from="2024-01-01", outcomes=custom_outcomes)
            self.assertCleanBridgeError(
                "gc_binding_mismatch",
                bind_getcourse,
                root,
                "custom_gc",
                settings_v2,
                base_credentials(),
                update=False,
            )
            # Identity change even with update=True -> gc_binding_mismatch
            self.assertCleanBridgeError(
                "gc_binding_mismatch",
                bind_getcourse,
                root,
                "custom_gc",
                base_settings(account_url="https://other.getcourse.ru", outcomes=custom_outcomes),
                base_credentials(account_url="https://other.getcourse.ru"),
                update=True,
            )
            # Mutable change + key rotation with update=True succeeds
            rotated_creds = base_credentials(key="rotated_gc_secret_key_999")
            bind_getcourse(root, "custom_gc", settings_v2, rotated_creds, update=True)

            payload = {
                "source": "getcourse",
                "complete": True,
                "scope": "school.getcourse.ru",
                "snapshot_at": "2026-12-05T10:00:00Z",
                "deals": [
                    {
                        "id": 901,
                        "status": "Рассрочка банка",
                        "created_at": "2026-12-01 10:00:00",
                        "cost_money": "25000",
                    }
                ],
            }
            import_getcourse_snapshot(root, "custom_gc", payload)
            first_keys = Analyst(analytics_path(root, "custom_gc")).query("SELECT deal_key FROM deals")["rows"]
            self.assertEqual(len(first_keys), 1)
            self.assertNotIn("Рассрочка".encode("utf-8"), analytics_path(root, "custom_gc").read_bytes())

            # Unmapped status, duplicate deal ID, and finished_at < created_at fail closed
            for bad_deals, expected in (
                (
                    [{"id": 1, "status": "Неизвестный", "created_at": "2026-12-01 10:00:00", "cost_money": "100"}],
                    "gc_outcome_unmapped",
                ),
                (
                    [
                        {"id": 1, "status": "Новый", "created_at": "2026-12-01 10:00:00", "cost_money": "100"},
                        {"id": "1", "status": "Новый", "created_at": "2026-12-01 10:00:00", "cost_money": "100"},
                    ],
                    "gc_duplicate_id",
                ),
                (
                    [{
                        "id": 1,
                        "status": "Завершен",
                        "created_at": "2026-12-05 10:00:00",
                        "finished_at": "2026-12-01 10:00:00",
                        "cost_money": "100",
                    }],
                    "gc_invalid_dates",
                ),
            ):
                self.assertCleanBridgeError(
                    expected,
                    import_getcourse_snapshot,
                    root,
                    "custom_gc",
                    {**payload, "deals": bad_deals},
                )

            # CLI gc-bind + gc-import roundtrip
            from io import StringIO
            from unittest.mock import patch
            from machine_bridge.cli import main as cli_main

            cli_state = Path(tmp) / "cli_state"
            cli_state.mkdir(mode=0o700)
            settings_file = Path(tmp) / "gc-settings.json"
            export_file = Path(tmp) / "gc-export.json"
            settings_file.write_text(json.dumps(settings_v1, ensure_ascii=False), encoding="utf-8")
            export_file.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
            with patch("sys.stdout", new_callable=StringIO):
                self.assertEqual(
                    cli_main([
                        "gc-bind",
                        "--state", str(cli_state),
                        "--tenant", "cli_gc",
                        "--settings", str(settings_file),
                    ]),
                    0,
                )
                self.assertEqual(
                    cli_main([
                        "gc-import",
                        "--state", str(cli_state),
                        "--tenant", "cli_gc",
                        "--file", str(export_file),
                    ]),
                    0,
                )
            self.assertEqual(Analyst(analytics_path(cli_state, "cli_gc")).info()["deal_count"], 1)


if __name__ == "__main__":
    unittest.main()
