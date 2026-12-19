"""End-to-end integration tests for Machine Bridge v0.8.0 (all 5 new connectors + Hosted + Spine + Doctor)."""

from __future__ import annotations

import gzip
from http.client import HTTPConnection
import io
import json
from pathlib import Path
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout

from machine_bridge.analyst import Analyst
from machine_bridge.backup import backup_tenant, restore_tenant
from machine_bridge.cli import main as cli_main
from machine_bridge.core import analytics_path
from machine_bridge.doctor import run_doctor
from machine_bridge.errors import BridgeError
from machine_bridge.getcourse import bind_getcourse, extract_getcourse_spine
from machine_bridge.hosted import HostedStore
from machine_bridge.hosted_gateway import make_hosted_gateway
from machine_bridge.hosted_runtime import HostedRuntime
from machine_bridge.megaplan import bind_megaplan
from machine_bridge.money_spine import ingest_spine, reconcile_won_vs_paid
from machine_bridge.moysklad import bind_moysklad, fetch_moysklad_spine
from machine_bridge.onec import normalize_onec_payments
from machine_bridge.retailcrm import bind_retailcrm, extract_retailcrm_spine
from machine_bridge.runtime import import_getcourse_runtime, initialize_runtime, run_once, runtime_status
from machine_bridge.share import publish_share, verify_analytics
from machine_bridge.yclients import bind_yclients


PII_CANARY = "ПДН_ИВАНОВ_ИВАН_+79990001122_ivan@school.ru_ИНН7701234567"


def _gc_transport(method, url, headers, body, timeout, max_body):
    # Ensure secret key is in POST body, NEVER in URL query!
    if "key=" in url:
        return 400, {}, b""
    if url.endswith("/pl/api/account/deals"):
        payload = {"success": True, "info": {"export_id": 777}}
    elif url.endswith("/pl/api/account/exports/777"):
        payload = {
            "success": True,
            "info": {
                "fields": ["ID заказа", "Статус", "Дата создания", "Дата оплаты",
                           "Стоимость, руб.", "Оплачено", "Email", "Телефон"],
                "items": [
                    ["5001", "Завершен", "2026-11-01 10:00:00", "2026-11-01 10:05:00",
                     "49 900.00", "49 900.00", PII_CANARY, PII_CANARY],
                    ["5002", "Ожидаем оплаты", "2026-11-02 12:00:00", "",
                     "19 900.00", "0.00", PII_CANARY, PII_CANARY],
                ],
            },
        }
    else:
        return 404, {}, b""
    return 200, {"Content-Type": "application/json"}, json.dumps(payload).encode("utf-8")


MS_CUR_UUID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1"
MS_ST_OPEN = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb1"
MS_ST_WON = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb2"
MS_ORD_1 = "cccccccc-cccc-cccc-cccc-ccccccccccc1"
MS_ORD_2 = "cccccccc-cccc-cccc-cccc-ccccccccccc2"
MS_PAY_1 = "dddddddd-dddd-dddd-dddd-ddddddddddd1"
MS_ACC_ID = "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeee1"


def _ms_transport(method, url, headers, body, timeout, max_body):
    if "/entity/currency" in url:
        payload = {"rows": [{
            "id": MS_CUR_UUID, "accountId": MS_ACC_ID, "isoCode": "RUB", "code": "643",
            "meta": {"href": f"https://api.moysklad.ru/api/remap/1.2/entity/currency/{MS_CUR_UUID}"},
        }]}
    elif "/entity/customerorder/metadata" in url:
        payload = {"states": [
            {"id": MS_ST_OPEN, "name": PII_CANARY, "stateType": "Regular",
             "meta": {"href": f"https://api.moysklad.ru/api/remap/1.2/entity/customerorder/metadata/states/{MS_ST_OPEN}"}},
            {"id": MS_ST_WON, "name": PII_CANARY, "stateType": "Successful",
             "meta": {"href": f"https://api.moysklad.ru/api/remap/1.2/entity/customerorder/metadata/states/{MS_ST_WON}"}},
        ]}
    elif "/entity/customerorder" in url:
        payload = {
            "meta": {"size": 2, "limit": 1000, "offset": 0},
            "rows": [
                {
                    "id": MS_ORD_1, "accountId": MS_ACC_ID, "applicable": True,
                    "sum": 2500000,  # 25,000.00 RUB in kopeks!
                    "created": "2026-11-03 10:00:00.000",
                    "updated": "2026-11-04 12:00:00.000",
                    "description": PII_CANARY,
                    "state": {"meta": {"href": f"https://api.moysklad.ru/api/remap/1.2/entity/customerorder/metadata/states/{MS_ST_WON}"}},
                    "rate": {"currency": {"meta": {"href": f"https://api.moysklad.ru/api/remap/1.2/entity/currency/{MS_CUR_UUID}"}}},
                },
                {
                    "id": MS_ORD_2, "accountId": MS_ACC_ID, "applicable": True,
                    "sum": 1000000,
                    "created": "2026-11-05 10:00:00.000",
                    "updated": "2026-11-05 11:00:00.000",
                    "state": {"meta": {"href": f"https://api.moysklad.ru/api/remap/1.2/entity/customerorder/metadata/states/{MS_ST_OPEN}"}},
                    "rate": {"currency": {"meta": {"href": f"https://api.moysklad.ru/api/remap/1.2/entity/currency/{MS_CUR_UUID}"}}},
                },
            ],
        }
    elif "/entity/paymentin" in url:
        payload = {
            "meta": {"size": 1, "limit": 1000, "offset": 0},
            "rows": [{
                "id": MS_PAY_1, "accountId": MS_ACC_ID, "applicable": True,
                "sum": 2500000, "vatSum": 0,
                "moment": "2026-11-04 11:30:00.000",
                "operations": [{
                    "meta": {"href": f"https://api.moysklad.ru/api/remap/1.2/entity/customerorder/{MS_ORD_1}",
                             "type": "customerorder"},
                    "linkedSum": 2500000,
                }],
            }],
        }
    elif any(ep in url for ep in ("/entity/cashin", "/entity/paymentout", "/entity/cashout")):
        payload = {"meta": {"size": 0, "limit": 1000, "offset": 0}, "rows": []}
    else:
        return 404, {}, b""
    compressed = gzip.compress(json.dumps(payload).encode("utf-8"))
    return 200, {"Content-Type": "application/json", "Content-Encoding": "gzip"}, compressed


def _rcrm_transport(method, url, headers, body, timeout, max_body):
    if not headers.get("X-API-KEY") or "apiKey=" in url:
        return 403, {}, b""
    if "/api/v5/reference/sites" in url:
        payload = {"success": True, "sites": {"main-shop": {"code": "main-shop", "currency": "RUB", "name": PII_CANARY}}}
    elif "/api/v5/reference/statuses" in url:
        payload = {"success": True, "statuses": {
            "new": {"code": "new", "ordering": 10, "group": "new", "active": True, "name": PII_CANARY},
            "complete": {"code": "complete", "ordering": 20, "group": "complete", "active": True, "name": PII_CANARY},
        }}
    elif "/api/v5/orders" in url:
        payload = {
            "success": True,
            "pagination": {"limit": 100, "currentPage": 1, "totalCount": 1, "totalPageCount": 1},
            "orders": [{
                "id": 901, "site": "main-shop", "status": "complete",
                "totalSumm": 12500.50,
                "createdAt": "2026-11-06 09:00:00",
                "statusUpdatedAt": "2026-11-07 15:00:00",
                "firstName": PII_CANARY, "phone": PII_CANARY,
                "payments": {"p1": {"id": 301, "status": "paid", "amount": 12500.50, "paidAt": "2026-11-06 09:05:00"}},
            }],
        }
    else:
        return 404, {}, b""
    return 200, {"Content-Type": "application/json"}, json.dumps(payload).encode("utf-8")


def _yc_transport(method, url, headers, body, timeout, max_body):
    if not headers.get("Authorization", "").startswith("Bearer "):
        return 401, {}, b""
    if "/records/104501" in url:
        payload = {
            "success": True,
            "meta": {"total_count": 2},
            "data": [
                {
                    "id": 7001, "company_id": 104501, "attendance": 1, "deleted": False,
                    "paid_full": 1,
                    "create_date": "2026-11-08T10:00:00+03:00",
                    "last_change_date": "2026-11-09T14:00:00+03:00",
                    "date": "2026-11-09 13:00:00",
                    "services": [{"id": 1, "title": PII_CANARY, "cost": 4500}],
                    "client": {"name": PII_CANARY, "phone": PII_CANARY},
                },
                {
                    "id": 7002, "company_id": 104501, "attendance": -1, "deleted": False,
                    "paid_full": 0,
                    "create_date": "2026-11-08T11:00:00+03:00",
                    "last_change_date": "2026-11-09T15:00:00+03:00",
                    "date": "2026-11-09 14:30:00",
                    "services": [{"id": 2, "title": PII_CANARY, "cost": 3000}],
                },
            ],
        }
        return 200, {"Content-Type": "application/json"}, json.dumps(payload).encode("utf-8")
    return 404, {}, b""


def _mp_transport(method, url, headers, body, timeout, max_body):
    if not headers.get("Authorization", "").startswith("Bearer "):
        return 401, {}, b""
    if "/api/v3/dealProgram" in url:
        payload = {"data": [{
            "contentType": "Program", "id": "4", "name": PII_CANARY,
            "states": [
                {"contentType": "ProgramState", "id": "41", "position": 10, "result": "intermediate", "name": PII_CANARY},
                {"contentType": "ProgramState", "id": "42", "position": 20, "result": "positive", "name": PII_CANARY},
            ],
        }]}
    elif "/api/v3/deal" in url:
        if "pageAfter" in url:
            payload = {"data": []}
        else:
            payload = {"data": [{
                "contentType": "Deal", "id": "8801", "name": PII_CANARY,
                "program": {"contentType": "Program", "id": "4"},
                "state": {"contentType": "ProgramState", "id": "42"},
                "timeCreated": {"contentType": "DateTime", "value": "2026-11-05T08:00:00Z"},
                "timeUpdated": {"contentType": "DateTime", "value": "2026-11-10T12:00:00Z"},
                "finalPrice": {"contentType": "Money", "currency": "RUB", "value": 95000},
            }]}
    else:
        return 404, {}, b""
    return 200, {"Content-Type": "application/json"}, json.dumps(payload).encode("utf-8")


class AllSourcesV08E2ETests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.work.chmod(0o700)
        self.state = self.work / "state"
        self.share_root = self.work / "share"
        self.hosted_db = self.work / "grants" / "hosted.sqlite3"

    def test_all_five_new_sources_runtime_share_backup_hosted_spine_and_doctor(self):
        # 1. GetCourse (2-step Export API + rate budget + backup + hosted timed token)
        bind_getcourse(
            self.state, "gc_school",
            {"version": 1, "account_url": "https://zerocoder.getcourse.ru",
             "currency": "RUB", "source_timezone": "Europe/Moscow"},
            {"version": 1, "account_url": "https://zerocoder.getcourse.ru",
             "auth": {"type": "api_key", "key": "gc_secret_read_only_key_12345"}},
        )
        initialize_runtime(self.state, "gc_school", mode="getcourse", interval_seconds=1800)
        st_gc = run_once(self.state, "gc_school", transport=_gc_transport)
        self.assertEqual(st_gc["phase"], "ready")
        self.assertEqual(st_gc["deal_count"], 2)

        # 2. MoySklad (gzip remap/1.2 + Money Spine paymentin)
        bind_moysklad(
            self.state, "ms_trade",
            {"version": 1, "account_pin": MS_ACC_ID,
             "currency": "RUB", "source_timezone": "Europe/Moscow"},
            {"version": 1, "auth": {"type": "bearer", "token": "ms_bearer_token_secret_12345"}},
        )
        initialize_runtime(self.state, "ms_trade", mode="moysklad", interval_seconds=900)
        st_ms = run_once(self.state, "ms_trade", transport=_ms_transport)
        self.assertEqual(st_ms["phase"], "ready")
        self.assertEqual(st_ms["deal_count"], 2)
        ms_spine = fetch_moysklad_spine(
            self.state, "ms_trade", transport=_ms_transport,
            snapshot_at="2026-11-12T00:00:00Z",
        )
        ingest_spine(self.state, "ms_trade", ms_spine)
        ms_rec = reconcile_won_vs_paid(analytics_path(self.state, "ms_trade"))
        self.assertEqual(ms_rec["won_and_paid_count"], 1)
        self.assertEqual(ms_rec["net_paid_minor"], 2500000)

        # 3. RetailCRM (X-API-KEY v5 + 1C bank payment reconciliation!)
        bind_retailcrm(
            self.state, "rcrm_shop",
            {"version": 1, "account_url": "https://shop.retailcrm.ru",
             "currency": "RUB", "source_timezone": "Europe/Moscow"},
            {"version": 1, "account_url": "https://shop.retailcrm.ru",
             "api_key": "rcrm_secret_key_12345"},
        )
        initialize_runtime(self.state, "rcrm_shop", mode="retailcrm", interval_seconds=900)
        st_rcrm = run_once(self.state, "rcrm_shop", transport=_rcrm_transport)
        self.assertEqual(st_rcrm["phase"], "ready")
        self.assertEqual(st_rcrm["deal_count"], 1)

        # Reconcile RetailCRM order 901 with a 1C bank receipt!
        onec_for_rcrm = normalize_onec_payments(
            [{
                "Ref_Key": "77777777-7777-7777-7777-777777777701",
                "DeletionMark": False, "Posted": True,
                "Date": "2026-11-07T12:00:00",
                "СуммаДокумента": "12500.50",
                "СтавкаНДС": "НДС20",
                "ВидОперации": "ОплатаОтПокупателя",
                "link_key": "RCRM-901",
            }],
            deal_links={"RCRM-901": "901"},
            currency="RUB", source_timezone="Europe/Moscow",
            snapshot_at="2026-11-12T00:00:00Z",
            target_source="retailcrm", target_binding="shop.retailcrm.ru",
        )
        ingest_spine(self.state, "rcrm_shop", onec_for_rcrm["package"])
        rcrm_rec = reconcile_won_vs_paid(analytics_path(self.state, "rcrm_shop"), vat_mode="incl")
        self.assertEqual(rcrm_rec["won_and_paid_count"], 1)
        self.assertEqual(rcrm_rec["net_paid_minor"], 1250050)

        # 4. YCLIENTS (records + attendance)
        bind_yclients(
            self.state, "yc_clinic",
            {"version": 1, "company_ids": [104501],
             "currency": "RUB", "source_timezone": "Europe/Moscow"},
            {"version": 1, "partner_token": "yc_partner_secret_123", "user_token": "yc_user_secret_456"},
        )
        initialize_runtime(self.state, "yc_clinic", mode="yclients", interval_seconds=900)
        st_yc = run_once(self.state, "yc_clinic", transport=_yc_transport)
        self.assertEqual(st_yc["phase"], "ready")
        self.assertEqual(st_yc["deal_count"], 2)

        # 5. Megaplan (REST v3 + pageAfter + Money/DateTime)
        bind_megaplan(
            self.state, "mp_agency",
            {"version": 1, "account_url": "https://agency.megaplan.ru",
             "currency": "RUB", "source_timezone": "Europe/Moscow"},
            {"version": 1, "account_url": "https://agency.megaplan.ru",
             "access_token": "mp_bearer_secret_12345"},
        )
        initialize_runtime(self.state, "mp_agency", mode="megaplan", interval_seconds=900)
        st_mp = run_once(self.state, "mp_agency", transport=_mp_transport)
        self.assertEqual(st_mp["phase"], "ready")
        self.assertEqual(st_mp["deal_count"], 1)

        # Verify share, Analyst, backup/restore, zero PII, and hosted timed token across ALL 5!
        store = HostedStore(self.hosted_db)
        tokens = {}
        for index, (tenant, expected_source, expected_deals) in enumerate([
            ("gc_school", "getcourse", 2),
            ("ms_trade", "moysklad", 2),
            ("rcrm_shop", "retailcrm", 1),
            ("yc_clinic", "yclients", 2),
            ("mp_agency", "megaplan", 1),
        ]):
            db = analytics_path(self.state, tenant)
            self.assertNotIn(PII_CANARY.encode("utf-8"), db.read_bytes())
            meta = verify_analytics(db)
            self.assertEqual(meta["source"], expected_source)
            self.assertEqual(meta["deal_count"], expected_deals)

            # Backup & restore without credentials (even with getcourse-budget.json present!)
            tar_path = self.work / f"{tenant}.tar"
            bkp = backup_tenant(self.state, tenant, tar_path)
            self.assertEqual(bkp["source"], expected_source)
            self.assertTrue(bkp["requires_authorization"])
            rest_dir = self.work / f"restored_{index}"
            rest = restore_tenant(tar_path, rest_dir, expected_mode=expected_source)
            self.assertEqual(rest["mode"], expected_source)
            self.assertEqual(runtime_status(rest_dir, tenant)["phase"], "waiting_authorization")

            # Publish share & issue hosted timed token
            publish_share(self.state, tenant, self.share_root / tenant)
            grant = store.create_grant(tenant, ttl="24h", currency="RUB")
            store.connect_grant(grant["grant_id"], currency="RUB")
            tokens[tenant] = (grant["access_token"], expected_deals)

        ro_store = HostedStore(self.hosted_db, read_only=True)
        gateway = make_hosted_gateway(ro_store, self.share_root, "amo.kurzemnek.ru", port=0)
        port = gateway.server_address[1]
        thread = threading.Thread(target=gateway.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        self.addCleanup(gateway.server_close)
        self.addCleanup(gateway.shutdown)

        for tenant, (tok, expected_deals) in tokens.items():
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(
                "POST", "/mcp",
                body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                 "params": {"name": "bridge_query",
                                            "arguments": {"sql": "SELECT COUNT(*) FROM deals"}}}),
                headers={"Host": "amo.kurzemnek.ru", "Content-Type": "application/json",
                         "Authorization": f"Bearer {tok}"},
            )
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            body = json.loads(resp.read())
            self.assertEqual(body["result"]["structuredContent"]["rows"], [[expected_deals]])
            conn.close()

        # 6. GetCourse file_export tenant works cleanly with HostedRuntime.sync_all()
        bind_getcourse(
            self.state, "gc_file",
            {"version": 1, "account_url": "https://closed.getcourse.ru",
             "currency": "RUB", "source_timezone": "Europe/Moscow"},
            None,
        )
        import_getcourse_runtime(self.state, "gc_file", {
            "source": "getcourse",
            "complete": True,
            "account_url": "https://closed.getcourse.ru",
            "fetched_at": "2026-11-12T08:00:00Z",
            "items": [{"id": "1", "status": "payed", "created_at": "2026-11-10 12:00:00",
                       "payed_at": "2026-11-10 12:05:00", "price": "9900", "paid": "9900"}],
        })
        g_file = store.create_grant("gc_file", ttl="7d", currency="RUB")
        store.connect_grant(g_file["grant_id"], currency="RUB")
        hr = HostedRuntime(store, self.state, self.share_root)
        self.assertEqual(hr.sync_tenant("gc_file")["phase"], "ready")
        self.assertTrue((self.share_root / "gc_file" / "analytics.sqlite3").is_file())

        # Doctor audit across all 6 tenants + hosted.sqlite3
        doc_res = run_doctor(self.state, hosted_db=self.hosted_db)
        self.assertTrue(doc_res["ok"], msg=json.dumps(doc_res, indent=2))

    def test_v08_security_audit_round1_regressions(self):
        from machine_bridge.core import ingest_snapshot, private_directory
        from machine_bridge.onec import bind_onec, import_onec_snapshot, sync_onec
        from machine_bridge.package import ingest_package

        # Finding #1: Real 25-column GetCourse export with "Получено", "Стоимость, RUB",
        # and a tail custom field named "Сумма" -> must record gross "Оплачено", not "Получено",
        # and must not collide on duplicate roles.
        def gc_real_25_col_transport(method, url, headers, body, timeout, max_body):
            if url.endswith("/pl/api/account/deals"):
                payload = {"success": True, "info": {"export_id": 888}}
            elif url.endswith("/pl/api/account/exports/888"):
                payload = {
                    "success": True,
                    "info": {
                        "fields": [
                            "ID заказа", "Номер", "Пользователь", "Email", "Телефон",
                            "Дата создания", "Дата оплаты", "Предложения", "Статус",
                            "Стоимость, RUB", "Оплачено", "Комиссия платежной системы",
                            "Получено", "Налог", "Осталось после вычета комиссии платежной системы и налога",
                            "Другие комиссии", "Заработано", "Валюта", "Менеджер", "Город",
                            "Платежная система", "ID партнера", "Промокод", "UTM_SOURCE",
                            "Сумма",  # tail custom field must NOT collide with primary "Стоимость, RUB"!
                        ],
                        "items": [
                            [
                                "9101", "A-9101", PII_CANARY, PII_CANARY, PII_CANARY,
                                "2026-11-10 10:00:00", "2026-11-10 10:05:00", "Курс AI", "Завершен",
                                "10000.00", "10000.00", "350.00",
                                "9650.00", "0.00", "9650.00",
                                "0.00", "9650.00", "RUB", PII_CANARY, "Москва",
                                "ЮKassa", "", "", "yandex",
                                "999999.00",
                            ],
                        ],
                    },
                }
            else:
                return 404, {}, b""
            return 200, {"Content-Type": "application/json"}, json.dumps(payload).encode("utf-8")

        bind_getcourse(
            self.state, "gc_real25",
            {"version": 1, "account_url": "https://real25.getcourse.ru",
             "currency": "RUB", "source_timezone": "Europe/Moscow"},
            {"version": 1, "account_url": "https://real25.getcourse.ru",
             "auth": {"type": "api_key", "key": "gc_secret_real25_key_12345"}},
        )
        initialize_runtime(self.state, "gc_real25", mode="getcourse", interval_seconds=1800)
        st_25 = run_once(self.state, "gc_real25", transport=gc_real_25_col_transport)
        self.assertEqual(st_25["phase"], "ready")
        rows_25 = Analyst(analytics_path(self.state, "gc_real25")).query(
            "SELECT budget_minor FROM deals"
        )["rows"]
        self.assertEqual(rows_25, [[1000000]])
        gc_spine_pkg = extract_getcourse_spine(
            {
                "fields": [
                    "ID заказа", "Статус", "Дата создания", "Дата оплаты",
                    "Стоимость, RUB", "Оплачено", "Комиссия платежной системы", "Получено", "Сумма",
                ],
                "items": [[
                    "9101", "Завершен", "2026-11-10 10:00:00", "2026-11-10 10:05:00",
                    "10000.00", "10000.00", "350.00", "9650.00", "999999.00",
                ]],
            },
            {
                "version": 1,
                "account_url": "https://real25.getcourse.ru",
                "currency": "RUB",
                "source_timezone": "Europe/Moscow",
            },
            snapshot_at="2026-11-12T10:00:00Z",
        )
        ingest_spine(self.state, "gc_real25", gc_spine_pkg)
        self.assertEqual(
            reconcile_won_vs_paid(analytics_path(self.state, "gc_real25"))["net_paid_minor"],
            1000000,
        )

        # Finding #2 & #5: MoySklad concatenated gzip recursion DoS (1200 empty members)
        # AND expanded operations[] where linkedSum (300_000) != full order sum (1_000_000).
        bind_moysklad(
            self.state, "ms_reg",
            {"version": 1, "account_pin": MS_ACC_ID,
             "currency": "RUB", "source_timezone": "Europe/Moscow"},
            {"version": 1, "auth": {"type": "bearer", "token": "ms_bearer_reg_12345"}},
        )
        initialize_runtime(self.state, "ms_reg", mode="moysklad", interval_seconds=900)

        def ms_gzip_bomb_members(method, url, headers, body, timeout, max_body):
            return 200, {"Content-Encoding": "gzip"}, gzip.compress(b"") * 1200

        with self.assertRaises(BridgeError) as gz_ctx:
            fetch_moysklad_spine(
                self.state, "ms_reg", transport=ms_gzip_bomb_members,
                snapshot_at="2026-11-12T00:00:00Z",
            )
        self.assertEqual(gz_ctx.exception.code, "ms_invalid_response")
        self.assertIsNone(gz_ctx.exception.__context__)

        def ms_partial_op_transport(method, url, headers, body, timeout, max_body):
            if "/entity/paymentin" in url:
                payload = {
                    "meta": {"size": 1, "limit": 1000, "offset": 0},
                    "rows": [{
                        "id": MS_PAY_1, "accountId": MS_ACC_ID, "applicable": True,
                        "sum": 300000, "vatSum": 50000,
                        "moment": "2026-11-04 11:30:00.000",
                        "operations": [{
                            "meta": {"href": f"https://api.moysklad.ru/api/remap/1.2/entity/customerorder/{MS_ORD_1}",
                                     "type": "customerorder"},
                            "sum": 1000000,       # expanded order total!
                            "linkedSum": 300000,  # actual 30% allocation!
                        }],
                    }],
                }
            else:
                return _ms_transport(method, url, headers, body, timeout, max_body)
            return 200, {"Content-Type": "application/json"}, json.dumps(payload).encode("utf-8")

        run_once(self.state, "ms_reg", transport=ms_partial_op_transport)
        ms_partial_spine = fetch_moysklad_spine(
            self.state, "ms_reg", transport=ms_partial_op_transport,
            snapshot_at="2026-11-12T00:00:00Z",
        )
        ingest_spine(self.state, "ms_reg", ms_partial_spine)
        self.assertEqual(
            reconcile_won_vs_paid(analytics_path(self.state, "ms_reg"))["net_paid_minor"],
            300000,
        )

        # Finding #3: Zero exception context chaining on core, package, and backup errors
        with self.assertRaises(BridgeError) as core_err:
            ingest_snapshot(self.state, "bad_snap", {
                "source": "amocrm", "complete": True, "fetched_at": "2026-02-30T00:00:00Z",
                "account": {"id": 1, "currency": "RUB", "timezone": "Europe/Moscow"},
                "pipelines": [], "leads": [],
            })
        self.assertIsNone(core_err.exception.__context__)

        with self.assertRaises(BridgeError) as pkg_err:
            ingest_package(self.state, "bad_pkg", {
                "schema_version": "1", "source": "manual", "complete": True,
                "scope": "all", "snapshot_at": "2026-02-30T00:00:00Z",
                "currency": "RUB", "source_timezone": "Europe/Moscow",
                "pipelines": [], "stages": [], "deals": [],
            })
        self.assertIsNone(pkg_err.exception.__context__)

        with self.assertRaises(BridgeError) as bkp_err:
            backup_tenant(self.state, "nonexistent_tenant", self.work / "nope.tar")
        self.assertIsNone(bkp_err.exception.__context__)

        # Finding #4 & #8a: RetailCRM historical inactive site/status succeeds, duplicate keys rejected
        def rcrm_inactive_transport(method, url, headers, body, timeout, max_body):
            if "/api/v5/reference/sites" in url:
                payload = {"success": True, "sites": {
                    "legacy-shop": {"code": "legacy-shop", "currency": "RUB", "active": False},
                }}
            elif "/api/v5/reference/statuses" in url:
                payload = {"success": True, "statuses": {
                    "old-won": {"code": "old-won", "ordering": 5, "group": "complete", "active": False},
                }}
            elif "/api/v5/orders" in url:
                payload = {
                    "success": True,
                    "pagination": {"limit": 100, "currentPage": 1, "totalCount": 1, "totalPageCount": 1},
                    "orders": [{
                        "id": 999, "site": "legacy-shop", "status": "old-won",
                        "totalSumm": 5000, "createdAt": "2024-05-01 10:00:00",
                        "statusUpdatedAt": "2024-05-02 10:00:00",
                    }],
                }
            else:
                return 404, {}, b""
            return 200, {"Content-Type": "application/json"}, json.dumps(payload).encode("utf-8")

        bind_retailcrm(
            self.state, "rcrm_hist",
            {"version": 1, "account_url": "https://hist.retailcrm.ru",
             "currency": "RUB", "source_timezone": "Europe/Moscow"},
            {"version": 1, "account_url": "https://hist.retailcrm.ru", "api_key": "rcrm_hist_key"},
        )
        initialize_runtime(self.state, "rcrm_hist", mode="retailcrm", interval_seconds=900)
        self.assertEqual(run_once(self.state, "rcrm_hist", transport=rcrm_inactive_transport)["deal_count"], 1)

        from machine_bridge.megaplan import sync_megaplan
        from machine_bridge.retailcrm import sync_retailcrm
        from machine_bridge.yclients import sync_yclients

        def rcrm_dup_json(method, url, headers, body, timeout, max_body):
            return 200, {"Content-Type": "application/json"}, b'{"success": true, "success": false}'

        with self.assertRaises(BridgeError) as rcrm_dup_err:
            sync_retailcrm(self.state, "rcrm_hist", transport=rcrm_dup_json)
        self.assertEqual(rcrm_dup_err.exception.code, "rcrm_invalid_response")
        self.assertIsNone(rcrm_dup_err.exception.__context__)
        st_rcrm_dup = run_once(self.state, "rcrm_hist", transport=rcrm_dup_json)
        self.assertEqual(st_rcrm_dup["last_error"], "snapshot_rejected")

        # Finding #6: 1C rejects foreign v0.8 tenant markers in bind_onec, sync_onec, and import_onec_snapshot
        onec_settings = {
            "version": 1,
            "base_url": "https://1c.example.ru/base/odata/standard.odata",
            "profile": "1c_crm_31",
            "currency": "RUB",
            "source_timezone": "Europe/Moscow",
            "outcomes": {"won": ["WON"], "lost": ["LOST"], "open": ["OPEN"]},
            "pagination": "skip",
        }
        bind_onec(
            self.state, "onec_iso",
            onec_settings,
            {"version": 1, "base_url": "https://1c.example.ru/base/odata/standard.odata",
             "auth": {"type": "basic", "username": "bridge", "password": "secret"}},
        )
        for marker_name in ("getcourse.json", "moysklad.json", "retailcrm.json", "yclients.json", "megaplan.json"):
            marker_file = private_directory(self.state, "onec_iso") / marker_name
            marker_file.write_bytes(b"{}")
            marker_file.chmod(0o600)
            try:
                with self.assertRaises(BridgeError) as onec_sync_err:
                    sync_onec(self.state, "onec_iso")
                self.assertEqual(onec_sync_err.exception.code, "onec_tenant_in_use")
                with self.assertRaises(BridgeError) as onec_imp_err:
                    import_onec_snapshot(self.state, "onec_iso", {})
                self.assertEqual(onec_imp_err.exception.code, "onec_tenant_in_use")
            finally:
                marker_file.unlink()

        # Finding #7: Megaplan meta.pagination.total mismatch raises mp_incomplete_snapshot
        def mp_short_transport(method, url, headers, body, timeout, max_body):
            if "/api/v3/dealProgram" in url:
                return _mp_transport(method, url, headers, body, timeout, max_body)
            payload = {
                "meta": {"pagination": {"total": 5}},  # claims 5 deals, returns only 1!
                "data": [{
                    "contentType": "Deal", "id": "8801",
                    "program": {"contentType": "Program", "id": "4"},
                    "state": {"contentType": "ProgramState", "id": "42"},
                    "timeCreated": {"contentType": "DateTime", "value": "2026-11-05T08:00:00Z"},
                    "timeUpdated": {"contentType": "DateTime", "value": "2026-11-10T12:00:00Z"},
                    "finalPrice": {"contentType": "Money", "currency": "RUB", "value": 95000},
                }],
            }
            return 200, {"Content-Type": "application/json"}, json.dumps(payload).encode("utf-8")

        bind_megaplan(
            self.state, "mp_short",
            {"version": 1, "account_url": "https://short.megaplan.ru",
             "currency": "RUB", "source_timezone": "Europe/Moscow"},
            {"version": 1, "account_url": "https://short.megaplan.ru", "access_token": "mp_tok"},
        )
        initialize_runtime(self.state, "mp_short", mode="megaplan", interval_seconds=900)
        with self.assertRaises(BridgeError) as mp_short_err:
            sync_megaplan(self.state, "mp_short", transport=mp_short_transport)
        self.assertEqual(mp_short_err.exception.code, "mp_incomplete_snapshot")
        self.assertIsNone(mp_short_err.exception.__context__)
        st_mp_short = run_once(self.state, "mp_short", transport=mp_short_transport)
        self.assertEqual(st_mp_short["last_error"], "snapshot_rejected")

        # Finding #8b: YCLIENTS duplicate JSON keys rejected
        bind_yclients(
            self.state, "yc_dup",
            {"version": 1, "company_ids": [104501],
             "currency": "RUB", "source_timezone": "Europe/Moscow"},
            {"version": 1, "partner_token": "yc_p", "user_token": "yc_u"},
        )
        initialize_runtime(self.state, "yc_dup", mode="yclients", interval_seconds=900)
        yc_dup_transport = lambda *a: (200, {"Content-Type": "application/json"}, b'{"success": true, "success": true}')
        with self.assertRaises(BridgeError) as yc_dup_err:
            sync_yclients(self.state, "yc_dup", transport=yc_dup_transport)
        self.assertEqual(yc_dup_err.exception.code, "yc_invalid_response")
        self.assertIsNone(yc_dup_err.exception.__context__)
        st_yc_dup = run_once(self.state, "yc_dup", transport=yc_dup_transport)
        self.assertEqual(st_yc_dup["last_error"], "snapshot_rejected")


if __name__ == "__main__":
    unittest.main()
