"""End-to-end multi-source tests for Machine Bridge v0.7 (Bitrix24 + 1C + Money Spine + Hosted)."""

from __future__ import annotations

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
from machine_bridge.bitrix24 import BitrixWebhookClient, bind_bitrix24, fetch_stage_history, publish_snapshot, sync_bitrix24
from machine_bridge.cli import main as cli_main
from machine_bridge.core import analytics_path, ingest_snapshot
from machine_bridge.demo import synthetic_snapshot
from machine_bridge.package import ingest_package
from machine_bridge.doctor import run_doctor
from machine_bridge.errors import BridgeError
from machine_bridge.hosted import HostedStore
from machine_bridge.hosted_gateway import make_hosted_gateway
from machine_bridge.hosted_runtime import HostedRuntime
from machine_bridge.money_spine import compute_stage_durations, ingest_spine, reconcile_won_vs_paid
from machine_bridge.onec import bind_onec, normalize_onec_payments
from machine_bridge.runtime import import_onec_runtime, initialize_runtime, run_once, runtime_status
from machine_bridge.share import publish_share, verify_analytics


CANARY_SECRET = "SECRET_WEBHOOK_OR_1C_PASSWORD_CANARY_991"
CANARY_PII = "ООО Ромашка ИНН 7701234567 +79991112233 ivan@example.ru"


def _b24_webhook_transport(method, url, headers, body, timeout, max_body):
    if url.endswith("/crm.dealcategory.default.get.json"):
        payload = {"result": {"ID": 0, "NAME": CANARY_PII}}
    elif url.endswith("/crm.dealcategory.list.json"):
        payload = {"result": [{"ID": "5", "NAME": "B2B " + CANARY_PII}], "total": 1}
    elif url.endswith("/crm.dealcategory.stage.list.json"):
        text = (body or b"").decode("ascii", errors="ignore")
        if "ID=5" in text:
            payload = {"result": [
                {"STATUS_ID": "C5:NEW", "SORT": 10, "SEMANTICS": "P", "NAME": CANARY_PII},
                {"STATUS_ID": "C5:WON", "SORT": 20, "SEMANTICS": "S", "NAME": CANARY_PII},
                {"STATUS_ID": "C5:LOSE", "SORT": 30, "SEMANTICS": "F", "NAME": CANARY_PII},
            ]}
        else:
            payload = {"result": [
                {"STATUS_ID": "NEW", "SORT": 10, "SEMANTICS": "P", "NAME": CANARY_PII},
                {"STATUS_ID": "WON", "SORT": 20, "SEMANTICS": "S", "NAME": CANARY_PII},
                {"STATUS_ID": "LOSE", "SORT": 30, "SEMANTICS": "F", "NAME": CANARY_PII},
            ]}
    elif url.endswith("/crm.deal.list.json"):
        payload = {"result": [
            {
                "ID": "101", "CATEGORY_ID": "0", "STAGE_ID": "WON", "STAGE_SEMANTIC_ID": "S",
                "OPPORTUNITY": "150000.00", "CURRENCY_ID": "RUB",
                "DATE_CREATE": "2026-11-01T10:00:00+03:00",
                "DATE_MODIFY": "2026-11-05T15:00:00+03:00",
                "CLOSEDATE": "2026-11-05T00:00:00+03:00",
                "CLOSED": "Y", "TITLE": CANARY_PII,
            },
            {
                "ID": "102", "CATEGORY_ID": "5", "STAGE_ID": "C5:NEW", "STAGE_SEMANTIC_ID": "P",
                "OPPORTUNITY": "50000.50", "CURRENCY_ID": "RUB",
                "DATE_CREATE": "2026-11-02T12:00:00+03:00",
                "DATE_MODIFY": "2026-11-03T12:00:00+03:00",
                "CLOSEDATE": "2026-11-20T00:00:00+03:00",
                "CLOSED": "N", "TITLE": CANARY_PII,
            },
            {
                "ID": "103", "CATEGORY_ID": "5", "STAGE_ID": "C5:WON", "STAGE_SEMANTIC_ID": "S",
                "OPPORTUNITY": "80000.00", "CURRENCY_ID": "RUB",
                "DATE_CREATE": "2026-11-03T09:00:00+03:00",
                "DATE_MODIFY": "2026-11-10T18:00:00+03:00",
                "CLOSEDATE": "2026-11-10T00:00:00+03:00",
                "CLOSED": "Y", "TITLE": CANARY_PII,
            },
        ]}
    elif url.endswith("/crm.stagehistory.list.json"):
        payload = {"result": {"items": [
            {"ID": "1", "OWNER_ID": "101", "CATEGORY_ID": "0", "STAGE_ID": "NEW",
             "CREATED_TIME": "2026-11-01T10:00:00+03:00"},
            {"ID": "2", "OWNER_ID": "101", "CATEGORY_ID": "0", "STAGE_ID": "WON",
             "CREATED_TIME": "2026-11-05T15:00:00+03:00"},
            {"ID": "3", "OWNER_ID": "102", "CATEGORY_ID": "5", "STAGE_ID": "C5:NEW",
             "CREATED_TIME": "2026-11-02T12:00:00+03:00"},
            {"ID": "4", "OWNER_ID": "103", "CATEGORY_ID": "5", "STAGE_ID": "C5:NEW",
             "CREATED_TIME": "2026-11-03T09:00:00+03:00"},
            {"ID": "5", "OWNER_ID": "103", "CATEGORY_ID": "5", "STAGE_ID": "C5:WON",
             "CREATED_TIME": "2026-11-10T18:00:00+03:00"},
        ]}}
    else:
        return 404, {}, b""
    return 200, {"Content-Type": "application/json"}, json.dumps(payload).encode("utf-8")


ONEC_BP30_METADATA = b"""<?xml version="1.0" encoding="UTF-8"?>
<edmx:Edmx Version="1.0" xmlns:edmx="http://schemas.microsoft.com/ado/2007/06/edmx">
  <edmx:DataServices xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata" m:DataServiceVersion="3.0">
    <Schema Namespace="StandardODATA" xmlns="http://schemas.microsoft.com/ado/2009/11/edm">
      <EntityType Name="Document_\xd0\xa1\xd1\x87\xd0\xb5\xd1\x82\xd0\x9d\xd0\xb0\xd0\x9e\xd0\xbf\xd0\xbb\xd0\xb0\xd1\x82\xd1\x83\xd0\x9f\xd0\xbe\xd0\xba\xd1\x83\xd0\xbf\xd0\xb0\xd1\x82\xd0\xb5\xd0\xbb\xd1\x8e">
        <Property Name="Ref_Key" Type="Edm.Guid"/>
        <Property Name="DeletionMark" Type="Edm.Boolean"/>
        <Property Name="Posted" Type="Edm.Boolean"/>
        <Property Name="Date" Type="Edm.DateTime"/>
        <Property Name="\xd0\xa1\xd1\x83\xd0\xbc\xd0\xbc\xd0\xb0\xd0\x94\xd0\xbe\xd0\xba\xd1\x83\xd0\xbc\xd0\xb5\xd0\xbd\xd1\x82\xd0\xb0" Type="Edm.Decimal"/>
        <Property Name="\xd0\x92\xd0\xb0\xd0\xbb\xd1\x8e\xd1\x82\xd0\xb0\xd0\x94\xd0\xbe\xd0\xba\xd1\x83\xd0\xbc\xd0\xb5\xd0\xbd\xd1\x82\xd0\xb0_Key" Type="Edm.Guid"/>
        <Property Name="\xd0\xa1\xd1\x82\xd0\xb0\xd1\x82\xd1\x83\xd1\x81\xd0\x9e\xd0\xbf\xd0\xbb\xd0\xb0\xd1\x82\xd1\x8b" Type="Edm.String"/>
      </EntityType>
      <EntityType Name="Catalog_\xd0\x92\xd0\xb0\xd0\xbb\xd1\x8e\xd1\x82\xd1\x8b">
        <Property Name="Ref_Key" Type="Edm.Guid"/>
        <Property Name="DeletionMark" Type="Edm.Boolean"/>
        <Property Name="Code" Type="Edm.String"/>
      </EntityType>
      <EntityContainer Name="StandardODATA" m:IsDefaultEntityContainer="true">
        <EntitySet Name="Document_\xd0\xa1\xd1\x87\xd0\xb5\xd1\x82\xd0\x9d\xd0\xb0\xd0\x9e\xd0\xbf\xd0\xbb\xd0\xb0\xd1\x82\xd1\x83\xd0\x9f\xd0\xbe\xd0\xba\xd1\x83\xd0\xbf\xd0\xb0\xd1\x82\xd0\xb5\xd0\xbb\xd1\x8e" EntityType="StandardODATA.Document_\xd0\xa1\xd1\x87\xd0\xb5\xd1\x82\xd0\x9d\xd0\xb0\xd0\x9e\xd0\xbf\xd0\xbb\xd0\xb0\xd1\x82\xd1\x83\xd0\x9f\xd0\xbe\xd0\xba\xd1\x83\xd0\xbf\xd0\xb0\xd1\x82\xd0\xb5\xd0\xbb\xd1\x8e"/>
        <EntitySet Name="Catalog_\xd0\x92\xd0\xb0\xd0\xbb\xd1\x8e\xd1\x82\xd1\x8b" EntityType="StandardODATA.Catalog_\xd0\x92\xd0\xb0\xd0\xbb\xd1\x8e\xd1\x82\xd1\x8b"/>
      </EntityContainer>
    </Schema>
  </edmx:DataServices>
</edmx:Edmx>
"""

RUB_GUID = "11111111-1111-1111-1111-111111111111"
INV1_GUID = "22222222-2222-2222-2222-222222222221"
INV2_GUID = "22222222-2222-2222-2222-222222222222"


def _onec_bp30_transport(method, url, headers, body, timeout, max_body):
    if not headers.get("Authorization", "").startswith("Basic "):
        return 401, {}, b""
    if url.endswith("/$metadata"):
        return 200, {"Content-Type": "application/xml"}, ONEC_BP30_METADATA
    if "Catalog_%D0%92%D0%B0%D0%BB%D1%8E%D1%82%D1%8B" in url:
        if "$skip=" in url and "$skip=0" not in url:
            payload = {"value": []}
        else:
            payload = {"value": [{"Ref_Key": RUB_GUID, "DeletionMark": False, "Code": "643" if False else "RUB"}]}
        return 200, {"Content-Type": "application/json"}, json.dumps(payload).encode("utf-8")
    if "Document_%D0%A1%D1%87%D0%B5%D1%82" in url:
        if "$skip=" in url and "$skip=0" not in url:
            payload = {"value": []}
        else:
            payload = {"value": [
                {
                    "Ref_Key": INV1_GUID, "DeletionMark": False, "Posted": True,
                    "Date": "2026-11-10T11:30:00", "СуммаДокумента": "120000.00",
                    "ВалютаДокумента_Key": RUB_GUID, "СтатусОплаты": "Оплачен",
                },
                {
                    "Ref_Key": INV2_GUID, "DeletionMark": False, "Posted": True,
                    "Date": "2026-11-11T14:00:00", "СуммаДокумента": "45000.00",
                    "ВалютаДокумента_Key": RUB_GUID, "СтатусОплаты": "НеОплачен",
                },
            ]}
        return 200, {"Content-Type": "application/json"}, json.dumps(payload).encode("utf-8")
    return 404, {}, b""


class MultiSourceBridgeV07Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.work.chmod(0o700)
        self.state = self.work / "state"
        self.share_root = self.work / "share"
        self.hosted_db = self.work / "grants" / "hosted.sqlite3"

    def test_bitrix24_webhook_runtime_share_backup_hosted_and_1c_money_reconciliation(self):
        settings = {
            "version": 1,
            "portal": "https://b24-demo01.bitrix24.ru",
            "portal_pin": {"member_id": "10000001", "domain": "b24-demo01.bitrix24.ru"},
            "auth_type": "webhook",
            "currency": "RUB",
            "source_timezone": "Europe/Moscow",
            "pagination": "keyset",
        }
        credentials = {
            "version": 1,
            "auth_type": "webhook",
            "webhook_url": "https://b24-demo01.bitrix24.ru/rest/1/secr3tWebhookCode12345/",
        }
        bound = bind_bitrix24(self.state, "b24_nfr", settings, credentials)
        self.assertTrue(bound["bound"])

        init = initialize_runtime(self.state, "b24_nfr", mode="bitrix24", interval_seconds=600)
        self.assertEqual(init["mode"], "bitrix24")

        status = run_once(self.state, "b24_nfr", transport=_b24_webhook_transport)
        self.assertEqual(status["phase"], "ready")
        self.assertEqual(status["deal_count"], 3)

        db_path = analytics_path(self.state, "b24_nfr")
        verified = verify_analytics(db_path)
        self.assertEqual(verified["source"], "bitrix24")
        self.assertEqual(verified["deal_count"], 3)
        self.assertNotIn(CANARY_PII.encode("utf-8"), db_path.read_bytes())

        # Publish isolated reader share & query through Analyst
        share_dir = self.share_root / "b24_nfr"
        shared = publish_share(self.state, "b24_nfr", share_dir)
        self.assertEqual(shared["source"], "bitrix24")
        analyst = Analyst(share_dir / "analytics.sqlite3")
        won_rows = analyst.query(
            "SELECT COUNT(*), SUM(budget_minor) FROM deals d "
            "JOIN stages s ON d.stage_key = s.stage_key WHERE s.outcome = 'won'"
        )["rows"]
        self.assertEqual(won_rows, [[2, 23000000]])

        # Reconcile Bitrix24 deals with real 1C bank payments & refunds + Bitrix24 stage history!
        raw_1c_payments = [
            {
                "Ref_Key": "33333333-3333-3333-3333-333333333301",
                "DeletionMark": False, "Posted": True,
                "Date": "2026-11-04T11:00:00",
                "СуммаДокумента": "50000.00",
                "СтавкаНДС": "НДС5",
                "ВидОперации": "ОплатаОтПокупателя",
                "link_key": "INV-2026-101",
                "Комментарий": CANARY_PII,
            },
            {
                "Ref_Key": "33333333-3333-3333-3333-333333333302",
                "DeletionMark": False, "Posted": True,
                "Date": "2026-11-05T16:00:00",
                "СуммаДокумента": "100000.00",
                "СтавкаНДС": "НДС5",
                "ВидОперации": "ОплатаОтПокупателя",
                "link_key": "INV-2026-101",
            },
            {
                "Ref_Key": "33333333-3333-3333-3333-333333333303",
                "DeletionMark": False, "Posted": True,
                "Date": "2026-11-06T12:00:00",
                "СуммаДокумента": "10000.00",
                "СтавкаНДС": "НДС5",
                "ВидОперации": "ВозвратПокупателю",
                "link_key": "INV-2026-101",
            },
            {
                "Ref_Key": "33333333-3333-3333-3333-333333333304",
                "DeletionMark": False, "Posted": True,
                "Date": "2026-11-06T13:00:00",
                "СуммаДокумента": "99999.00",
                "СтавкаНДС": "БезНДС",
                "ВидОперации": "ОплатаОтПокупателя",
                "link_key": "UNLINKED-ADVANCE",
            },
        ]
        normalized = normalize_onec_payments(
            raw_1c_payments,
            deal_links={"INV-2026-101": "101"},
            currency="RUB",
            source_timezone="Europe/Moscow",
            snapshot_at="2026-11-12T00:00:00Z",
            target_source="bitrix24",
            target_binding={"member_id": "10000001", "domain": "b24-demo01.bitrix24.ru"},
        )
        self.assertEqual(normalized["excluded"]["unlinked"], 1)
        spine_pkg = normalized["package"]

        wh_client = BitrixWebhookClient(
            "https://b24-demo01.bitrix24.ru",
            "https://b24-demo01.bitrix24.ru/rest/1/secr3tWebhookCode12345/",
            currency="RUB",
            timezone="Europe/Moscow",
            portal_pin={"member_id": "10000001", "domain": "b24-demo01.bitrix24.ru"},
            transport=_b24_webhook_transport,
        )
        spine_pkg["transitions"] = fetch_stage_history(wh_client)
        spine_res = ingest_spine(self.state, "b24_nfr", spine_pkg)
        self.assertEqual(spine_res["source"], "bitrix24")
        self.assertEqual(spine_res["payment_count"], 3)
        self.assertEqual(spine_res["transition_count"], 5)

        rec = reconcile_won_vs_paid(db_path, vat_mode="incl")
        # Deal 101 is won (budget 150k) and net paid 140k (50k + 100k - 10k refund).
        # Deal 103 is won (budget 80k) and has 0 real payments in 1C ("won without money"!).
        self.assertEqual(rec["won_deals_total"], 2)
        self.assertEqual(rec["won_and_paid_count"], 1)
        self.assertEqual(rec["won_unpaid_count"], 1)
        self.assertEqual(rec["net_paid_minor"], 14000000)

        durations = compute_stage_durations(db_path)
        self.assertEqual(durations["deals_with_history"], 3)

        # Backup & restore without credentials
        archive_path = self.work / "b24_nfr.tar"
        bkp = backup_tenant(self.state, "b24_nfr", archive_path)
        self.assertEqual(bkp["source"], "bitrix24")
        self.assertTrue(bkp["requires_authorization"])
        self.assertNotIn(b"secr3tWebhookCode12345", archive_path.read_bytes())
        restored_dir = self.work / "restored_b24"
        rest = restore_tenant(archive_path, restored_dir, expected_mode="bitrix24")
        self.assertEqual(rest["mode"], "bitrix24")
        self.assertEqual(runtime_status(restored_dir, "b24_nfr")["phase"], "waiting_authorization")

        # Timed-token hosted mode for Bitrix24 tenant!
        now_box = [1_796_900_000.0]
        store = HostedStore(self.hosted_db, clock=lambda: now_box[0])
        grant = store.create_grant("b24_nfr", ttl="7d", currency="RUB", label="Bitrix24 NFR")
        token = grant["access_token"]
        store.connect_grant(grant["grant_id"], currency="RUB")
        h_runtime = HostedRuntime(store, self.state, self.share_root, transport=_b24_webhook_transport)
        sync_out = h_runtime.sync_all()
        self.assertEqual(sync_out["synced"], 1)

        ro_store = HostedStore(self.hosted_db, clock=lambda: now_box[0], read_only=True)
        gateway = make_hosted_gateway(ro_store, self.share_root, "amo.kurzemnek.ru", port=0)
        port = gateway.server_address[1]
        thread = threading.Thread(target=gateway.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        self.addCleanup(gateway.server_close)
        self.addCleanup(gateway.shutdown)

        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST", "/mcp",
            body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                             "params": {"name": "bridge_query", "arguments": {"sql": "SELECT COUNT(*) FROM deals"}}}),
            headers={"Host": "amo.kurzemnek.ru", "Content-Type": "application/json",
                     "Authorization": f"Bearer {token}"},
        )
        resp = conn.getresponse()
        self.assertEqual(resp.status, 200)
        mcp_body = json.loads(resp.read())
        self.assertEqual(mcp_body["result"]["structuredContent"]["rows"], [[3]])
        conn.close()

        # Advance clock past 7d TTL -> token dies immediately with 401!
        now_box[0] += 8 * 86400
        conn2 = HTTPConnection("127.0.0.1", port, timeout=5)
        conn2.request(
            "GET", "/hosted/v1/status",
            headers={"Host": "amo.kurzemnek.ru", "Authorization": f"Bearer {token}"},
        )
        resp2 = conn2.getresponse()
        self.assertEqual(resp2.status, 401)
        self.assertEqual(json.loads(resp2.read())["error"], "hosted_token_expired")
        conn2.close()

        # Doctor audit
        doc_report = run_doctor(self.state, hosted_db=self.hosted_db, now=now_box[0] - 8 * 86400)
        self.assertTrue(doc_report["ok"], msg=json.dumps(doc_report, indent=2))

    def test_onec_cyrillic_auth_bp30_odata_and_file_export_routes(self):
        # 1) Live OData v3 route with Cyrillic Basic Auth ("ОбменOData") and 1c_bp_30 preset
        settings = {
            "version": 1,
            "base_url": "https://1c.company.example/bp30/odata/standard.odata",
            "profile": "1c_bp_30",
            "currency": "RUB",
            "source_timezone": "Europe/Moscow",
            "outcomes": {
                "won": ["Оплачен"],
                "open": ["НеОплачен", "ЧастичноОплачен"],
                "lost": ["Отменен"],
            },
            "pagination": "skip",
        }
        credentials = {
            "version": 1,
            "base_url": "https://1c.company.example/bp30/odata/standard.odata",
            "auth": {"type": "basic", "username": "ОбменOData", "password": CANARY_SECRET},
        }
        bind_onec(self.state, "onec_bp", settings, credentials)
        initialize_runtime(self.state, "onec_bp", mode="onec", interval_seconds=900)
        st = run_once(self.state, "onec_bp", transport=_onec_bp30_transport)
        self.assertEqual(st["phase"], "ready")
        self.assertEqual(st["deal_count"], 2)

        db_path = analytics_path(self.state, "onec_bp")
        meta = verify_analytics(db_path)
        self.assertEqual(meta["source"], "onec")
        self.assertEqual(meta["deal_count"], 2)

        # Backup & restore 1C tenant without leaking Basic password
        bkp_file = self.work / "onec_bp.tar"
        bkp = backup_tenant(self.state, "onec_bp", bkp_file)
        self.assertEqual(bkp["source"], "onec")
        self.assertNotIn(CANARY_SECRET.encode("utf-8"), bkp_file.read_bytes())

        # 2) Closed accounting contour: file_export route without OData credentials
        closed_settings = {**settings, "base_url": "https://closed-1c.example/bp/odata/standard.odata"}
        bind_onec(self.state, "onec_closed", closed_settings, None)
        initialize_runtime(self.state, "onec_closed", mode="onec")
        self.assertEqual(runtime_status(self.state, "onec_closed")["phase"], "waiting_import")
        with self.assertRaises(BridgeError) as ctx:
            run_once(self.state, "onec_closed")
        self.assertEqual(ctx.exception.code, "runtime_manual_import_required")

        scheduled_dump = {
            "source": "onec",
            "complete": True,
            "base_url": "https://closed-1c.example/bp/odata/standard.odata",
            "fetched_at": "2026-11-12T06:00:00Z",
            "currencies": {RUB_GUID: "RUB"},
            "deals": [
                {
                    "id": INV1_GUID, "created": "2026-11-10T11:30:00",
                    "amount": "250000.00", "currency": RUB_GUID, "marker": "Оплачен",
                }
            ],
        }
        imported = import_onec_runtime(self.state, "onec_closed", scheduled_dump)
        self.assertEqual(imported["phase"], "ready")
        self.assertEqual(imported["deal_count"], 1)

        # CLI doctor check
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cli_main(["doctor", "--state", str(self.state)])
        self.assertEqual(rc, 0, msg=out.getvalue() + err.getvalue())
        self.assertTrue(json.loads(out.getvalue())["ok"])

        # 3) HostedRuntime.sync_all() on file_export 1C tenant publishes share cleanly (0 failures)
        store = HostedStore(self.hosted_db)
        g_closed = store.create_grant("onec_closed", ttl="7d", currency="RUB")
        store.connect_grant(g_closed["grant_id"], currency="RUB")
        hr = HostedRuntime(store, self.state, self.share_root)
        hr_out = hr.sync_all()
        self.assertEqual(hr_out["failed"], 0)
        self.assertEqual(hr_out["synced"], 1)
        self.assertEqual(verify_analytics(self.share_root / "onec_closed" / "analytics.sqlite3")["source"], "onec")

        # Cross-source hosted grant hijack blocked: connected 1C grant cannot bind amoCRM account!
        with self.assertRaises(BridgeError) as h_ctx:
            store.check_bind_candidate(g_closed["access_token"], 999111, "hijackamo", "RUB")
        self.assertEqual(h_ctx.exception.code, "hosted_account_mismatch")
        with self.assertRaises(BridgeError) as h_ctx2:
            store.bind_account(g_closed["access_token"], 999111, "hijackamo", "RUB")
        self.assertEqual(h_ctx2.exception.code, "hosted_account_mismatch")

        # Conversely, an amoCRM-pinned grant cannot be repurposed via connect_grant!
        g_amo = store.create_grant("amo_only", ttl="7d", account_id=123456, subdomain="validamo", currency="RUB")
        with self.assertRaises(BridgeError) as h_ctx3:
            store.connect_grant(g_amo["grant_id"], currency="RUB")
        self.assertEqual(h_ctx3.exception.code, "hosted_account_mismatch")

    def test_cross_source_isolation_and_100k_keyset_terminal_probe(self):
        # 1) Direct b24 publish_snapshot cannot overwrite an existing amocrm tenant
        ingest_snapshot(self.state, "amo_tenant", synthetic_snapshot())
        b24_snap = {
            "source": "bitrix24",
            "complete": True,
            "snapshot_at": "2026-11-12T00:00:00Z",
            "portal": {"member_id": "m1", "domain": "b24.example.ru"},
            "currency": "RUB",
            "timezone": "Europe/Moscow",
            "pipelines": [{"id": "0", "stages": [{"id": "NEW", "sort_order": 10, "outcome": "open"}]}],
            "deals": [],
        }
        with self.assertRaises(BridgeError) as ctx:
            publish_snapshot(self.state, "amo_tenant", b24_snap)
        self.assertEqual(ctx.exception.code, "b24_tenant_in_use")
        self.assertIsNone(ctx.exception.__context__)
        self.assertEqual(verify_analytics(analytics_path(self.state, "amo_tenant"))["source"], "amocrm")

        # 2) Bound b24 tenant rejects publish_snapshot from a foreign portal AND blocks amoCRM install-test-tokens
        bind_bitrix24(
            self.state, "b24_pinned",
            {"version": 1, "portal": "https://a.bitrix24.ru", "auth_type": "webhook",
             "currency": "RUB", "source_timezone": "Europe/Moscow"},
            {"version": 1, "auth_type": "webhook", "webhook_url": "https://a.bitrix24.ru/rest/1/abcdefgh1234/"},
        )
        with self.assertRaises(BridgeError) as p_ctx:
            publish_snapshot(self.state, "b24_pinned", b24_snap)
        self.assertEqual(p_ctx.exception.code, "b24_portal_mismatch")

        tok_file = self.work / "amo_tok.json"
        tok_file.write_text(json.dumps({"access_token": "a" * 32, "refresh_token": "r" * 32, "expires_in": 3600}))
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cli_main(["install-test-tokens", "--state", str(self.state),
                           "--tenant", "b24_pinned", "--file", str(tok_file)])
        self.assertEqual(rc, 2)
        self.assertEqual(json.loads(err.getvalue())["error"], "installation_tenant_in_use")

        # 3) 100,000 deals across 2,000 full keyset pages + 1 empty terminal page (2,001 requests) succeeds!
        calls = 0

        def transport_100k(method, url, headers, body, timeout, max_body):
            nonlocal calls
            if url.endswith("/crm.dealcategory.default.get.json"):
                return 200, {}, b'{"result":{"ID":0}}'
            if url.endswith("/crm.dealcategory.list.json"):
                return 200, {}, b'{"result":[],"total":0}'
            if url.endswith("/crm.dealcategory.stage.list.json"):
                return 200, {}, b'{"result":[{"STATUS_ID":"NEW","SORT":10,"SEMANTICS":"P"}]}'
            if url.endswith("/crm.deal.list.json"):
                calls += 1
                page_idx = calls - 1
                if page_idx >= 2000:
                    return 200, {}, b'{"result":[]}'
                base = page_idx * 50
                rows = [
                    {"ID": str(base + i + 1), "CATEGORY_ID": "0", "STAGE_ID": "NEW",
                     "STAGE_SEMANTIC_ID": "P", "OPPORTUNITY": "10.00", "CURRENCY_ID": "RUB",
                     "DATE_CREATE": "2026-11-01T10:00:00+03:00",
                     "DATE_MODIFY": "2026-11-01T10:00:00+03:00",
                     "CLOSEDATE": "", "CLOSED": "N"}
                    for i in range(50)
                ]
                return 200, {}, json.dumps({"result": rows}).encode("ascii")
            return 404, {}, b""

        client_100k = BitrixWebhookClient(
            "https://b24-demo01.bitrix24.ru",
            "https://b24-demo01.bitrix24.ru/rest/1/secr3tWebhookCode12345/",
            currency="RUB", timezone="Europe/Moscow", transport=transport_100k,
        )
        snap_100k = client_100k.fetch_snapshot()
        self.assertEqual(calls, 2001)
        self.assertEqual(len(snap_100k["deals"]), 100_000)

        # 4) Reverse-direction guard: core.ingest_snapshot & package.ingest_package cannot overwrite b24_pinned!
        with self.assertRaises(BridgeError) as rev_ctx:
            ingest_snapshot(self.state, "b24_pinned", synthetic_snapshot())
        self.assertEqual(rev_ctx.exception.code, "tenant_in_use")
        manual_pkg = {
            "format": "machine-bridge.snapshot", "version": 1, "source": "manual",
            "complete": True, "snapshot_at": "2026-11-12T00:00:00Z", "scope": "s1",
            "currency": "RUB", "timezone": "Europe/Moscow", "pipelines": [], "deals": [],
        }
        with self.assertRaises(BridgeError) as rev_pkg_ctx:
            ingest_package(self.state, "b24_pinned", manual_pkg)
        self.assertEqual(rev_pkg_ctx.exception.code, "tenant_in_use")

        # 5) Truncated/corrupt b24-auth.json containing secret webhook URL leaks zero __context__!
        corrupt_auth = self.state / "private" / "b24_pinned" / "b24-auth.json"
        corrupt_auth.write_text('{"webhook_url": "https://a.bitrix24.ru/rest/1/TOP_SECRET_LEAK')
        corrupt_auth.chmod(0o600)
        with self.assertRaises(BridgeError) as leak_ctx:
            sync_bitrix24(self.state, "b24_pinned")
        self.assertIsNone(leak_ctx.exception.__context__)
        self.assertIsNone(leak_ctx.exception.__cause__)

        # 6) CLI onec-payments-normalize forwards embedded currencies map and rejects USD docs on RUB run!
        usd_guid = "99999999-9999-9999-9999-999999999999"
        pay_file = self.work / "usd_payments.json"
        pay_file.write_text(json.dumps({
            "currencies": {usd_guid: "840"},
            "documents": [{
                "Ref_Key": "44444444-4444-4444-4444-444444444401",
                "DeletionMark": False, "Posted": True,
                "Date": "2026-11-04T11:00:00",
                "СуммаДокумента": "100.00",
                "ВалютаДокумента_Key": usd_guid,
                "СтавкаНДС": "БезНДС",
                "ВидОперации": "ОплатаОтПокупателя",
                "link_key": "INV-1",
            }],
        }))
        links_file = self.work / "links.json"
        links_file.write_text(json.dumps({"INV-1": "101"}))
        out2, err2 = io.StringIO(), io.StringIO()
        with redirect_stdout(out2), redirect_stderr(err2):
            rc2 = cli_main([
                "onec-payments-normalize", "--file", str(pay_file), "--links", str(links_file),
                "--currency", "RUB", "--timezone", "Europe/Moscow",
                "--snapshot-at", "2026-11-12T00:00:00Z",
                "--target-source", "bitrix24", "--target-binding", "10000001:b24-demo01.bitrix24.ru",
            ])
        self.assertEqual(rc2, 2)
        self.assertEqual(json.loads(err2.getvalue())["error"], "onec_currency_mismatch")

        # 7) Relative --state path works across repeated publish_snapshot/sync runs + blocks overwrite of unbound b24 DB!
        import os
        old_cwd = os.getcwd()
        os.chdir(self.work)
        try:
            rel_state = Path("rel-b24-state")
            publish_snapshot(rel_state, "unbound_b24", b24_snap)
            publish_snapshot(rel_state, "unbound_b24", b24_snap)
            with self.assertRaises(BridgeError) as unb_ctx:
                ingest_snapshot(rel_state, "unbound_b24", synthetic_snapshot())
            self.assertEqual(unb_ctx.exception.code, "tenant_in_use")
        finally:
            os.chdir(old_cwd)


if __name__ == "__main__":
    unittest.main()
