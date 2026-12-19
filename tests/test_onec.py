from contextlib import closing
import base64
import copy
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import sqlite3
import stat
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.error import URLError
from urllib.parse import parse_qs, unquote, urlsplit

from machine_bridge.analyst import Analyst
from machine_bridge.core import analytics_path, private_directory, pseudonym_key
from machine_bridge.demo import synthetic_snapshot
from machine_bridge.errors import BridgeError
from machine_bridge.onec import (
    BINDING_FILE, CREDENTIALS_FILE, DEFAULT_PIPELINE_ID, MAX_BODY, PAYMENT_PRESETS,
    PRESETS, OneCClient, bind_onec, import_onec_snapshot, load_settings,
    normalize_onec_payments, normalize_vat_mode, settings_document, sync_onec,
    unmapped_markers, validated_data,
)
from machine_bridge.private_files import write_private_json
from machine_bridge.runtime import _lock
from machine_bridge.share import publish_share, verify_analytics

try:
    from mcp import Client
    from machine_bridge.mcp_server import build_server
    HAS_MCP = True
except ImportError:
    HAS_MCP = False

PREFIX = "/crm/odata/standard.odata"
SECRET = "SYNTHETIC_SECRET Иванов Иван +70000000000 inn@example.invalid"
PASSWORD = "Bridge-Pass-123"
WON = "eeeeeeee-0000-0000-0000-000000000001"
LOST = "eeeeeeee-0000-0000-0000-000000000002"
OPEN = "eeeeeeee-0000-0000-0000-000000000000"
UNKNOWN = "eeeeeeee-0000-0000-0000-000000000007"
EMPTY_REF = "00000000-0000-0000-0000-000000000000"
EMPTY_DATE = "0001-01-01T00:00:00"
P1, P2, P3 = ("11111111-1111-4111-8111-" + tail for tail in ("111111111111", "222222222222", "333333333333"))
S1_OPEN, S1_WON, S1_LOST = ("aaaaaaaa-0000-4000-8000-0000000000" + tail for tail in ("10", "20", "30"))
S2_OPEN, S2_WON = ("aaaaaaaa-0000-4000-8000-0000000011" + tail for tail in ("10", "20"))
CUR_RUB = "cafe0001-0000-4000-8000-000000000001"
CUR_USD = "cafe0002-0000-4000-8000-000000000001"


def D(number):
    return "0de0a100-0000-4000-8000-" + format(number, "012x")


def PAY(number):
    return "0ca50000-0000-4000-8000-" + format(number, "012x")


def idrref_key(guid):
    raw = bytes.fromhex(guid.replace("-", ""))
    return raw[8:16] + raw[6:8] + raw[4:6] + raw[0:4]


def bytes_le_key(guid):
    raw = bytes.fromhex(guid.replace("-", ""))
    return raw[3::-1] + raw[5:3:-1] + raw[7:5:-1] + raw[8:]


def deal(number, pipeline, stage, created, updated, closed, amount):
    return {"Ref_Key": D(number), "DeletionMark": False, "Posted": True, "Number": SECRET,
            "Сценарий_Key": pipeline, "Этап_Key": stage, "Date": created, "ДатаИзменения": updated,
            "ДатаЗакрытия": closed, "Сумма": "num:" + amount, "Валюта_Key": CUR_RUB,
            "Контакт": SECRET, "КонтактноеЛицо": SECRET, "Комментарий": SECRET}


def crm_model():
    return {
        "Catalog_СценарииПродаж": {"Ref_Key", "DeletionMark", "Code", "Description"},
        "Catalog_ЭтапыПродаж": {"Ref_Key", "DeletionMark", "Description", "Сценарий_Key", "Порядок", "ТипЭтапа"},
        "Catalog_Валюты": {"Ref_Key", "DeletionMark", "Description", "Code"},
        "Document_Интерес": {"Ref_Key", "DeletionMark", "DataVersion", "Number", "Date", "Posted",
                             "Сценарий_Key", "Этап_Key", "ДатаИзменения", "ДатаЗакрытия", "Сумма",
                             "Валюта_Key", "Контакт", "КонтактноеЛицо", "Комментарий"},
    }


def crm_rows():
    return {
        "Catalog_СценарииПродаж": [
            {"Ref_Key": P1, "DeletionMark": False, "Description": SECRET},
            {"Ref_Key": P2, "DeletionMark": False, "Description": SECRET},
            {"Ref_Key": P3, "DeletionMark": True, "Description": SECRET}],
        "Catalog_ЭтапыПродаж": [
            {"Ref_Key": S1_OPEN, "DeletionMark": False, "Description": SECRET, "Сценарий_Key": P1,
             "Порядок": "num:1", "ТипЭтапа": OPEN},
            {"Ref_Key": S1_WON, "DeletionMark": False, "Description": SECRET, "Сценарий_Key": P1,
             "Порядок": "num:2", "ТипЭтапа": WON},
            {"Ref_Key": S1_LOST, "DeletionMark": False, "Description": SECRET, "Сценарий_Key": P1,
             "Порядок": "num:3", "ТипЭтапа": LOST},
            {"Ref_Key": S2_OPEN, "DeletionMark": False, "Description": SECRET, "Сценарий_Key": P2,
             "Порядок": "num:1", "ТипЭтапа": OPEN},
            {"Ref_Key": S2_WON, "DeletionMark": False, "Description": SECRET, "Сценарий_Key": P2,
             "Порядок": "num:2", "ТипЭтапа": WON}],
        "Catalog_Валюты": [{"Ref_Key": CUR_RUB, "DeletionMark": False, "Description": SECRET,
                            "Code": "643"}],
        "Document_Интерес": [
            deal(1, P1, S1_OPEN, "2026-11-01T10:00:00", "2026-11-02T10:00:00", EMPTY_DATE, "1250.50"),
            deal(2, P1, S1_WON, "2026-11-15T12:00:00", "2026-11-20T18:30:00", "2026-11-20T18:30:00", "100.00"),
            deal(3, P1, S1_LOST, "2026-11-28T23:30:00", "2026-11-29T09:00:00", "2026-11-29T09:00:00", "0"),
            deal(4, P1, S1_OPEN, "2026-11-30T23:30:00", "2026-11-30T23:30:00", EMPTY_DATE, "10.01"),
            deal(5, P1, S1_OPEN, "2026-12-01T00:30:00", "2026-12-01T00:30:00", EMPTY_DATE, "5"),
            deal(6, P2, S2_WON, "2026-11-10T10:00:00", "2026-11-25T10:00:00", "2026-11-25T10:00:00", "49.99"),
            {**deal(7, P1, S1_OPEN, "2026-11-03T10:00:00", "2026-11-03T10:00:00", EMPTY_DATE, "1"),
             "DeletionMark": True},
            {**deal(8, P1, S1_OPEN, "2026-11-04T10:00:00", "2026-11-04T10:00:00", EMPTY_DATE, "1"),
             "Posted": False}],
    }


def ut_model():
    return {
        "Catalog_ВидыСделокСКлиентами": {"Ref_Key", "DeletionMark", "Description"},
        "Catalog_ЭтапыСделокСКлиентами": {"Ref_Key", "DeletionMark", "Description", "ВидСделки_Key", "Порядок"},
        "Catalog_Валюты": {"Ref_Key", "DeletionMark", "Description", "Code"},
        "Catalog_СделкиСКлиентами": {"Ref_Key", "DeletionMark", "Description", "Code", "ВидСделки_Key",
                                     "Этап_Key", "Статус", "ДатаНачала", "ДатаЗакрытия", "Потенциал",
                                     "Валюта_Key", "Контрагент", "Комментарий"},
    }


def ut_deal(number, stage, status, closed):
    return {"Ref_Key": D(number), "DeletionMark": False, "Description": SECRET, "ВидСделки_Key": P1,
            "Этап_Key": stage, "Статус": status, "ДатаНачала": "2026-11-10T10:00:00",
            "ДатаЗакрытия": closed or EMPTY_DATE,
            "Потенциал": "num:100", "Валюта_Key": CUR_RUB, "Контрагент": SECRET, "Комментарий": SECRET}


def ut_rows():
    return {
        "Catalog_ВидыСделокСКлиентами": [{"Ref_Key": P1, "DeletionMark": False, "Description": SECRET}],
        "Catalog_ЭтапыСделокСКлиентами": [
            {"Ref_Key": S1_OPEN, "DeletionMark": False, "Description": SECRET, "ВидСделки_Key": P1, "Порядок": "num:1"},
            {"Ref_Key": S1_WON, "DeletionMark": False, "Description": SECRET, "ВидСделки_Key": P1, "Порядок": "num:2"}],
        "Catalog_Валюты": [{"Ref_Key": CUR_RUB, "DeletionMark": False, "Description": SECRET, "Code": "643"}],
        "Catalog_СделкиСКлиентами": [
            ut_deal(1, S1_OPEN, WON, "2026-11-12T10:00:00"), ut_deal(2, S1_OPEN, OPEN, None),
            ut_deal(3, S1_WON, LOST, "2026-11-13T10:00:00"), ut_deal(4, S1_WON, OPEN, None)],
    }


def unf_model():
    return {
        "Catalog_СостоянияЗаказовПокупателей": {"Ref_Key", "DeletionMark", "Description", "Порядок"},
        "Catalog_Валюты": {"Ref_Key", "DeletionMark", "Description", "Code"},
        "Document_ЗаказПокупателя": {
            "Ref_Key", "DeletionMark", "Posted", "DataVersion", "Number", "Date",
            "СостояниеЗаказа_Key", "ДатаОтгрузки", "СуммаДокумента", "ВалютаДокумента_Key",
            "Контрагент_Key", "Комментарий",
        },
    }


def unf_rows():
    return {
        "Catalog_СостоянияЗаказовПокупателей": [
            {"Ref_Key": S1_OPEN, "DeletionMark": False, "Description": SECRET, "Порядок": "num:10"},
            {"Ref_Key": S1_WON, "DeletionMark": False, "Description": SECRET, "Порядок": "num:20"},
            {"Ref_Key": S1_LOST, "DeletionMark": False, "Description": SECRET, "Порядок": "num:30"},
        ],
        "Catalog_Валюты": [
            {"Ref_Key": CUR_RUB, "DeletionMark": False, "Description": "руб.", "Code": "643"},
        ],
        "Document_ЗаказПокупателя": [
            {"Ref_Key": D(1), "DeletionMark": False, "Posted": True, "DataVersion": SECRET,
             "Date": "2026-11-05T10:00:00", "СостояниеЗаказа_Key": S1_OPEN,
             "ДатаОтгрузки": "2026-11-25T10:00:00", "СуммаДокумента": "num:1500.00",
             "ВалютаДокумента_Key": CUR_RUB, "Комментарий": SECRET},
            {"Ref_Key": D(2), "DeletionMark": False, "Posted": True, "DataVersion": SECRET,
             "Date": "2026-11-06T12:00:00", "СостояниеЗаказа_Key": S1_WON,
             "ДатаОтгрузки": "2026-11-10T15:00:00", "СуммаДокумента": "num:3200.50",
             "ВалютаДокумента_Key": CUR_RUB, "Комментарий": SECRET},
            {"Ref_Key": D(3), "DeletionMark": False, "Posted": True, "DataVersion": SECRET,
             "Date": "2026-11-07T09:00:00", "СостояниеЗаказа_Key": S1_LOST,
             "ДатаОтгрузки": EMPTY_DATE, "СуммаДокумента": "num:500.00",
             "ВалютаДокумента_Key": CUR_RUB, "Комментарий": SECRET},
        ],
    }


def bp_model():
    return {
        "Catalog_Валюты": {"Ref_Key", "DeletionMark", "Description", "Code"},
        "Document_СчетНаОплатуПокупателю": {
            "Ref_Key", "DeletionMark", "Posted", "DataVersion", "Number", "Date",
            "СуммаДокумента", "ВалютаДокумента_Key", "СтатусОплаты", "Контрагент_Key", "Комментарий",
        },
    }


def bp_rows():
    return {
        "Catalog_Валюты": [
            {"Ref_Key": CUR_RUB, "DeletionMark": False, "Description": "руб.", "Code": "643"},
        ],
        "Document_СчетНаОплатуПокупателю": [
            {"Ref_Key": D(1), "DeletionMark": False, "Posted": True, "Date": "2026-11-02T11:00:00",
             "СуммаДокумента": "num:10000.00", "ВалютаДокумента_Key": CUR_RUB,
             "СтатусОплаты": "НеОплачен", "Комментарий": SECRET},
            {"Ref_Key": D(2), "DeletionMark": False, "Posted": True, "Date": "2026-11-03T11:00:00",
             "СуммаДокумента": "num:25000.00", "ВалютаДокумента_Key": CUR_RUB,
             "СтатусОплаты": "ЧастичноОплачен", "Комментарий": SECRET},
            {"Ref_Key": D(3), "DeletionMark": False, "Posted": True, "Date": "2026-11-04T14:00:00",
             "СуммаДокумента": "num:50000.00", "ВалютаДокумента_Key": CUR_RUB,
             "СтатусОплаты": "Оплачен", "Комментарий": SECRET},
            {"Ref_Key": D(4), "DeletionMark": False, "Posted": True, "Date": "2026-11-05T16:00:00",
             "СуммаДокумента": "num:7000.00", "ВалютаДокумента_Key": CUR_RUB,
             "СтатусОплаты": "Отменен", "Комментарий": SECRET},
        ],
    }


def many_stages(count):
    return [{"Ref_Key": format(index, "08x") + "-0000-4000-8000-000000000000", "DeletionMark": False,
             "Сценарий_Key": P1, "Порядок": "num:" + str(index), "ТипЭтапа": OPEN, "Description": SECRET}
            for index in range(1, count + 1)]


def metadata_xml(model):
    parts = ['<?xml version="1.0" encoding="utf-8"?>'
             '<edmx:Edmx xmlns:edmx="http://schemas.microsoft.com/ado/2007/06/edmx" Version="1.0">'
             '<edmx:DataServices xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata" '
             'm:DataServiceVersion="3.0">']
    for name, properties in model.items():
        parts.append('<Schema xmlns="http://schemas.microsoft.com/ado/2008/09/edm" Namespace="ns.' + name
                     + '"><EntityContainer Name="StandardODATA"><EntitySet Name="' + name + '" EntityType="ns.'
                     + name + "." + name + '"/></EntityContainer><EntityType Name="' + name
                     + '"><Key><PropertyRef Name="Ref_Key"/></Key>')
        parts.extend('<Property Name="' + prop + '" Type="Edm.String"/>' for prop in sorted(properties))
        parts.append("</EntityType></Schema>")
    parts.append("</edmx:DataServices></edmx:Edmx>")
    return "".join(parts)


def row_json(row, fields):
    item, numbers = {}, []
    for field in fields:
        value = row.get(field)
        if isinstance(value, str) and value.startswith("num:"):
            numbers.append(value[4:])
            item[field] = "__NUMBER__"
        else:
            item[field] = value
    text = json.dumps(item, ensure_ascii=False)
    for number in numbers:
        text = text.replace('"__NUMBER__"', number, 1)
    return text


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.handle(self)


class FakeOneC(ThreadingHTTPServer):
    """Synthetic OData publication on loopback; mimics platform paging limits."""

    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), _Handler)
        self.base = "http://127.0.0.1:%d%s" % (self.server_address[1], PREFIX)
        self.model, self.rows = crm_model(), crm_rows()
        self.authorization = "Basic " + base64.b64encode(("bridge:" + PASSWORD).encode()).decode()
        self.requests = []
        self.order = "lexicographic"
        self.mode = self.page_cap = self.reverse_page = None
        self.fail = 0
        self.duplicate = False
        self.thread = threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    def stop(self):
        self.shutdown()
        self.server_close()
        self.thread.join(2)

    def handle(self, handler):
        parsed = urlsplit(handler.path)
        query = {key: values[-1] for key, values in parse_qs(parsed.query, keep_blank_values=True).items()}
        self.requests.append((unquote(parsed.path), query, handler.headers.get("Authorization")))

        def reply(status, body, content_type="application/json", extra=None):
            handler.send_response(status)
            handler.send_header("Content-Type", content_type)
            handler.send_header("Content-Length", str(len(body)))
            for key, value in (extra or {}).items():
                handler.send_header(key, value)
            handler.end_headers()
            handler.wfile.write(body)

        html = b"<html>" + SECRET.encode() + b"</html>"
        if self.mode == "redirect":
            return reply(302, b"", "text/html", {"Location": "https://attacker.invalid" + parsed.path})
        if handler.headers.get("Authorization") != self.authorization:
            return reply(401, html, "text/html", {"WWW-Authenticate": 'Basic realm="1C"'})
        if self.fail:
            self.fail -= 1
            return reply(500, html, "text/html")
        if parsed.path == PREFIX + "/$metadata":
            return reply(200, metadata_xml(self.model).encode("utf-8"), "application/xml")
        name = unquote(parsed.path[len(PREFIX) + 1:])
        if name not in self.model or query.get("$format") != "json":
            return reply(404, html, "text/html")
        if (query.get("$orderby") != "Ref_Key asc" or not 1 <= int(query["$top"]) <= 1000
                or "$skip" in query and int(query["$skip"]) > 1000):
            return reply(400, html, "text/html")
        fields = ["Ref_Key"] + query["$select"].split(",")
        if any(field not in self.model[name] for field in fields):
            return reply(400, html, "text/html")
        if self.order == "lexicographic":
            order = lambda item: item["Ref_Key"]
        elif self.order == "idrref":
            order = lambda item: idrref_key(item["Ref_Key"])
        else:
            order = lambda item: bytes_le_key(item["Ref_Key"])
        rows = sorted(self.rows.get(name, []), key=order)
        if "$filter" in query:
            match = re.fullmatch(r"Ref_Key gt guid'([0-9a-f-]{36})'", query["$filter"])
            if not match:
                return reply(400, html, "text/html")
            boundary = order({"Ref_Key": match.group(1)})
            rows = [item for item in rows if order(item) > boundary]
        else:
            skip = int(query.get("$skip", "0"))
            if self.duplicate and skip == 250:
                rows, skip = [rows[skip - 1]] + rows[skip:], 0
            rows = rows[skip:]
            if self.reverse_page == skip and len(rows) > 2:
                rows = rows[::-1]
        top = int(query["$top"])
        page = rows[:self.page_cap or top]
        body = '{"value":[' + ",".join(row_json(item, fields) for item in page) + "]}"
        reply(200, body.encode("utf-8"))


class QueueTransport:
    def __init__(self, replies):
        self.replies, self.requests = list(replies), []

    def __call__(self, method, url, headers, body, timeout, max_body):
        self.requests.append((method, url, headers))
        result = self.replies.pop(0)
        if isinstance(result, Exception):
            raise result
        return result


class OneCTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "state"
        self.server = FakeOneC()
        self.addCleanup(self.server.stop)
        self.settings = {"version": 1, "base_url": self.server.base, "profile": "1c_crm_31",
                         "currency": "RUB", "source_timezone": "Europe/Moscow",
                         "outcomes": {"won": [WON], "lost": [LOST], "open": [OPEN]}, "pagination": "skip"}
        self.credentials = {"version": 1, "base_url": self.server.base,
                            "auth": {"type": "basic", "username": "bridge", "password": PASSWORD}}

    def load(self, settings=None):
        return load_settings(settings or self.settings, loopback_http=True)

    def client(self, settings=None, credentials=None, transport=None):
        return OneCClient(self.load(settings), self.credentials if credentials is None else credentials,
                          loopback_http=True, transport=transport)

    def bind(self, settings=None, credentials="DEFAULT", **kwargs):
        creds = self.credentials if credentials == "DEFAULT" else credentials
        return bind_onec(self.root, "onec", settings or self.settings, creds,
                         loopback_http=True, **kwargs)

    def sync(self, **kwargs):
        return sync_onec(self.root, "onec", loopback_http=True, **kwargs)

    def rows(self, sql):
        with closing(sqlite3.connect(analytics_path(self.root, "onec"))) as connection:
            return connection.execute(sql).fetchall()

    def selected(self, collection):
        return [query["$select"] for path, query, _ in self.server.requests if path == PREFIX + "/" + collection]

    def assert_safe(self, code, operation):
        with self.assertRaises(BridgeError) as caught:
            operation()
        self.assertEqual(caught.exception.code, code)
        for secret in (SECRET, PASSWORD, "bridge:", "attacker", "СекретныйСтатус"):
            self.assertNotIn(secret, str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)
        self.assertIsNone(caught.exception.__context__)
        return caught.exception

    def test_metadata_is_verified_before_any_data_request(self):
        snapshot = self.client().fetch_snapshot()
        paths = [path for path, _, _ in self.server.requests]
        self.assertEqual(paths[0], PREFIX + "/$metadata")
        self.assertEqual(set(paths[1:]), {PREFIX + "/" + name for name in crm_model()})
        self.assertTrue(all(auth == self.server.authorization for _, _, auth in self.server.requests))
        self.assertEqual((snapshot["source"], snapshot["complete"], snapshot["profile"]),
                         ("onec", True, "1c_crm_31"))
        self.assertEqual(snapshot["excluded"], {"deletion_marked": 2, "unposted": 1})

    def test_crm_profile_select_contains_technical_fields_only(self):
        snapshot = self.client().fetch_snapshot()
        self.assertEqual(set(self.selected("Document_Интерес")[0].split(",")), {
            "Ref_Key", "DeletionMark", "Posted", "Сценарий_Key", "Этап_Key", "Date",
            "ДатаЗакрытия", "Сумма", "Валюта_Key"})
        self.assertEqual(set(self.selected("Catalog_Валюты")), {"Ref_Key,DeletionMark,Code"})
        forbidden = {"Description", "Number", "DataVersion", "Контакт", "КонтактноеЛицо", "Комментарий"}
        for collection in crm_model():
            selected_fields = set(self.selected(collection)[0].split(","))
            self.assertFalse(forbidden & selected_fields)
            if collection != "Catalog_Валюты":
                self.assertNotIn("Code", selected_fields)
        self.assertEqual([row["id"] for row in snapshot["deals"]], [D(n) for n in (1, 2, 3, 4, 5, 6)])
        self.assertEqual(set(snapshot["deals"][0]), {
            "id", "pipeline", "stage", "created", "updated", "closed", "amount", "currency", "marker"})
        self.assertEqual(snapshot["currencies"], {CUR_RUB: "RUB"})
        for secret in (SECRET, PASSWORD, "Иванов"):
            self.assertNotIn(secret, repr(snapshot))

    def test_check_metadata_reports_roles_without_source_names(self):
        result = self.client().check_metadata()
        self.assertEqual(result, {"entity_sets": 4, "deals": True, "pipelines": True,
                                  "stages": True, "currencies": True})
        del self.server.model["Catalog_Валюты"]
        self.server.model["Document_Интерес"].discard("ДатаЗакрытия")
        result = self.client().check_metadata()
        self.assertEqual(result, {"entity_sets": 3, "deals": False, "pipelines": True,
                                  "stages": True, "currencies": False})
        self.assertNotIn("Валюты", repr(result))

    def test_publication_sqlite_and_analyst_control_answers(self):
        self.bind()
        result = self.sync()
        self.assertEqual((result["source"], result["deal_count"], result["pipeline_count"], result["stage_count"]),
                         ("onec", 6, 2, 5))
        self.assertEqual(result["excluded"], {"deletion_marked": 2, "unposted": 1})
        self.assertEqual(self.rows("SELECT source,deal_count,currency,source_timezone FROM snapshot_info"),
                         [("onec", 6, "RUB", "Europe/Moscow")])
        self.assertEqual(self.rows("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"),
                         [("deals",), ("pipelines",), ("snapshot_info",), ("stages",)])
        self.assertEqual(self.rows("PRAGMA foreign_key_check"), [])
        analyst = Analyst(analytics_path(self.root, "onec"))
        self.assertEqual(analyst.info()["source"], "onec")
        period = "created_at >= unixepoch('2026-11-01T00:00:00Z') AND created_at < unixepoch('2026-12-01T00:00:00Z')"
        self.assertEqual(analyst.query("SELECT COUNT(*) FROM deals WHERE " + period)["rows"], [[6]])
        self.assertEqual(analyst.query("SELECT s.outcome, COUNT(*) FROM deals d JOIN stages s ON s.stage_key=d.stage_key GROUP BY s.outcome ORDER BY s.outcome")["rows"], [["lost", 1], ["open", 3], ["won", 2]])
        self.assertEqual(analyst.query("SELECT SUM(d.budget_minor) FROM deals d JOIN stages s ON s.stage_key=d.stage_key WHERE s.outcome='won' AND d.closed_at >= unixepoch('2026-11-01T00:00:00Z') AND d.closed_at < unixepoch('2026-12-01T00:00:00Z')")["rows"], [[14999]])
        self.assertEqual(self.rows("SELECT SUM(budget_minor) FROM deals"), [(141550,)])
        self.assertEqual(self.rows("SELECT budget_minor FROM deals WHERE created_at=1793516400"), [(125050,)])

    def test_local_vs_utc_period_and_yekaterinburg_control_example(self):
        self.bind()
        self.sync()
        analyst = Analyst(analytics_path(self.root, "onec"))
        local = "created_at >= unixepoch('2026-11-01T00:00:00+03:00') AND created_at < unixepoch('2026-12-01T00:00:00+03:00')"
        utc = "created_at >= unixepoch('2026-11-01T00:00:00Z') AND created_at < unixepoch('2026-12-01T00:00:00Z')"
        self.assertEqual(analyst.query("SELECT COUNT(*) FROM deals WHERE " + local)["rows"], [[5]])
        self.assertEqual(analyst.query("SELECT COUNT(*) FROM deals WHERE " + utc)["rows"], [[6]])
        self.assertEqual(self.rows("SELECT created_at FROM deals WHERE updated_at=1796074200"), [(1796074200,)])
        self.server.rows["Document_Интерес"] = [deal(9, P1, S1_OPEN, "2026-11-30T23:30:00", "2026-11-30T23:30:00", EMPTY_DATE, "1")]
        settings = dict(self.settings, source_timezone="Asia/Yekaterinburg")
        data = validated_data(self.client(settings).fetch_snapshot(), self.load(settings))
        self.assertEqual([row[3] for row in data["deals"]], [1796063400])

    def test_resync_change_and_removal_keep_keys_without_duplicates(self):
        self.bind()
        self.sync()
        before = {row[0] for row in self.rows("SELECT deal_key FROM deals")}
        self.assertEqual(len(before), 6)
        source = self.server.rows["Document_Интерес"]
        source[0]["Сумма"] = "num:2000.00"
        source[3].update(Этап_Key=S1_WON, ДатаЗакрытия="2026-11-30T23:30:00")
        source.pop(5)
        result = self.sync()
        self.assertEqual((result["deal_count"], result["stage_count"]), (5, 5))
        after = self.rows("SELECT deal_key, budget_minor, closed_at FROM deals")
        self.assertEqual(len(after), 5)
        keys = {row[0] for row in after}
        self.assertTrue(keys < set(before))
        changed = next(row for row in after if row[1] == 200000)
        self.assertIn(changed[0], before)
        self.assertEqual(self.rows("SELECT s.outcome, COUNT(*) FROM deals d JOIN stages s ON s.stage_key=d.stage_key GROUP BY s.outcome ORDER BY s.outcome"), [("lost", 1), ("open", 2), ("won", 2)])
        self.assertEqual(self.rows("SELECT COUNT(DISTINCT deal_key) FROM deals"), [(5,)])

    def test_open_deal_drops_stale_close_date_and_split_rows_share_order(self):
        self.server.rows["Document_Интерес"].append(
            deal(10, P1, S1_OPEN, "2026-11-05T10:00:00", "2026-11-06T10:00:00", "2026-11-05T15:00:00", "1"))
        self.bind()
        self.sync()
        self.assertEqual(self.rows("SELECT closed_at FROM deals WHERE budget_minor=100"), [(None,)])

    def test_ut_profile_deal_level_outcomes_split_published_stages(self):
        self.server.model, self.server.rows = ut_model(), ut_rows()
        self.settings.update(profile="1c_ut_11", outcomes={"won": [WON], "lost": [LOST], "open": [OPEN]})
        self.bind()
        result = self.sync()
        self.assertEqual((result["source"], result["deal_count"], result["stage_count"]), ("onec", 4, 4))
        self.assertNotIn("Posted", self.selected("Catalog_СделкиСКлиентами")[0])
        self.assertIn("Статус", self.selected("Catalog_СделкиСКлиентами")[0])
        self.assertEqual(self.rows("SELECT outcome, COUNT(*) FROM deals d JOIN stages s ON s.stage_key=d.stage_key GROUP BY outcome ORDER BY outcome"), [("lost", 1), ("open", 2), ("won", 1)])
        self.assertEqual(self.rows("SELECT sort_order, COUNT(DISTINCT outcome) FROM stages GROUP BY sort_order ORDER BY sort_order"), [(1, 2), (2, 2)])

    def test_unf_30_single_pipeline_and_optional_updated_date(self):
        self.server.model, self.server.rows = unf_model(), unf_rows()
        settings = dict(self.settings, profile="1c_unf_30",
                        outcomes={"won": [S1_WON], "lost": [S1_LOST], "open": [S1_OPEN]})
        check = self.client(settings).check_metadata()
        self.assertEqual(check, {"entity_sets": 3, "deals": True, "pipelines": None,
                                 "stages": True, "currencies": True})
        self.bind(settings)
        result = self.sync()
        self.assertEqual((result["source"], result["profile"], result["pipeline_count"],
                          result["stage_count"], result["deal_count"]),
                         ("onec", "1c_unf_30", 1, 3, 3))
        self.assertNotIn("DataVersion", self.selected("Document_ЗаказПокупателя")[0])
        # Open order D(1) has future planned ДатаОтгрузки -> dropped to None and updated_at == created_at.
        open_row = self.rows("SELECT created_at, updated_at, closed_at FROM deals WHERE budget_minor=150000")[0]
        self.assertEqual((open_row[1], open_row[2]), (open_row[0], None))
        # Won order D(2) has closed_at > created_at -> updated_at == closed_at.
        won_row = self.rows("SELECT created_at, updated_at, closed_at FROM deals WHERE budget_minor=320050")[0]
        self.assertGreater(won_row[2], won_row[0])
        self.assertEqual(won_row[1], won_row[2])
        # Lost order D(3) has empty ДатаОтгрузки -> closed_at is None and updated_at == created_at.
        lost_row = self.rows("SELECT created_at, updated_at, closed_at FROM deals WHERE budget_minor=50000")[0]
        self.assertEqual((lost_row[1], lost_row[2]), (lost_row[0], None))

    def test_bp_30_auto_stages_and_string_enum_outcomes(self):
        self.server.model, self.server.rows = bp_model(), bp_rows()
        settings = dict(
            self.settings,
            profile="1c_bp_30",
            outcomes={
                "open": ["НеОплачен", "ЧастичноОплачен"],
                "won": ["Оплачен"],
                "lost": ["Отменен"],
            },
        )
        check = self.client(settings).check_metadata()
        self.assertEqual(check, {"entity_sets": 2, "deals": True, "pipelines": None,
                                 "stages": None, "currencies": True})
        self.bind(settings)
        result = self.sync()
        self.assertEqual((result["source"], result["profile"], result["pipeline_count"],
                          result["stage_count"], result["deal_count"]),
                         ("onec", "1c_bp_30", 1, 3, 4))
        self.assertEqual(
            self.rows("SELECT s.outcome, COUNT(*), SUM(d.budget_minor) FROM deals d "
                      "JOIN stages s ON s.stage_key=d.stage_key GROUP BY s.outcome ORDER BY s.outcome"),
            [("lost", 1, 700_000), ("open", 2, 3_500_000), ("won", 1, 5_000_000)],
        )
        # Unmapped 1C enum string is rejected without echoing the string into BridgeError.
        self.server.rows["Document_СчетНаОплатуПокупателю"][0]["СтатусОплаты"] = "СекретныйСтатус_Иванов"
        snapshot = self.client(settings).fetch_snapshot()
        loaded = self.load(settings)
        self.assert_safe("onec_outcome_unmapped", lambda: validated_data(snapshot, loaded))
        self.assertEqual(unmapped_markers(snapshot, loaded), ["СекретныйСтатус_Иванов"])

    def test_custom_profile_mapping_overrides_preset(self):
        profile = copy.deepcopy(PRESETS["1c_crm_31"])
        profile["name"], profile["deals"]["amount"] = "custom_crm", "СуммаСделки"
        for row in self.server.rows["Document_Интерес"]:
            row["СуммаСделки"] = row.pop("Сумма")
        self.server.model["Document_Интерес"].remove("Сумма")
        self.server.model["Document_Интерес"].add("СуммаСделки")
        settings = dict(self.settings, profile=profile)
        self.assertEqual(self.load(settings).profile.amount, "СуммаСделки")
        self.assertNotEqual(self.load(settings).ib_pin, self.load().ib_pin)
        self.bind(settings)
        self.assertEqual(self.sync()["deal_count"], 6)
        self.assertIn("СуммаСделки", self.selected("Document_Интерес")[0])

    def test_profiles_and_settings_are_strict(self):
        for bad in ["1c_universal", {"version": 1}, {**copy.deepcopy(PRESETS["1c_crm_31"]), "extra": 1}]:
            self.assert_safe("onec_profile_invalid", lambda bad=bad: self.client(dict(self.settings, profile=bad)))
        both = copy.deepcopy(PRESETS["1c_crm_31"])
        both["deals"]["outcome"] = "Статус"
        self.assert_safe("onec_profile_invalid", lambda: self.client(dict(self.settings, profile=both)))
        bad_single = copy.deepcopy(PRESETS["1c_unf_30"])
        bad_single["deals"]["pipeline"] = "Сценарий"
        self.assert_safe("onec_profile_invalid", lambda: self.client(dict(self.settings, profile=bad_single)))
        bad_nostage = copy.deepcopy(PRESETS["1c_bp_30"])
        bad_nostage["deals"]["outcome"] = None
        self.assert_safe("onec_profile_invalid", lambda: self.client(dict(self.settings, profile=bad_nostage)))
        for change, code in [({"currency": "BTC"}, "onec_settings_invalid"),
                             ({"source_timezone": "Mars/Olympus"}, "invalid_timezone"),
                             ({"pagination": "cursor"}, "onec_settings_invalid"),
                             ({"outcomes": {"won": [WON]}}, "onec_settings_invalid"),
                             ({"outcomes": {"won": [WON], "lost": [WON], "open": []}}, "onec_settings_invalid"),
                             ({"outcomes": {"won": ["not-a-guid"], "lost": [], "open": []}}, "onec_settings_invalid"),
                             ({"version": True}, "onec_settings_invalid")]:
            with self.subTest(change=change):
                self.assert_safe(code, lambda change=change: self.client({**self.settings, **change}))

    def test_base_url_requires_https_except_explicit_loopback(self):
        bad = ["", "http://crm.example.invalid/crm/odata/standard.odata", "https://user:pw@crm.example.invalid/crm/odata/standard.odata",
               "ftp://crm.example.invalid/crm/odata/standard.odata", "https://crm.example.invalid/crm/odata",
               "https://crm.example.invalid/crm/odata/standard.odata?x=1", "https://crm.example.invalid/crm/odata/standard.odata#f",
               "https://[::1]/crm/odata/standard.odata", "https://crm.example.invalid/%41/odata/standard.odata",
               "https://crm example/crm/odata/standard.odata", "http://127.0.0.2/crm/odata/standard.odata", "https:///crm/odata/standard.odata"]
        for value in bad:
            with self.subTest(value=value), self.assertRaises(BridgeError) as caught:
                load_settings(dict(self.settings, base_url=value), loopback_http=True)
            self.assertEqual(caught.exception.code, "onec_invalid_base_url")
        canonical = load_settings(dict(self.settings, base_url="HTTPS://CRM.Example.invalid:443/crm/odata/standard.odata/"))
        self.assertEqual(canonical.base_url, "https://crm.example.invalid:443/crm/odata/standard.odata")
        with self.assertRaises(BridgeError) as caught:
            load_settings(self.settings)
        self.assertEqual(caught.exception.code, "onec_invalid_base_url")

    def test_basic_cyrillic_utf8_and_bearer_authorization_reach_only_the_pinned_base(self):
        self.client().fetch_snapshot()
        self.assertEqual(self.server.requests[0][2], "Basic " + base64.b64encode(b"bridge:" + PASSWORD.encode()).decode())
        for username, password in [("ОбменOData", "Пароль-1С-2026!"), ("Мост 1С", "Служебный пароль")]:
            self.server.requests.clear()
            expected_basic = "Basic " + base64.b64encode((username + ":" + password).encode("utf-8")).decode("ascii")
            self.server.authorization = expected_basic
            creds = dict(self.credentials, auth={"type": "basic", "username": username, "password": password})
            self.client(credentials=creds).fetch_snapshot()
            self.assertEqual(self.server.requests[0][2], expected_basic)
        self.server.requests.clear()
        self.server.authorization = "Bearer synthetic-token-123"
        credentials = dict(self.credentials, auth={"type": "bearer", "token": "synthetic-token-123"})
        self.client(credentials=credentials).fetch_snapshot()
        self.assertEqual(self.server.requests[0][2], "Bearer synthetic-token-123")
        for invalid in [{"type": "basic", "username": "a:b", "password": "x"},
                        {"type": "basic", "username": "   ", "password": "x"},
                        {"type": "basic", "username": "Обмен\x7f", "password": "x"},
                        {"type": "basic", "username": "a", "password": "x\x85y"},
                        {"type": "basic", "username": "a", "password": "x y\n"},
                        {"type": "basic", "username": "a", "password": "x\ry"},
                        {"type": "basic", "username": "у" * 257, "password": "x"},
                        {"type": "basic", "username": "a", "password": "п" * 1025},
                        {"type": "bearer", "token": "two words"}, {"type": "bearer", "token": ""},
                        {"type": "token", "token": "abc"}, {"type": "basic", "username": "a"}]:
            with self.subTest(invalid=invalid), self.assertRaises(BridgeError) as caught:
                self.client(credentials=dict(self.credentials, auth=invalid))
            self.assertEqual(caught.exception.code, "onec_credentials_invalid")

    def test_file_export_mode_and_import_onec_snapshot(self):
        self.server.model, self.server.rows = bp_model(), bp_rows()
        settings = dict(
            self.settings,
            profile="1c_bp_30",
            outcomes={
                "open": ["НеОплачен", "ЧастичноОплачен"],
                "won": ["Оплачен"],
                "lost": ["Отменен"],
            },
        )
        # Bind without OData network credentials (closed accounting contour).
        self.assertEqual(self.bind(settings=settings, credentials=None)["profile"], "1c_bp_30")
        self.assert_safe("onec_file_import_required", self.sync)
        self.assertEqual(self.server.requests, [])

        raw_deals = copy.deepcopy(bp_rows()["Document_СчетНаОплатуПокупателю"])
        for row in raw_deals:
            row["СуммаДокумента"] = row["СуммаДокумента"][4:]
        raw_deals.append({
            "Ref_Key": D(5), "DeletionMark": True, "Posted": True, "Date": "2026-11-05T10:00:00",
            "СуммаДокумента": "999.00", "ВалютаДокумента_Key": CUR_RUB, "СтатусОплаты": "Оплачен",
            "Комментарий": SECRET,
        })
        raw_deals.append({
            "Ref_Key": D(6), "DeletionMark": False, "Posted": False, "Date": "2026-11-05T10:00:00",
            "СуммаДокумента": "888.00", "ВалютаДокумента_Key": CUR_RUB, "СтатусОплаты": "Оплачен",
            "Комментарий": SECRET,
        })
        export_doc = {
            "source": "onec",
            "complete": True,
            "base_url": self.server.base,
            "fetched_at": "2026-12-01T00:00:00Z",
            "currencies": bp_rows()["Catalog_Валюты"],
            "deals": raw_deals,
        }
        published = import_onec_snapshot(self.root, "onec", export_doc, loopback_http=True)
        self.assertEqual((published["status"], published["source"], published["deal_count"],
                          published["excluded"]),
                         ("published", "onec", 4, {"deletion_marked": 1, "unposted": 1}))
        self.assertEqual(verify_analytics(analytics_path(self.root, "onec"))["source"], "onec")
        raw_bytes = analytics_path(self.root, "onec").read_bytes()
        for forbidden in (SECRET.encode("utf-8"), D(1).encode("ascii"), "Оплачен".encode("utf-8")):
            self.assertNotIn(forbidden, raw_bytes)

        # Mismatched base_url or ib_pin rejects without touching the published DB.
        wrong_base = dict(export_doc, base_url="https://other.example.invalid/bp/odata/standard.odata")
        self.assert_safe("onec_binding_mismatch",
                         lambda: import_onec_snapshot(self.root, "onec", wrong_base, loopback_http=True))
        wrong_pin = dict(export_doc, ib_pin="onec.1c_bp_30." + "0" * 32)
        self.assert_safe("onec_binding_mismatch",
                         lambda: import_onec_snapshot(self.root, "onec", wrong_pin, loopback_http=True))
        self.assertEqual(analytics_path(self.root, "onec").read_bytes(), raw_bytes)

    def test_locked_flag_prevents_deadlock_while_direct_calls_enforce_lock(self):
        self.bind()
        private = self.root / "private" / "onec"
        snapshot = self.client().fetch_snapshot()
        with _lock(private):
            self.assert_safe("runtime_busy", self.sync)
            self.assert_safe("runtime_busy",
                             lambda: import_onec_snapshot(self.root, "onec", snapshot, loopback_http=True))
            self.assertEqual(self.sync(_locked=True)["deal_count"], 6)
            self.assertEqual(
                import_onec_snapshot(self.root, "onec", snapshot, loopback_http=True, _locked=True)["deal_count"],
                6,
            )

    def test_credentials_for_another_base_are_never_sent(self):
        other = dict(self.credentials, base_url="https://crm.example.invalid/crm/odata/standard.odata")
        self.assert_safe("onec_credentials_mismatch", lambda: self.client(credentials=other))
        self.assertEqual(self.server.requests, [])
        self.assert_safe("onec_credentials_mismatch", lambda: self.bind(credentials=other))
        self.assertFalse(self.root.exists())

    def test_pagination_top_skip_with_terminal_probe(self):
        self.server.rows.update({"Catalog_СценарииПродаж": [{"Ref_Key": P1, "DeletionMark": False}],
                                 "Catalog_ЭтапыПродаж": many_stages(300), "Document_Интерес": []})
        snapshot = self.client().fetch_snapshot()
        self.assertEqual(len(snapshot["stages"]), 300)
        stages = [query for path, query, _ in self.server.requests if path == PREFIX + "/Catalog_ЭтапыПродаж"]
        self.assertEqual([query.get("$skip") for query in stages], ["0", "250", "300"])
        self.assertEqual({query["$top"] for query in stages}, {"250"})
        self.assertEqual({(query["$orderby"], query["$format"]) for query in stages}, {("Ref_Key asc", "json")})
        self.assertTrue(all("$filter" not in query for query in stages))

    def test_platform_uuid_order_is_a_valid_page_order(self):
        self.server.rows.update({"Catalog_ЭтапыПродаж": many_stages(600)})
        self.server.order = "bytes_le"
        ordered = sorted((row["Ref_Key"] for row in many_stages(600)), key=bytes_le_key)
        self.assertNotEqual(ordered, sorted(ordered))
        self.assertEqual(len(self.client().fetch_snapshot()["stages"]), 600)

    def test_real_1c_idrref_byte_order_with_time_low_rollover_skip_and_keyset(self):
        rollover_before = "85cbd3ff-06ec-11e6-a37b-14dae906a3f2"
        rollover_after = "00000000-06ed-11e6-a37b-14dae906a3f2"
        self.assertLess(idrref_key(rollover_before), idrref_key(rollover_after))
        self.assertGreater(rollover_before, rollover_after)
        self.assertGreater(bytes_le_key(rollover_before), bytes_le_key(rollover_after))

        guids = (
            [f"{0x85cbd300 + i:08x}-06ec-11e6-a37b-14dae906a3f2" for i in range(250)]
            + [rollover_before, rollover_after]
            + [f"{i:08x}-06ed-11e6-a37b-14dae906a3f2" for i in range(1, 55)]
        )
        stages = [{"Ref_Key": g, "DeletionMark": False, "Сценарий_Key": P1,
                   "Порядок": "num:" + str(idx), "ТипЭтапа": OPEN, "Description": SECRET}
                  for idx, g in enumerate(guids, start=1)]
        self.server.rows.update({"Catalog_СценарииПродаж": [{"Ref_Key": P1, "DeletionMark": False}],
                                 "Catalog_ЭтапыПродаж": stages, "Document_Интерес": []})
        self.server.order = "idrref"

        for pagination in ("skip", "keyset"):
            with self.subTest(pagination=pagination):
                self.server.requests.clear()
                settings = dict(self.settings, pagination=pagination)
                snapshot = self.client(settings).fetch_snapshot()
                self.assertEqual(len(snapshot["stages"]), len(guids))
                self.assertEqual([row["id"] for row in snapshot["stages"]], guids)

        # Out-of-order / duplicate GUIDs across pages under _IDRRef still raise onec_invalid_pagination.
        self.server.reverse_page = 250
        self.assert_safe("onec_invalid_pagination", self.client().fetch_snapshot)
        self.server.reverse_page = None
        self.server.duplicate = True
        self.assert_safe("onec_invalid_pagination", self.client().fetch_snapshot)
        self.server.duplicate = False

    def test_duplicate_non_monotonic_and_truncated_pages_are_rejected(self):
        self.server.rows.update({"Catalog_ЭтапыПродаж": many_stages(300)})
        for flags in [{"duplicate": True}, {"reverse_page": 250}, {"page_cap": 100}]:
            with self.subTest(flags=flags):
                self.server.duplicate, self.server.reverse_page, self.server.page_cap = False, None, None
                for key, value in flags.items():
                    setattr(self.server, key, value)
                self.server.requests.clear()
                try:
                    self.assert_safe("onec_invalid_pagination", self.client().fetch_snapshot)
                finally:
                    self.server.duplicate, self.server.reverse_page, self.server.page_cap = False, None, None
        self.server.rows["Catalog_ЭтапыПродаж"] = many_stages(600)
        with patch("machine_bridge.onec.MAX_PAGES", 2):
            self.assert_safe("onec_page_limit", lambda: self.client().fetch_snapshot())

    def test_keyset_pagination_filters_by_last_key(self):
        self.server.rows.update({"Catalog_ЭтапыПродаж": many_stages(300)})
        settings = dict(self.settings, pagination="keyset")
        snapshot = self.client(settings).fetch_snapshot()
        self.assertEqual(len(snapshot["stages"]), 300)
        stages = [query for path, query, _ in self.server.requests if path == PREFIX + "/Catalog_ЭтапыПродаж"]
        ordered = sorted(row["Ref_Key"] for row in many_stages(300))
        self.assertEqual([query.get("$filter") for query in stages],
                         [None] + ["Ref_Key gt guid'" + key + "'" for key in (ordered[249], ordered[299])])
        self.assertTrue(all("$skip" not in query for query in stages))

    def test_deep_collection_needs_keyset_under_platform_skip_limit(self):
        self.server.rows.update({"Catalog_ЭтапыПродаж": many_stages(1),
                                 "Document_Интерес": [deal(n, P1, S1_OPEN, "2026-11-01T10:00:00",
                                                            "2026-11-01T10:00:00", EMPTY_DATE, "1")
                                                      for n in range(1, 1301)]})
        self.assert_safe("onec_http_error", self.client().fetch_snapshot)
        self.assertIn("1250", [query.get("$skip") for _, query, _ in self.server.requests])
        settings = dict(self.settings, pagination="keyset")
        self.assertEqual(len(self.client(settings).fetch_snapshot()["deals"]), 1300)

    def test_redirects_auth_and_server_errors_are_safe_and_never_read(self):
        self.server.mode = "redirect"
        self.assert_safe("onec_redirect_rejected", self.client().fetch_snapshot)
        self.assertEqual(len(self.server.requests), 1)
        self.server.mode = None
        self.server.requests.clear()
        self.server.authorization = "Bearer someone-else"
        self.assert_safe("onec_authorization_failed", self.client().fetch_snapshot)
        self.server.authorization = "Basic " + base64.b64encode(("bridge:" + PASSWORD).encode()).decode()
        self.server.fail = 3
        with patch("machine_bridge.onec.time.sleep"):
            self.assert_safe("onec_temporarily_unavailable", self.client().fetch_snapshot)
        self.assertEqual(len(self.server.requests), 4)
        self.server.requests.clear()
        self.server.model.pop("Catalog_Валюты")
        self.assert_safe("onec_metadata_mismatch", self.client().fetch_snapshot)
        self.assertEqual([path for path, _, _ in self.server.requests], [PREFIX + "/$metadata"])

    def test_transient_failure_recovers_within_retry_bound(self):
        self.server.fail = 1
        with patch("machine_bridge.onec.time.sleep"):
            snapshot = self.client().fetch_snapshot()
        self.assertEqual(len(snapshot["deals"]), 6)
        self.assertGreaterEqual(len(self.server.requests), 9)

    def test_size_json_and_total_limits(self):
        huge = self.client(transport=QueueTransport([(200, {}, b"x" * (MAX_BODY + 1))]))
        self.assert_safe("onec_response_too_large", huge.fetch_snapshot)
        transport = QueueTransport([(200, {}, metadata_xml(crm_model()).encode()),
                                    (200, {}, b'{"value": NaN}')])
        self.assert_safe("onec_invalid_response", self.client(transport=transport).fetch_snapshot)
        with patch("machine_bridge.onec.MAX_TOTAL_BODY", 100):
            self.assert_safe("onec_snapshot_too_large", self.client().fetch_snapshot)
        with patch("machine_bridge.onec.MAX_BODY", 100):
            self.assert_safe("onec_response_too_large",
                             self.client(transport=QueueTransport([(200, {}, b"x" * 101)])).fetch_snapshot)
        self.assert_safe("onec_network_error", self.client(transport=QueueTransport([TimeoutError(SECRET)])).fetch_snapshot)

    def test_doctype_and_malformed_metadata_rejected(self):
        for payload, code in [(b'<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x "y">]><a/>', "onec_invalid_response"),
                              (metadata_xml(crm_model()).encode()[:200], "onec_invalid_response"),
                              (b"<html>" + SECRET.encode() + b"</html>", "onec_metadata_mismatch")]:
            with self.subTest(payload=payload[:24]):
                transport = QueueTransport([(200, {}, payload)])
                self.assert_safe(code, self.client(transport=transport).fetch_snapshot)

    def test_empty_reference_empty_date_and_uppercase_guids(self):
        snapshot = self.client().fetch_snapshot()
        data = validated_data(snapshot, self.load())
        self.assertEqual([row[5] for row in data["deals"]], [None, 1795188600, 1795932000, None, None, 1795590000])
        self.server.rows["Document_Интерес"][4]["Валюта_Key"] = EMPTY_REF
        data = self.client().fetch_snapshot()
        self.assert_safe("onec_currency_mismatch", lambda: validated_data(data, self.load()))
        self.assertEqual(unmapped_markers(data, self.load()), [])
        self.server.rows["Document_Интерес"][4]["Валюта_Key"] = CUR_RUB.upper()
        for row in self.server.rows["Document_Интерес"]:
            row["Ref_Key"] = row["Ref_Key"].upper()
        snapshot = self.client().fetch_snapshot()
        self.assertEqual([row["id"] for row in snapshot["deals"]], [D(n) for n in (1, 2, 3, 4, 5, 6)])
        self.assertEqual(snapshot["deals"][4]["currency"], CUR_RUB)

    def test_outcome_map_must_classify_every_marker(self):
        self.server.rows["Catalog_ЭтапыПродаж"][2]["ТипЭтапа"] = UNKNOWN
        snapshot = self.client().fetch_snapshot()
        settings = self.load()
        self.assert_safe("onec_outcome_unmapped", lambda: validated_data(snapshot, settings))
        self.assertEqual(unmapped_markers(snapshot, settings), [UNKNOWN])
        settings = {**self.settings, "outcomes": {"won": [WON], "lost": [LOST, UNKNOWN], "open": [OPEN]}}
        self.assertEqual(validated_data(snapshot, self.load(settings))["stages"][2][3], "lost")

    def test_dates_money_currency_and_references_are_strict(self):
        base = self.client().fetch_snapshot()
        settings = self.load()
        stage_index = next(i for i, row in enumerate(base["stages"]) if row["id"] == S1_LOST)

        def mutate(index, **changes):
            snapshot = copy.deepcopy(base)
            snapshot["deals"][index].update(changes)
            return snapshot

        cases = [
            (0, {"closed": "2026-10-31T23:00:00"}, "onec_invalid_dates"),
            (0, {"updated": "2026-11-01T09:59:59"}, "onec_snapshot_invalid"),
            (0, {"created": EMPTY_DATE}, "onec_invalid_dates"),
            (0, {"created": "2026-11-01T10:00:00.5"}, "onec_invalid_dates"),
            (0, {"created": "2010-10-31T02:30:00"}, "onec_invalid_dates"),
            (0, {"created": "1999-12-31T23:59:59"}, "onec_invalid_dates"),
            (0, {"created": "2026-11-01 10:00:00"}, "onec_invalid_dates"),
            (0, {"amount": "1250.505"}, "onec_invalid_money"),
            (0, {"amount": "-1"}, "onec_invalid_money"),
            (0, {"amount": None}, "onec_invalid_money"),
            (0, {"amount": True}, "onec_invalid_money"),
            (1, {"pipeline": EMPTY_REF}, "onec_broken_reference"),
            (1, {"stage": S2_WON}, "onec_broken_reference"),
            (1, {"stage": "11111111-1111-4111-8111-000000000000"}, "onec_broken_reference"),
            (0, {"currency": EMPTY_REF}, "onec_currency_mismatch"),
            (0, {"currency": CUR_USD}, "onec_broken_reference"),
        ]
        for index, changes, code in cases:
            with self.subTest(code=code, changes=changes):
                self.assert_safe(code, lambda snapshot=mutate(index, **changes): validated_data(snapshot, settings))
        with_updated = copy.deepcopy(PRESETS["1c_crm_31"])
        with_updated["name"] = "crm_with_updated"
        with_updated["deals"]["updated"] = "ДатаИзменения"
        upd_settings = self.load(dict(self.settings, profile=with_updated))
        upd_snap = self.client(dict(self.settings, profile=with_updated)).fetch_snapshot()
        upd_snap["deals"][0]["updated"] = "2026-11-01T09:59:59"
        self.assert_safe("onec_invalid_dates", lambda: validated_data(upd_snap, upd_settings))
        dangling = copy.deepcopy(base)
        dangling["stages"][stage_index]["pipeline"] = P3
        self.assert_safe("onec_broken_reference", lambda: validated_data(dangling, settings))
        empty = dict(base, pipelines=[])
        self.assert_safe("onec_empty_source", lambda: validated_data(empty, settings))
        for broken in [None, [], dict(base, complete=False), dict(base, source="amocrm"), dict(base, ib_pin="x"),
                       dict(base, profile="1c_ut_11"), dict(base, deals=[{"id": D(1)}])]:
            self.assert_safe("onec_snapshot_invalid", lambda broken=broken: validated_data(broken, settings))

    def test_currency_code_mismatch_and_single_reference_rule(self):
        self.server.rows["Catalog_Валюты"].append({"Ref_Key": CUR_USD, "DeletionMark": False, "Code": "840"})
        extra = deal(11, P2, S2_WON, "2026-11-12T10:00:00", "2026-11-12T10:00:00", EMPTY_DATE, "3")
        self.server.rows["Document_Интерес"].append(dict(extra, Валюта_Key=CUR_USD))
        snapshot = self.client().fetch_snapshot()
        self.assert_safe("onec_currency_mismatch", lambda: validated_data(snapshot, self.load()))
        profile = copy.deepcopy(PRESETS["1c_crm_31"])
        profile["currencies"] = None
        self.assert_safe("onec_currency_mismatch", lambda: validated_data(snapshot, self.load(dict(self.settings, profile=profile))))
        self.server.rows["Document_Интерес"].pop()
        snapshot = self.client().fetch_snapshot()
        self.assertEqual(validated_data(snapshot, self.load(dict(self.settings, profile=profile)))["currency"], "RUB")

    def test_binding_pins_base_profile_currency_and_timezone(self):
        self.bind()
        self.bind()
        other = dict(self.settings, base_url="https://crm.example.invalid/other/odata/standard.odata")
        foreign = dict(self.credentials, base_url=other["base_url"])
        self.assert_safe("onec_binding_mismatch", lambda: self.bind(settings=other, credentials=foreign))
        self.assert_safe("onec_binding_mismatch", lambda: self.bind(settings=other, credentials=foreign, update=True))
        for change in [{"currency": "USD"}, {"source_timezone": "Asia/Yekaterinburg"},
                       {"outcomes": {"won": [LOST], "lost": [WON], "open": [OPEN]}}]:
            with self.subTest(change=change):
                self.assert_safe("onec_binding_mismatch", lambda change=change: self.bind(settings={**self.settings, **change}))
        rotated = dict(self.credentials, auth={"type": "basic", "username": "bridge", "password": "New-Pass-456"})
        self.assertEqual(self.bind(credentials=rotated)["bound"], True)
        updated = dict(self.settings, pagination="keyset", outcomes={"won": [WON], "lost": [LOST], "open": [OPEN, UNKNOWN]})
        self.assertEqual(self.bind(settings=updated, update=True)["bound"], True)
        self.sync()
        self.assertEqual(self.rows("SELECT COUNT(*) FROM deals"), [(6,)])
        private = self.root / "private" / "onec"
        self.assertEqual(sorted(path.name for path in private.iterdir()),
                         [".publish.lock", ".runtime.lock", "identity.key", CREDENTIALS_FILE, BINDING_FILE])

    def test_binding_refuses_tenants_in_use_and_unbound_sync(self):
        self.assert_safe("onec_not_bound", self.sync)
        self.assertFalse((self.root / "analytics").exists())
        self.assertEqual(self.server.requests, [])
        from machine_bridge.core import ingest_snapshot
        ingest_snapshot(self.root, "demo", synthetic_snapshot())
        self.assert_safe("onec_tenant_in_use", lambda: bind_onec(self.root, "demo", self.settings, self.credentials, loopback_http=True))
        self.assert_safe("onec_settings_invalid", lambda: bind_onec(self.root, "onec", self.settings, self.credentials, update="yes", loopback_http=True))
        # Bitrix24 private files block 1C binding; runtime.json is allowed only when mode == "onec".
        b24_priv = private_directory(self.root, "b24busy")
        write_private_json(b24_priv / "b24.json", {"portal": "x"})
        self.assert_safe("onec_tenant_in_use", lambda: bind_onec(self.root, "b24busy", self.settings, self.credentials, loopback_http=True))
        b24_mode = private_directory(self.root, "b24mode")
        write_private_json(b24_mode / "runtime.json", {"schema_version": 1, "tenant": "b24mode", "mode": "bitrix24", "interval_seconds": 900})
        self.assert_safe("onec_tenant_in_use", lambda: bind_onec(self.root, "b24mode", self.settings, self.credentials, loopback_http=True))
        onec_mode = private_directory(self.root, "onecmode")
        write_private_json(onec_mode / "runtime.json", {"schema_version": 1, "tenant": "onecmode", "mode": "onec", "interval_seconds": 900})
        self.assertEqual(bind_onec(self.root, "onecmode", self.settings, self.credentials, loopback_http=True)["bound"], True)
        # Even after onec.json exists, planted foreign markers block re-binding and updates.
        for foreign in ("worker.json", "tokens.json", "manual.json", "claim-pending.json",
                        "b24.json", "b24-auth.json", "b24-tokens.json"):
            marker = onec_mode / foreign
            write_private_json(marker, {"planted": True})
            try:
                self.assert_safe("onec_tenant_in_use",
                                 lambda: bind_onec(self.root, "onecmode", self.settings, self.credentials, loopback_http=True))
                self.assert_safe("onec_tenant_in_use",
                                 lambda: bind_onec(self.root, "onecmode", self.settings, self.credentials,
                                                   update=True, loopback_http=True))
            finally:
                marker.unlink()
        write_private_json(onec_mode / "runtime.json",
                           {"schema_version": 1, "tenant": "onecmode", "mode": "bitrix24", "interval_seconds": 900})
        self.assert_safe("onec_tenant_in_use",
                         lambda: bind_onec(self.root, "onecmode", self.settings, self.credentials,
                                           update=True, loopback_http=True))
        # settings_document returns canonical normalized onec.json dict.
        loaded = self.load()
        self.assertEqual(settings_document(loaded), {
            "version": 1,
            "base_url": loaded.base_url,
            "profile": "1c_crm_31",
            "currency": "RUB",
            "source_timezone": "Europe/Moscow",
            "outcomes": {"lost": [LOST], "open": [OPEN], "won": [WON]},
            "pagination": "skip",
        })
        self.assert_safe("onec_settings_invalid", lambda: settings_document({"not": "settings"}))

    def test_private_files_are_bounded_0600_and_not_symlinked(self):
        self.bind()
        auth = self.root / "private" / "onec" / CREDENTIALS_FILE
        for symlink in [False, True]:
            if symlink:
                auth.unlink()
                target = Path(self.temp.name) / "loose.json"
                target.write_text(json.dumps(self.credentials))
                target.chmod(0o600)
                auth.symlink_to(target)
            else:
                auth.chmod(0o644)
            self.server.requests.clear()
            with self.assertRaises(BridgeError) as caught:
                self.sync()
            self.assertEqual(caught.exception.code, "private_file_invalid")
            self.assertEqual(self.server.requests, [])
            if not symlink:
                auth.chmod(0o600)

    def test_failed_sync_preserves_previous_database_and_timestamp(self):
        self.bind()
        self.sync()
        before = (analytics_path(self.root, "onec").read_bytes(), Analyst(analytics_path(self.root, "onec")).info())
        self.server.fail = 3
        with patch("machine_bridge.onec.time.sleep"):
            self.assert_safe("onec_temporarily_unavailable", self.sync)
        self.assertEqual((analytics_path(self.root, "onec").read_bytes(),
                          Analyst(analytics_path(self.root, "onec")).info()), before)
        self.server.fail = 0
        stages = self.server.rows["Catalog_ЭтапыПродаж"]
        self.server.rows["Catalog_ЭтапыПродаж"] = many_stages(300)
        self.server.page_cap = 100
        self.assert_safe("onec_invalid_pagination", self.sync)
        self.server.page_cap = None
        self.server.rows["Catalog_ЭтапыПродаж"] = stages
        self.server.rows["Document_Интерес"][0]["Сумма"] = "num:1.001"
        self.assert_safe("onec_invalid_money", self.sync)
        self.assertEqual(Analyst(analytics_path(self.root, "onec")).info(), before[1])
        self.assertEqual(sorted(path.name for path in (self.root / "analytics").iterdir()), ["onec.sqlite3"])

    def test_swapped_base_is_rejected_before_any_row_is_read(self):
        self.bind()
        self.sync()
        before = analytics_path(self.root, "onec").read_bytes()
        self.server.requests.clear()
        self.server.model, self.server.rows = ut_model(), ut_rows()
        self.assert_safe("onec_metadata_mismatch", self.sync)
        self.assertEqual(analytics_path(self.root, "onec").read_bytes(), before)
        self.assertEqual([path for path, _, _ in self.server.requests], [PREFIX + "/$metadata"])
        self.server.model = {"Catalog_Сделки": {"Ref_Key", "Сумма"}}
        self.assert_safe("onec_metadata_mismatch", self.sync)

    def test_no_source_data_in_published_state(self):
        self.bind()
        self.sync()
        published = analytics_path(self.root, "onec").read_bytes()
        for raw in [SECRET.encode(), PASSWORD.encode(), D(1).encode(), P1.encode(), S1_OPEN.encode(),
                    CUR_RUB.encode(), WON.encode(), self.server.base.encode(), b"onec.1c_crm_31", "Иванов".encode()]:
            self.assertNotIn(raw, published)
            self.assertNotIn(raw.upper(), published.upper())
        self.assertIn(b"onec", published)
        for path in self.root.rglob("*"):
            if path.is_file():
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                if path.parent.name == "analytics":
                    self.assertNotIn(PASSWORD.encode(), path.read_bytes())
        stored = json.loads((self.root / "private" / "onec" / BINDING_FILE).read_text())
        self.assertEqual(stored["profile"], "1c_crm_31")

    def test_source_domains_differ_from_amo_and_survive_republication_and_share(self):
        secret = bytes(range(32))
        self.bind()
        key = private_directory(self.root, "onec") / "identity.key"
        key.write_bytes(secret)
        self.sync()
        pin = self.load().ib_pin
        expected = pseudonym_key(secret, "onec", "onec", pin, "p", P1)
        keys = self.rows("SELECT pipeline_key FROM pipelines")
        self.assertIn((expected,), keys)
        for other_source in ("amocrm", "manual", "bitrix24"):
            self.assertNotIn((pseudonym_key(secret, other_source, "onec", pin, "p", P1),), keys)
        meta = verify_analytics(analytics_path(self.root, "onec"))
        self.assertEqual((meta["source"], meta["deal_count"]), ("onec", 6))
        share_dir = Path(self.temp.name) / "shared"
        shared = publish_share(self.root, "onec", share_dir)
        self.assertEqual((shared["status"], shared["source"], shared["deal_count"]), ("published", "onec", 6))

    def test_vat_normalizer_and_onec_payments_for_money_spine(self):
        self.assertEqual(set(PAYMENT_PRESETS), {"1c_bp_30", "1c_unf_30", "1c_ut_11"})
        for rate in (None, "", "БезНДС", "НеОблагается", "НДС0", "0%"):
            self.assertEqual(normalize_vat_mode(rate), "none")
            self.assertEqual(normalize_vat_mode(rate, includes_vat=False), "none")
        for rate in ("НДС5_105", "НДС7_107", "НДС10_110", "НДС18_118", "НДС20_120"):
            self.assertEqual(normalize_vat_mode(rate), "incl")
            self.assertEqual(normalize_vat_mode(rate, includes_vat=False), "incl")
        for rate in ("НДС5", "НДС7", "НДС10", "НДС18", "НДС20"):
            self.assertEqual(normalize_vat_mode(rate), "incl")
            self.assertEqual(normalize_vat_mode(rate, includes_vat=True), "incl")
            self.assertEqual(normalize_vat_mode(rate, includes_vat=False), "excl")
        for bad in ("unknown", "НДС99", 20, True):
            with self.assertRaisesRegex(BridgeError, "^onec_invalid_vat$"):
                normalize_vat_mode(bad)

        raw_docs = [
            # Partial payment 30% + 70% on invoice СЧ-00042 (USN 5% included)
            {"Ref_Key": PAY(1), "DeletionMark": False, "Posted": True, "Date": "2026-11-10T12:00:00",
             "СуммаДокумента": Decimal("30000.00"), "СтавкаНДС": "НДС5_105",
             "ВидОперации": "ОплатаОтПокупателя", "НомерСчета": "СЧ-00042",
             "НазначениеПлатежа": SECRET},
            {"Ref_Key": PAY(2), "DeletionMark": False, "Posted": True, "Date": "2026-11-15T14:30:00",
             "СуммаДокумента": "70000.00", "СтавкаНДС": "НДС5",
             "ВидОперации": "ПоступлениеОплатыОтКлиента", "НомерСчета": "СЧ-00042",
             "КонтрагентИНН": "7700000000"},
            # Partial refund on the same invoice
            {"Ref_Key": PAY(3), "DeletionMark": False, "Posted": True, "Date": "2026-11-18T10:00:00",
             "СуммаДокумента": 5000, "СтавкаНДС": "НДС5_105",
             "ВидОперации": "ВозвратПокупателю", "НомерСчета": "СЧ-00042"},
            # Unlinked advance without deal link -> excluded["unlinked"]
            {"Ref_Key": PAY(4), "DeletionMark": False, "Posted": True, "Date": "2026-11-19T10:00:00",
             "СуммаДокумента": "12000.00", "СтавкаНДС": "БезНДС",
             "ВидОперации": "ОплатаОтПокупателя", "НомерСчета": "АВАНС-БЕЗ-СДЕЛКИ"},
            # Non-customer tax / internal transfer -> excluded["non_customer_operation"]
            {"Ref_Key": PAY(5), "DeletionMark": False, "Posted": True, "Date": "2026-11-20T10:00:00",
             "СуммаДокумента": "99000.00", "ВидОперации": "УплатаНалога"},
            {"Ref_Key": PAY(6), "DeletionMark": False, "Posted": True, "Date": "2026-11-20T11:00:00",
             "СуммаДокумента": "50000.00", "ВидОперации": "ПереводНаДругойСчет"},
            # Unposted and deletion-marked -> excluded
            {"Ref_Key": PAY(7), "DeletionMark": True, "Posted": True, "Date": "2026-11-20T12:00:00",
             "СуммаДокумента": "100.00", "ВидОперации": "ОплатаОтПокупателя", "НомерСчета": "СЧ-00042"},
            {"Ref_Key": PAY(8), "DeletionMark": False, "Posted": False, "Date": "2026-11-20T13:00:00",
             "СуммаДокумента": "100.00", "ВидОперации": "ОплатаОтПокупателя", "НомерСчета": "СЧ-00042"},
        ]
        normalized = normalize_onec_payments(
            raw_docs,
            deal_links={"СЧ-00042": 90501},
            currency="RUB",
            source_timezone="Europe/Moscow",
            snapshot_at="2026-12-01T00:00:00Z",
            target_source="amocrm",
            target_binding=123456,
        )
        self.assertEqual(normalized["excluded"], {
            "deletion_marked": 1, "unposted": 1, "non_customer_operation": 2, "unlinked": 1,
        })
        pkg = normalized["package"]
        self.assertEqual((pkg["source"], pkg["account_id"], len(pkg["payments"])), ("amocrm", 123456, 3))
        self.assertEqual(
            [(item["deal"], item["kind"], item["amount"], item["vat_mode"]) for item in pkg["payments"]],
            [(90501, "payment", "30000.00", "incl"),
             (90501, "payment", "70000.00", "incl"),
             (90501, "refund", "5000.00", "incl")],
        )
        serialized = json.dumps(normalized, ensure_ascii=False)
        for leaked in ("СЧ-00042", "АВАНС-БЕЗ-СДЕЛКИ", "7700000000", SECRET, "Иванов"):
            self.assertNotIn(leaked, serialized)

    def test_normalize_onec_payments_multifield_links_and_currency_guids(self):
        unmapped_invoice_guid = "99999999-0000-4000-8000-000000000001"
        mapped_order_guid = "88888888-0000-4000-8000-000000000002"
        other_order_guid = "77777777-0000-4000-8000-000000000003"
        # 1) СчетНаОплатуПокупателю_Key present but unmapped + НомерСчета mapped -> succeeds!
        res = normalize_onec_payments(
            [
                {"Ref_Key": PAY(101), "DeletionMark": False, "Posted": True, "Date": "2026-11-10T12:00:00",
                 "СуммаДокумента": "15000.00", "СтавкаНДС": "НДС20_120", "ВидОперации": "ОплатаОтПокупателя",
                 "СчетНаОплатуПокупателю_Key": unmapped_invoice_guid, "НомерСчета": "СЧ-00099",
                 "ВалютаДокумента_Key": CUR_RUB},
                # Two fields pointing to the SAME deal also succeed.
                {"Ref_Key": PAY(102), "DeletionMark": False, "Posted": True, "Date": "2026-11-11T12:00:00",
                 "СуммаДокумента": "5000.00", "СтавкаНДС": "НДС20_120", "ВидОперации": "ОплатаОтПокупателя",
                 "ЗаказКлиента_Key": mapped_order_guid, "НомерСчета": "СЧ-00099",
                 "Валюта_Key": CUR_RUB},
            ],
            deal_links={"СЧ-00099": 90501, mapped_order_guid: 90501},
            currency="RUB",
            source_timezone="Europe/Moscow",
            snapshot_at="2026-12-01T00:00:00Z",
            target_source="amocrm",
            target_binding=123456,
            currencies={CUR_RUB: "643", CUR_USD: "840"},
        )
        self.assertEqual(res["excluded"]["unlinked"], 0)
        self.assertEqual(len(res["package"]["payments"]), 2)
        self.assertEqual([p["deal"] for p in res["package"]["payments"]], [90501, 90501])

        # 2) Two link fields pointing to TWO DIFFERENT deals -> rejected with onec_ambiguous_payment_link.
        self.assert_safe(
            "onec_ambiguous_payment_link",
            lambda: normalize_onec_payments(
                [{"Ref_Key": PAY(103), "DeletionMark": False, "Posted": True, "Date": "2026-11-11T12:00:00",
                  "СуммаДокумента": "5000.00", "СтавкаНДС": "БезНДС", "ВидОперации": "ОплатаОтПокупателя",
                  "ЗаказКлиента_Key": other_order_guid, "НомерСчета": "СЧ-00099"}],
                deal_links={"СЧ-00099": 90501, other_order_guid: 90502},
                currency="RUB",
                source_timezone="Europe/Moscow",
                snapshot_at="2026-12-01T00:00:00Z",
                target_source="amocrm",
                target_binding=123456,
            ),
        )

        # 3) Foreign ВалютаДокумента_Key -> rejected with onec_currency_mismatch; missing GUID -> onec_broken_reference.
        self.assert_safe(
            "onec_currency_mismatch",
            lambda: normalize_onec_payments(
                [{"Ref_Key": PAY(104), "DeletionMark": False, "Posted": True, "Date": "2026-11-11T12:00:00",
                  "СуммаДокумента": "500.00", "СтавкаНДС": "БезНДС", "ВидОперации": "ОплатаОтПокупателя",
                  "НомерСчета": "СЧ-00099", "ВалютаДокумента_Key": CUR_USD}],
                deal_links={"СЧ-00099": 90501},
                currency="RUB",
                source_timezone="Europe/Moscow",
                snapshot_at="2026-12-01T00:00:00Z",
                target_source="amocrm",
                target_binding=123456,
                currencies={CUR_RUB: "643", CUR_USD: "840"},
            ),
        )
        self.assert_safe(
            "onec_broken_reference",
            lambda: normalize_onec_payments(
                [{"Ref_Key": PAY(105), "DeletionMark": False, "Posted": True, "Date": "2026-11-11T12:00:00",
                  "СуммаДокумента": "500.00", "СтавкаНДС": "БезНДС", "ВидОперации": "ОплатаОтПокупателя",
                  "НомерСчета": "СЧ-00099", "ВалютаДокумента_Key": CUR_USD}],
                deal_links={"СЧ-00099": 90501},
                currency="RUB",
                source_timezone="Europe/Moscow",
                snapshot_at="2026-12-01T00:00:00Z",
                target_source="amocrm",
                target_binding=123456,
                currencies={CUR_RUB: "643"},
            ),
        )
        # Without currencies map, multiple distinct non-empty currency GUIDs across documents fail with onec_currency_mismatch.
        self.assert_safe(
            "onec_currency_mismatch",
            lambda: normalize_onec_payments(
                [
                    {"Ref_Key": PAY(106), "DeletionMark": False, "Posted": True, "Date": "2026-11-11T12:00:00",
                     "СуммаДокумента": "500.00", "СтавкаНДС": "БезНДС", "ВидОперации": "ОплатаОтПокупателя",
                     "НомерСчета": "СЧ-00099", "ВалютаДокумента_Key": CUR_RUB},
                    {"Ref_Key": PAY(107), "DeletionMark": False, "Posted": True, "Date": "2026-11-11T13:00:00",
                     "СуммаДокумента": "500.00", "СтавкаНДС": "БезНДС", "ВидОперации": "ОплатаОтПокупателя",
                     "НомерСчета": "СЧ-00099", "ВалютаДокумента_Key": CUR_USD},
                ],
                deal_links={"СЧ-00099": 90501},
                currency="RUB",
                source_timezone="Europe/Moscow",
                snapshot_at="2026-12-01T00:00:00Z",
                target_source="amocrm",
                target_binding=123456,
            ),
        )

    def test_bridge_error_never_chains_context_or_cause_with_canary_payloads(self):
        meta_bytes = metadata_xml(crm_model()).encode("utf-8")
        canary_url = "https://canary-1c.secret.invalid/odata/standard.odata?secret=" + SECRET

        # 1) Malformed JSON containing canary PII
        with self.assertRaises(BridgeError) as ctx:
            t_json = QueueTransport([(200, {}, meta_bytes),
                                     (200, {}, b'{"value": [{"Name": "' + SECRET.encode("utf-8") + b'"')])
            self.client(transport=t_json).fetch_snapshot()
        self.assertEqual(ctx.exception.code, "onec_invalid_response")
        self.assertIsNone(ctx.exception.__context__)
        self.assertIsNone(ctx.exception.__cause__)

        # 2) Invalid UTF-8 bytes containing canary PII
        with self.assertRaises(BridgeError) as ctx:
            t_utf8 = QueueTransport([(200, {}, meta_bytes),
                                     (200, {}, b"\xff\xfe" + SECRET.encode("utf-8"))])
            self.client(transport=t_utf8).fetch_snapshot()
        self.assertEqual(ctx.exception.code, "onec_invalid_response")
        self.assertIsNone(ctx.exception.__context__)
        self.assertIsNone(ctx.exception.__cause__)

        # 3) Malformed XML $metadata containing canary PII
        with self.assertRaises(BridgeError) as ctx:
            t_xml = QueueTransport([(200, {}, b"<edmx:Edmx>" + SECRET.encode("utf-8"))])
            self.client(transport=t_xml).fetch_snapshot()
        self.assertEqual(ctx.exception.code, "onec_invalid_response")
        self.assertIsNone(ctx.exception.__context__)
        self.assertIsNone(ctx.exception.__cause__)

        # 4) Network transport exception containing canary URL
        with patch("machine_bridge.onec.time.sleep"), self.assertRaises(BridgeError) as ctx:
            t_net = QueueTransport([URLError(canary_url)] * 4)
            self.client(transport=t_net).fetch_snapshot()
        self.assertEqual(ctx.exception.code, "onec_network_error")
        self.assertIsNone(ctx.exception.__context__)
        self.assertIsNone(ctx.exception.__cause__)

        # 5) Invalid base_url and invalid dates
        with self.assertRaises(BridgeError) as ctx:
            load_settings({**self.settings, "base_url": "https://host.invalid:99999/crm/odata/standard.odata"})
        self.assertEqual(ctx.exception.code, "onec_invalid_base_url")
        self.assertIsNone(ctx.exception.__context__)
        self.assertIsNone(ctx.exception.__cause__)

        snap = self.client().fetch_snapshot()
        snap["deals"][0]["created"] = "2026-02-30T10:00:00"
        with self.assertRaises(BridgeError) as ctx:
            validated_data(snap, self.load())
        self.assertEqual(ctx.exception.code, "onec_invalid_dates")
        self.assertIsNone(ctx.exception.__context__)
        self.assertIsNone(ctx.exception.__cause__)

        with self.assertRaises(BridgeError) as ctx:
            normalize_onec_payments([], deal_links={}, currency="RUB", source_timezone="Europe/Moscow",
                                    snapshot_at="2026-02-30T00:00:00Z", target_source="amocrm", target_binding=1)
        self.assertEqual(ctx.exception.code, "onec_invalid_dates")
        self.assertIsNone(ctx.exception.__context__)
        self.assertIsNone(ctx.exception.__cause__)

        # 6) Unreadable/corrupt private file via sync_onec
        self.bind()
        (self.root / "private/onec" / CREDENTIALS_FILE).write_bytes(b"{bad json " + SECRET.encode("utf-8"))
        with self.assertRaises(BridgeError) as ctx:
            self.sync()
        self.assertEqual(ctx.exception.code, "private_file_invalid")
        self.assertIsNone(ctx.exception.__context__)
        self.assertIsNone(ctx.exception.__cause__)


@unittest.skipUnless(HAS_MCP, "Install the optional MCP dependency")
class OneCMCPTests(unittest.IsolatedAsyncioTestCase):
    async def test_mcp_tools_answer_over_onec_database(self):
        with tempfile.TemporaryDirectory() as temp:
            server = FakeOneC()
            try:
                root, tenant = Path(temp) / "state", "onec"
                settings = {"version": 1, "base_url": server.base, "profile": "1c_crm_31", "currency": "RUB",
                            "source_timezone": "Europe/Moscow", "pagination": "skip",
                            "outcomes": {"won": [WON], "lost": [LOST], "open": [OPEN]}}
                credentials = {"version": 1, "base_url": server.base, "auth": {
                    "type": "basic", "username": "bridge", "password": PASSWORD}}
                bind_onec(root, tenant, settings, credentials, loopback_http=True)
                sync_onec(root, tenant, loopback_http=True)
                async with Client(build_server(analytics_path(root, tenant)), read_timeout_seconds=10) as client:
                    tools = await client.list_tools()
                    self.assertEqual({tool.name for tool in tools.tools}, {"bridge_schema", "bridge_query"})
                    schema = await client.call_tool("bridge_schema", {})
                    self.assertFalse(schema.is_error)
                    self.assertEqual(schema.structured_content["snapshot"]["source"], "onec")
                    encoded = json.dumps(schema.structured_content)
                    for secret in (SECRET, PASSWORD, D(1), P1):
                        self.assertNotIn(secret, encoded)
                    answer = await client.call_tool("bridge_query", {"sql": "SELECT s.outcome, COUNT(*) FROM deals d JOIN stages s ON s.stage_key=d.stage_key GROUP BY s.outcome ORDER BY s.outcome"})
                    self.assertEqual(answer.structured_content["rows"], [["lost", 1], ["open", 3], ["won", 2]])
                    self.assertEqual(answer.structured_content["snapshot"]["source"], "onec")
                    denied = await client.call_tool("bridge_query", {"sql": "DELETE FROM deals"})
                    self.assertTrue(denied.is_error)
                    tenant_choice = await client.call_tool("bridge_query", {"sql": "SELECT COUNT(*) FROM deals", "tenant": "demo"})
                    self.assertEqual(tenant_choice.structured_content["rows"], [[6]])
            finally:
                server.stop()


if __name__ == "__main__":
    unittest.main()
