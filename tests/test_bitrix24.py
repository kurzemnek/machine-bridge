from contextlib import closing
import copy
from datetime import datetime
from decimal import Decimal
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.error import URLError
from urllib.parse import parse_qs, urlsplit

from machine_bridge.analyst import Analyst
from machine_bridge.bitrix24 import (
    BINDING_FILE, CREDENTIALS_FILE, DEAL_FIELDS, KEYSET_PAGE_SIZE, MAX_BODY,
    OAUTH_ENDPOINT, SOURCE, STAGE_HISTORY_FIELDS, BitrixClient,
    BitrixWebhookClient, WebhookBitrixClient, _NoRedirect, _budget_minor,
    _stdlib_transport, bind_bitrix24, exchange_code, fetch_stage_history,
    load_b24_settings, portal_scope, publish_snapshot, save_tokens,
    sync_bitrix24,
)
from machine_bridge.core import analytics_path, private_directory, pseudonym_key
from machine_bridge.demo import QUESTIONS
from machine_bridge.errors import BridgeError
from machine_bridge.private_files import write_private_json
from machine_bridge.runtime import _lock as runtime_lock
from machine_bridge.share import publish_share, verify_analytics

try:
    from mcp import Client, StdioServerParameters
    from machine_bridge.mcp_server import build_server
    HAS_MCP = True
except ImportError:
    HAS_MCP = False

HOST = "b24-example.bitrix24.ru"
PORTAL = "https://" + HOST + "/"
ORIGIN = "https://" + HOST
CALLBACK = "https://bridge.example/callback"
MEMBER = "da45a3b0b1c7e6f8a1b2c3d4e5f60718"
OTHER_MEMBER = "8f2a1c9d3e5b7a4f6c8d0e1a2b3c4d5e"
PIN = {"member_id": MEMBER, "domain": HOST}
SECRET = "SYNTHETIC_SECRET_PERSON_TOKEN"
CLIENT_SECRET = "synthetic-client-secret"
WEBHOOK_SECRET = "whSecretCode_99887766"
WEBHOOK_URL = f"{ORIGIN}/rest/7/{WEBHOOK_SECRET}/"
STAGES = {
    0: [{"ID": "NEW", "NAME": SECRET, "SORT": "10", "SEMANTICS": "P"},
        {"ID": "PREPARATION", "NAME": SECRET, "SORT": "20", "SEMANTICS": "P"},
        {"ID": "3", "NAME": SECRET, "SORT": "30", "SEMANTICS": "F"},
        {"ID": "WON", "NAME": SECRET, "SORT": "40", "SEMANTICS": "S"},
        {"ID": "LOSE", "NAME": SECRET, "SORT": "50", "SEMANTICS": "F"}],
    3: [{"ID": "DTL3_1:NEW", "NAME": SECRET, "SORT": 10, "SEMANTICS": "P"},
        {"ID": "UC_9QH8I1", "NAME": SECRET, "SORT": 20, "SEMANTICS": None},
        {"ID": "DTL3_3:WON", "NAME": SECRET, "SORT": 30, "SEMANTICS": "S"},
        {"ID": "DTL3_5:LOSE", "NAME": SECRET, "SORT": 35},
        {"ID": "DTL3_4:LOSE", "NAME": SECRET, "SORT": 40, "SEMANTICS": "F"}],
}
CATEGORIES = [{"ID": "3", "NAME": SECRET, "SORT": 100, "CREATED_BY": "1"}]
WON = {"ID": "501", "CATEGORY_ID": "0", "STAGE_ID": "WON", "STAGE_SEMANTIC_ID": "S",
       "OPPORTUNITY": "10.00", "CURRENCY_ID": "RUB",
       "DATE_CREATE": "2026-11-03T12:00:00+03:00", "DATE_MODIFY": "2026-11-05T12:00:00+03:00",
       "CLOSEDATE": "2026-11-05T00:00:00+03:00", "CLOSED": "Y"}
WON_CREATED, WON_CLOSED = 1793696400, 1793826000


def deal(identifier, category, stage, semantics, amount, created, modified, close="", closed=None):
    return {"ID": str(identifier), "CATEGORY_ID": str(category), "STAGE_ID": stage,
            "STAGE_SEMANTIC_ID": semantics, "OPPORTUNITY": amount, "CURRENCY_ID": "RUB",
            "DATE_CREATE": created, "DATE_MODIFY": modified, "CLOSEDATE": close,
            "CLOSED": closed, "TITLE": SECRET, "CONTACT_ID": "7", "COMMENTS": SECRET,
            "ASSIGNED_BY_ID": "3", "UF_CRM_1": SECRET}


DEALS = [
    deal(101, 0, "NEW", "P", "1000.10", "2026-11-01T10:00:00+03:00",
         "2026-11-02T10:00:00+03:00", closed="N"),
    deal(102, 0, "PREPARATION", "P", "2500.00", "2026-11-02T10:00:00+03:00",
         "2026-11-03T10:00:00+03:00", "2026-12-31T00:00:00+03:00", "N"),
    deal(103, 0, "3", "F", "500.05", "2026-11-03T10:00:00+03:00",
         "2026-11-04T10:00:00+03:00", "2026-11-04T00:00:00+03:00", "Y"),
    deal(104, 0, "WON", "S", "10000.00", "2026-11-03T12:00:00+03:00",
         "2026-11-05T12:00:00+03:00", "2026-11-05T00:00:00+03:00", "Y"),
    deal(105, 0, "LOSE", "F", "750.50", "2026-11-04T10:00:00+03:00",
         "2026-11-06T10:00:00+03:00", "2026-11-06T00:00:00+03:00", "Y"),
    deal(106, 3, "DTL3_3:WON", "S", "2000.00", "2026-11-05T10:00:00+03:00",
         "2026-11-05T15:00:00+03:00", "2026-11-05T00:00:00+03:00", "Y"),
    deal(107, 3, "UC_9QH8I1", "P", "300.00", "2026-12-01T00:30:00+03:00",
         "2026-12-01T00:30:00+03:00"),
    deal(108, 3, "DTL3_5:LOSE", "F", "0.01", "2026-10-31T23:30:00+03:00",
         "2026-11-01T09:00:00+03:00", "2026-11-01T00:00:00+03:00", "Y"),
    deal(109, 3, "DTL3_4:LOSE", "F", "10.00", "2026-11-30T23:30:00+03:00",
         "2026-12-01T02:00:00+03:00", "2026-12-05T00:00:00+03:00", "Y"),
]
BEFORE = [[[8]], [["lost", 3], ["open", 3], ["won", 2]], [["RUB", 1200000]]]
AFTER = [[[7]], [["lost", 2], ["open", 2], ["won", 3]], [["RUB", 1300010]]]


def response(value, status=200):
    return status, {}, json.dumps(value).encode()


def tokens(**changes):
    return {"access_token": "access-old", "refresh_token": "refresh-old", "expires": 3600,
            "member_id": MEMBER, "domain": HOST, "client_endpoint": ORIGIN + "/rest/", **changes}


def rest(deals=None, stages=None, categories=None, page=2, default="0", total=None):
    deals = copy.deepcopy(DEALS if deals is None else deals)
    cats = CATEGORIES if categories is None else categories
    replies = [response({"result": default}), response({
        "result": copy.deepcopy(cats),
        "total": len(cats) if isinstance(cats, list) else 0})]
    if stages is None:
        cat_ids = [0] + [int(c["ID"]) for c in (cats if isinstance(cats, list) else [])
                         if isinstance(c, dict) and str(c.get("ID", "")).isdigit()]
        stage_items = [STAGES[cid] for cid in sorted(set(cat_ids)) if cid in STAGES]
    else:
        stage_items = list(stages.values()) if isinstance(stages, dict) else [stages]
    for items in stage_items:
        replies.append(response({"result": copy.deepcopy(items)}))
    for index in range(0, max(len(deals), 1), page):
        document = {"result": deals[index:index + page],
                    "total": len(deals) if total is None else total}
        if index + page < len(deals):
            document["next"] = index + page
        replies.append(response(document))
    return replies


def keyset_rest(deals=None, stages=None, categories=None, page_size=KEYSET_PAGE_SIZE, default="0"):
    deals = copy.deepcopy(DEALS if deals is None else deals)
    cats = CATEGORIES if categories is None else categories
    replies = [response({"result": default}), response({
        "result": copy.deepcopy(cats),
        "total": len(cats) if isinstance(cats, list) else 0})]
    if stages is None:
        cat_ids = [0] + [int(c["ID"]) for c in (cats if isinstance(cats, list) else [])
                         if isinstance(c, dict) and str(c.get("ID", "")).isdigit()]
        stage_items = [STAGES[cid] for cid in sorted(set(cat_ids)) if cid in STAGES]
    else:
        stage_items = list(stages.values()) if isinstance(stages, dict) else [stages]
    for items in stage_items:
        replies.append(response({"result": copy.deepcopy(items)}))
    if not deals:
        replies.append(response({"result": []}))
    else:
        for index in range(0, len(deals), page_size):
            batch = deals[index:index + page_size]
            replies.append(response({"result": batch}))
            if len(batch) == page_size and index + page_size == len(deals):
                replies.append(response({"result": []}))
    return replies


def edit(reply, **changes):
    document = json.loads(reply[2])
    document.update(changes)
    return response(document, reply[0])


def fetch_snapshot(root, deals):
    path = root / "fetch" / "tokens.json"
    save_tokens(path, tokens())
    client = BitrixClient(PORTAL, "client-id", CLIENT_SECRET, CALLBACK, path, currency="RUB",
                          timezone="Europe/Moscow", portal_pin=dict(PIN), transport=QueueTransport(rest(deals)))
    return client.fetch_snapshot()


class QueueTransport:
    def __init__(self, replies):
        self.replies = list(replies)
        self.requests = []

    def __call__(self, method, url, headers, body, timeout, max_body):
        self.requests.append((method, url, headers, body, timeout, max_body))
        result = self.replies.pop(0)
        if isinstance(result, Exception):
            raise result
        return result


class Portal:
    def __init__(self):
        self.origin, self.host, self.member_id = "", "127.0.0.1", MEMBER
        self.access, self.refresh, self.counter = "access-old", "refresh-old", 0
        self.webhook_user, self.webhook_code = "7", WEBHOOK_SECRET
        self.requests, self.mode, self.page = [], None, 2
        self.categories = copy.deepcopy(CATEGORIES)
        self.stages = copy.deepcopy(STAGES)
        self.deals = copy.deepcopy(DEALS)

    def rest(self, path, params):
        if self.mode == "denied":
            return 403, {"error": "ACCESS_DENIED", "error_description": SECRET}
        if path == "/rest/crm.dealcategory.default.get":
            return 200, {"result": "0"}
        if path == "/rest/crm.dealcategory.list":
            return 200, {"result": self.categories, "total": len(self.categories)}
        if path == "/rest/crm.dealcategory.stage.list":
            return 200, {"result": self.stages[int(params["ID"][0])]}
        if path == "/rest/crm.deal.list":
            start = int(params.get("start", ["0"])[0])
            if start == -1:
                min_id = int(params["filter[>ID]"][0]) if "filter[>ID]" in params else -1
                filtered = [d for d in self.deals if int(d["ID"]) > min_id]
                return 200, {"result": filtered[:KEYSET_PAGE_SIZE]}
            document = {"result": self.deals[start:start + self.page], "total": len(self.deals)}
            if start + self.page < len(self.deals):
                document["next"] = start + self.page
            return 200, document
        return 404, {"error": "METHOD_NOT_FOUND"}

    def webhook_rest(self, path, params):
        if self.mode == "redirect":
            return 302, {}
        prefix = f"/rest/{self.webhook_user}/{self.webhook_code}/"
        if not path.startswith(prefix) or not path.endswith(".json"):
            return 401, {"error": "INVALID_CREDENTIALS", "error_description": SECRET}
        method = path[len(prefix):-5]
        return self.rest("/rest/" + method, params)

    def oauth(self, form):
        if form.get("client_secret") != [CLIENT_SECRET]:
            return 400, {"error": "invalid_grant", "error_description": SECRET}
        if form.get("grant_type") == ["refresh_token"]:
            if form.get("refresh_token") != [self.refresh]:
                return 400, {"error": "invalid_grant", "error_description": SECRET}
            self.counter += 1
            self.access, self.refresh = f"access-new-{self.counter}", f"refresh-new-{self.counter}"
        elif form.get("code") != ["code"]:
            return 400, {"error": "invalid_grant", "error_description": SECRET}
        return 200, {"access_token": self.access, "expires": 3600, "expires_in": 3600,
                     "refresh_token": self.refresh, "member_id": self.member_id,
                     "domain": self.host, "client_endpoint": self.origin + "/rest/",
                     "scope": "crm", "server_time": 1700000000, "status": "L", "user_id": "1"}


class PortalHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def _send(self, status, value, location=None):
        body = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()

    def do_GET(self):
        portal = self.server.portal
        portal.requests.append(("GET", self.path, dict(self.headers)))
        if portal.mode == "redirect":
            self._send(302, {}, portal.origin + "/oauth/token/")
        elif portal.mode != "denied" and self.headers.get("Authorization") != "Bearer " + portal.access:
            self._send(401, {"error": "expired_token", "error_description": SECRET})
        else:
            self._send(*portal.rest(urlsplit(self.path).path, parse_qs(urlsplit(self.path).query)))

    def do_POST(self):
        portal = self.server.portal
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        portal.requests.append(("POST", self.path, dict(self.headers), body))
        path = urlsplit(self.path).path
        if path.startswith("/rest/"):
            status, payload = portal.webhook_rest(path, parse_qs(body.decode()))
            location = portal.origin + "/login/" if status == 302 else None
            self._send(status, payload, location)
        else:
            self._send(*portal.oauth(parse_qs(body.decode())))


class LocalPortal:
    def __init__(self):
        self.portal = Portal()
        server = ThreadingHTTPServer(("127.0.0.1", 0), PortalHandler)
        server.portal = self.portal
        self.portal.origin = f"http://127.0.0.1:{server.server_address[1]}"
        self.server, self.thread = server, threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)


class BitrixTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "private" / "tokens.json"
        save_tokens(self.path, tokens())
        self.portal_pin = dict(PIN)

    def client(self, transport=None, **kwargs):
        options = {"portal": PORTAL, "client_id": "client-id", "client_secret": CLIENT_SECRET,
                   "redirect_uri": CALLBACK, "token_path": self.path, "currency": "RUB",
                   "timezone": "Europe/Moscow", "portal_pin": self.portal_pin, "transport": transport, **kwargs}
        positional = tuple(options.pop(key) for key in (
            "portal", "client_id", "client_secret", "redirect_uri", "token_path"))
        return BitrixClient(*positional, **options)

    def snapshot(self, deals=None, **kwargs):
        transport = QueueTransport(kwargs.pop("replies", rest(deals)))
        return self.client(transport, **kwargs).fetch_snapshot(), transport

    def assert_safe_error(self, code, operation):
        with self.assertRaises(BridgeError) as captured:
            operation()
        self.assertEqual(captured.exception.code, code)
        self.assertEqual(str(captured.exception), code)
        self.assertNotIn(SECRET, repr(captured.exception.__context__))
        self.assertNotIn(WEBHOOK_SECRET, repr(captured.exception.__context__))
        self.assertIsNone(captured.exception.__cause__)
        return captured.exception

    def assert_publication_error(self, code, snapshot, tenant="b24"):
        with self.assertRaises(BridgeError) as caught:
            publish_snapshot(self.root, tenant, snapshot)
        self.assertEqual((caught.exception.code, str(caught.exception)), (code, code))
        self.assertIsNone(caught.exception.__cause__)
        self.assertIsNone(caught.exception.__context__)

    def state_files(self):
        return sorted(p.relative_to(self.root).as_posix() for p in self.root.rglob("*") if p.is_file())

    def test_portal_domain_validation(self):
        accepted = {PORTAL: ORIGIN, "https://" + HOST: ORIGIN, HOST: ORIGIN,
                    "https://B24-Example.Bitrix24.Ru/": ORIGIN, "https://" + HOST + ".": ORIGIN,
                    "https://" + HOST + ":443": ORIGIN,
                    "https://crm.example.com:8443": "https://crm.example.com:8443",
                    "https://192.168.10.5": "https://192.168.10.5"}
        for portal, origin in accepted.items():
            with self.subTest(portal=portal):
                self.assertEqual(self.client(portal=portal, portal_pin=None).origin, origin)
        rejected = ["", "http://" + HOST, "ftp://" + HOST, "//" + HOST, "https://",
                    "https://user:pw@" + HOST, "https://" + HOST + ":443@attacker.example",
                    "https://" + HOST + "#frag", "https://" + HOST + "/rest", "https://" + HOST + "/?x=1",
                    "https://" + HOST + "?auth=1", "https://" + HOST + "?", "https://" + HOST + "#",
                    "https://" + HOST + "\n", "https://" + HOST + "\r\n.evil.example",
                    "https://" + HOST + "\t", "https://" + HOST + " ", "https://exa mple.bitrix24.ru",
                    "https://-bad.bitrix24.ru", "https://bad-.bitrix24.ru", "https://bad..bitrix24.ru",
                    "https://exa_mple.bitrix24.ru", "https://localhost", "https://битрикс24.рф",
                    "https://999.1.1.1", "https://[::1]", "https://" + HOST + ":0",
                    "https://" + HOST + ":65536", "https://" + HOST + ":abc", "https://" + HOST + "\\@evil.example",
                    "https://" + "a" * 64 + ".bitrix24.ru", "https://user@" + HOST, HOST + "/rest",
                    HOST + ":abc", "https://evil.example/@" + HOST, None, 5]
        for portal in rejected:
            with self.subTest(portal=portal):
                self.assert_safe_error("b24_invalid_portal", lambda p=portal: self.client(portal=p))

    def test_plain_http_needs_loopback_and_explicit_transport(self):
        loopback = "http://127.0.0.1:8080"
        self.assert_safe_error("b24_invalid_portal", lambda: BitrixClient(
            loopback, "client-id", CLIENT_SECRET, CALLBACK, self.path, currency="RUB",
            timezone="Europe/Moscow"))
        self.assert_safe_error("b24_invalid_portal", lambda: self.client(portal="http://" + HOST))
        self.assert_safe_error("b24_invalid_portal", lambda: self.client(portal="http://127.0.0.1.evil.example:8080"))
        for redirect in ["http://127.0.0.1:9000/callback", "http://bridge.example/callback",
                         "https://bridge.example/cb#x", "https://user@bridge.example/cb", "https://bridge.example/cb\n"]:
            self.assert_safe_error("b24_invalid_redirect_uri", lambda r=redirect: self.client(redirect_uri=r))
        client = self.client(QueueTransport([]), portal=loopback, portal_pin={"member_id": MEMBER, "domain": "127.0.0.1"})
        self.assertEqual((client.origin, client.oauth_endpoint), (loopback, OAUTH_ENDPOINT))
        for endpoint in ["http://oauth.bitrix.info/oauth/token/", "https://oauth.bitrix.info/oauth/token?x=1",
                         "https://user@oauth.bitrix.info/oauth/token/", "https://oauth.bitrix.info/other",
                         "oauth.bitrix.info", "https://oauth.bitrix.info/oauth/token/#x"]:
            self.assert_safe_error("b24_invalid_oauth_endpoint", lambda e=endpoint: self.client(oauth_endpoint=e))
        self.assertEqual(self.client(oauth_endpoint="https://oauth.bitrix.ru/oauth/token").oauth_endpoint,
                         "https://oauth.bitrix.ru/oauth/token/")
        self.assertEqual(self.client(QueueTransport([]), oauth_endpoint="http://127.0.0.1:9000/oauth/token/").oauth_endpoint,
                         "http://127.0.0.1:9000/oauth/token/")
        self.assert_safe_error("b24_unsupported_currency", lambda: self.client(currency="GBP"))
        self.assert_safe_error("b24_unsupported_currency", lambda: self.client(currency=None))
        self.assert_safe_error("b24_invalid_timezone", lambda: self.client(timezone="RAWSECRET"))
        self.assert_safe_error("b24_invalid_credentials", lambda: self.client(client_secret="пароль\n"))
        self.assert_safe_error("b24_invalid_credentials", lambda: self.client(client_id=""))
        self.assert_safe_error("b24_invalid_pagination", lambda: self.client(pagination="cursor"))
        self.assertNotIn(CLIENT_SECRET, repr(self.client()))

    def test_exchange_code_posts_form_and_binds_portal(self):
        transport = QueueTransport([response(tokens(access_token="access-new", refresh_token="refresh-new"))])
        result = exchange_code(PORTAL, "id", CLIENT_SECRET, CALLBACK, "code", transport=transport)
        method, url, headers, body, timeout, maximum = transport.requests[0]
        self.assertEqual((method, url, timeout, maximum), ("POST", OAUTH_ENDPOINT, 20, MAX_BODY))
        self.assertEqual(headers["Content-Type"], "application/x-www-form-urlencoded")
        self.assertEqual(parse_qs(body.decode()), {
            "grant_type": ["authorization_code"], "client_id": ["id"], "client_secret": [CLIENT_SECRET],
            "redirect_uri": [CALLBACK], "code": ["code"]})
        self.assertEqual((result["member_id"], result["domain"]), (MEMBER, HOST))
        self.assertEqual(result["client_endpoint"], ORIGIN + "/rest/")
        self.assertGreater(result["expires_at"], int(time.time()) + 3599)
        for reply, code in [
                (response(tokens(domain="attacker.example", client_endpoint="https://attacker.example/rest/")),
                 "b24_portal_mismatch"),
                (response(tokens(client_endpoint="https://attacker.example/rest/")), "b24_portal_mismatch"),
                (response(tokens(client_endpoint="https://" + HOST + "/rest/?auth=1")), "b24_portal_mismatch"),
                (response({"error": "invalid_grant", "error_description": SECRET}, 400), "b24_authorization_failed"),
                (response({"error_description": SECRET}, 401), "b24_authorization_failed"),
                ((302, {"Location": "https://attacker.example/"}, b""), "b24_redirect_rejected"),
                ((200, {}, b'{"access_token":NaN}'), "b24_invalid_response"),
                ((200, {}, b'[]'), "b24_invalid_response"),
                (response(tokens(member_id="Имя Фамилия")), "b24_invalid_tokens"),
                (response(tokens(member_id=None)), "b24_invalid_tokens"),
                (response(tokens(domain="https://" + HOST + "/rest")), "b24_invalid_tokens"),
                (response(tokens(expires=None, expires_in=None)), "b24_invalid_tokens"),
                (response(tokens(expires=True)), "b24_invalid_tokens"),
                (response(tokens(expires=10 ** 9)), "b24_invalid_tokens")]:
            with self.subTest(code=code, status=reply[0]):
                transport = QueueTransport([reply])
                self.assert_safe_error(code, lambda t=transport: exchange_code(
                    PORTAL, "id", CLIENT_SECRET, CALLBACK, "code", transport=t))
                self.assertEqual(len(transport.requests), 1)

    def test_refresh_rotates_pair_and_new_token_reaches_api(self):
        transport = QueueTransport([response(tokens(access_token="access-new", refresh_token="refresh-new"))]
                                   + rest())
        client = self.client(transport)
        client.refresh()
        method, url, headers, body, _, _ = transport.requests[0]
        self.assertEqual((method, url), ("POST", OAUTH_ENDPOINT))
        self.assertEqual(headers["Content-Type"], "application/x-www-form-urlencoded")
        self.assertEqual(parse_qs(body.decode()), {
            "grant_type": ["refresh_token"], "client_id": ["client-id"], "client_secret": [CLIENT_SECRET],
            "refresh_token": ["refresh-old"], "redirect_uri": [CALLBACK]})
        stored = json.loads(self.path.read_text())
        self.assertEqual(stored, {"access_token": "access-new", "refresh_token": "refresh-new",
                                  "expires_at": stored["expires_at"], "member_id": MEMBER, "domain": HOST,
                                  "client_endpoint": ORIGIN + "/rest/"})
        self.assertGreater(stored["expires_at"], int(time.time()) + 3599)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.path.parent.stat().st_mode & 0o777, 0o700)
        lock = self.path.with_name("tokens.json.lock")
        self.assertEqual(lock.stat().st_mode & 0o777, 0o600)
        self.assertEqual(sorted(p.name for p in self.path.parent.iterdir()), ["tokens.json", "tokens.json.lock"])
        self.assertTrue(client.fetch_snapshot()["complete"])
        self.assertEqual({r[2]["Authorization"] for r in transport.requests[1:]}, {"Bearer access-new"})
        # A source may keep the refresh token: only a valid pair is required.
        same = QueueTransport([response(tokens(access_token="access-2"))] + rest())
        self.client(same).refresh()
        self.assertEqual(json.loads(self.path.read_text())["refresh_token"], "refresh-old")

    def test_ambiguous_refresh_is_never_replayed(self):
        transport = QueueTransport([TimeoutError(SECRET)])
        client = self.client(transport)
        self.assert_safe_error("b24_reauthorization_required", client.refresh)
        stored = json.loads(self.path.read_text())
        self.assertEqual((stored["refresh_token"], stored["refresh_pending"]), ("refresh-old", True))
        self.assert_safe_error("b24_reauthorization_required", client.refresh)
        self.assertEqual(len(transport.requests), 1)
        transport = QueueTransport([response({"problem": SECRET, "member_id": "x"})])
        self.assert_safe_error("b24_reauthorization_required", self.client(transport).refresh)
        self.assertEqual(json.loads(self.path.read_text())["refresh_token"], "refresh-old")

    def test_refresh_failures_are_redacted_and_never_retried(self):
        for status in [400, 401, 403, 429, 500]:
            save_tokens(self.path, tokens())
            transport = QueueTransport([response({"error_description": SECRET}, status)])
            self.assert_safe_error("b24_reauthorization_required", self.client(transport).refresh)
            self.assertEqual(len(transport.requests), 1)
        save_tokens(self.path, tokens())
        redirect = QueueTransport([(302, {"Location": "https://attacker.example/"}, b"")])
        self.assert_safe_error("b24_reauthorization_required", self.client(redirect).refresh)
        self.assertEqual(redirect.requests[0][1], OAUTH_ENDPOINT)

    def test_concurrent_refresh_posts_once(self):
        entered, release = threading.Event(), threading.Event()
        calls, failures = [], []

        def transport(method, url, headers, body, timeout, max_body):
            calls.append(method)
            entered.set()
            if not release.wait(2):
                raise TimeoutError
            return response(tokens(access_token="access-new", refresh_token="refresh-new"))

        def refresh():
            try:
                self.client(transport).refresh()
            except Exception as error:
                failures.append(type(error).__name__)

        first, second = threading.Thread(target=refresh), threading.Thread(target=refresh)
        first.start()
        self.assertTrue(entered.wait(1))
        second.start()
        time.sleep(0.1)
        release.set()
        first.join(2)
        second.join(2)
        self.assertFalse(first.is_alive() or second.is_alive())
        self.assertEqual(failures, [])
        self.assertEqual(calls, ["POST"])
        self.assertEqual(json.loads(self.path.read_text())["refresh_token"], "refresh-new")

    def test_token_storage_rejects_unsafe_files_and_directories(self):
        self.path.chmod(0o644)
        self.assert_safe_error("b24_token_storage_error", self.client().refresh)
        self.path.chmod(0o600)
        linked = self.path.parent / "linked.json"
        linked.symlink_to(self.path)
        self.assert_safe_error("b24_token_storage_error", lambda: save_tokens(linked, tokens()))
        self.assert_safe_error("b24_token_storage_error", lambda: BitrixClient(
            PORTAL, "client-id", CLIENT_SECRET, CALLBACK, linked, currency="RUB",
            timezone="Europe/Moscow", transport=QueueTransport([])).fetch_snapshot())
        valid = json.loads(self.path.read_text())
        for broken in [{"access_token": "a", "refresh_token": "r"}, {**valid, "extra": 1},
                       {**valid, "expires_at": "soon"}, {**valid, "expires_at": -1},
                       {**valid, "domain": 5}, {**valid, "refresh_pending": "yes"}, [valid], "tokens"]:
            with self.subTest(broken=broken):
                self.path.write_text(json.dumps(broken))
                self.path.chmod(0o600)
                self.assert_safe_error("b24_token_storage_error", self.client().refresh)
        self.assert_safe_error("b24_token_storage_error", lambda: BitrixClient(
            PORTAL, "client-id", CLIENT_SECRET, CALLBACK, self.root / "missing.json", currency="RUB",
            timezone="Europe/Moscow", transport=QueueTransport([])).refresh())
        shared = self.root / "shared"
        shared.mkdir(mode=0o755)
        shared.chmod(0o755)
        self.assert_safe_error("b24_token_storage_error", lambda: save_tokens(shared / "tokens.json", tokens()))
        self.assertEqual((shared.stat().st_mode & 0o777, list(shared.iterdir())), (0o755, []))
        save_tokens(self.root / "new" / "deep" / "tokens.json", tokens())
        self.assertEqual((self.root / "new").stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.root / "new" / "deep").stat().st_mode & 0o777, 0o700)
        self.assert_safe_error("b24_invalid_tokens", lambda: save_tokens(self.path, {"access_token": "a"}))

    def test_portal_pin_mismatch_on_member_id(self):
        for reply in [response(tokens(access_token="access-new", refresh_token="refresh-new", member_id=OTHER_MEMBER)),
                      response(tokens(access_token="access-new", refresh_token="refresh-new",
                                      client_endpoint="https://attacker.example/rest/"))]:
            save_tokens(self.path, tokens())
            transport = QueueTransport([reply])
            self.assert_safe_error("b24_portal_mismatch", self.client(transport).refresh)
            stored = json.loads(self.path.read_text())
            self.assertEqual((stored["refresh_token"], stored["refresh_pending"]), ("refresh-old", True))
            self.assertEqual(len(transport.requests), 1)
        # Without an explicit pin the first trusted save fixes member_id.
        save_tokens(self.path, tokens())
        transport = QueueTransport([response(tokens(access_token="access-new", refresh_token="refresh-new",
                                                     member_id=OTHER_MEMBER))])
        self.assert_safe_error("b24_portal_mismatch", self.client(transport, portal_pin=None).refresh)
        self.assertEqual(json.loads(self.path.read_text())["refresh_token"], "refresh-old")

    def test_portal_pin_mismatch_on_domain_fails_before_any_request(self):
        for stored, code in [
                (tokens(domain="attacker.example", client_endpoint="https://attacker.example/rest/"), "b24_portal_mismatch"),
                ({k: v for k, v in tokens(domain="attacker.example").items() if k != "client_endpoint"}, "b24_portal_mismatch"),
                (tokens(member_id=OTHER_MEMBER), "b24_portal_mismatch")]:
            save_tokens(self.path, stored)
            transport = QueueTransport([])
            self.assert_safe_error(code, lambda t=transport: self.client(t).fetch_snapshot())
            self.assert_safe_error(code, lambda: self.client(QueueTransport([])).refresh())
            self.assertEqual(transport.requests, [])
        tampered = {**json.loads(self.path.read_text()), "domain": HOST, "member_id": MEMBER,
                    "client_endpoint": "https://attacker.example/rest/"}
        self.path.write_text(json.dumps(tampered))
        self.path.chmod(0o600)
        self.assert_safe_error("b24_token_storage_error", lambda: self.client(QueueTransport([])).fetch_snapshot())
        self.assert_safe_error("b24_token_storage_error", lambda: self.client(QueueTransport([])).refresh())
        save_tokens(self.path, tokens())
        self.assert_safe_error("b24_portal_mismatch", lambda: self.client(
            QueueTransport([]), portal="https://other.bitrix24.ru", portal_pin=None).fetch_snapshot())
        for pin in [{"member_id": MEMBER}, {"member_id": "", "domain": HOST}, {"member_id": "a b", "domain": HOST},
                    {"member_id": MEMBER, "domain": "https://" + HOST + "/rest"}, [MEMBER, HOST], MEMBER]:
            self.assert_safe_error("b24_invalid_portal_pin", lambda p=pin: self.client(portal_pin=p))
        self.assert_safe_error("b24_portal_mismatch", lambda: self.client(
            portal_pin={"member_id": MEMBER, "domain": "other.bitrix24.ru"}))
        before = self.path.read_bytes()
        self.assert_safe_error("b24_portal_mismatch", lambda: save_tokens(
            self.path, tokens(member_id=OTHER_MEMBER), portal_pin=PIN))
        self.assertEqual(self.path.read_bytes(), before)
        save_tokens(self.path, tokens(member_id=OTHER_MEMBER, domain="other.bitrix24.ru",
                                      client_endpoint="https://other.bitrix24.ru/rest/"),
                    portal_pin={"member_id": OTHER_MEMBER, "domain": "other.bitrix24.ru"})
        self.assertEqual(json.loads(self.path.read_text())["member_id"], OTHER_MEMBER)

    def test_paginated_snapshot_two_directions_and_whitelisted_fields(self):
        snapshot, transport = self.snapshot()
        self.assertEqual(set(snapshot), {"source", "complete", "snapshot_at", "portal", "currency",
                                         "timezone", "pipelines", "deals"})
        self.assertEqual((snapshot["source"], snapshot["complete"], snapshot["currency"], snapshot["timezone"]),
                         ("bitrix24", True, "RUB", "Europe/Moscow"))
        self.assertEqual(snapshot["portal"], {"member_id": MEMBER, "domain": HOST})
        self.assertEqual(datetime.strptime(snapshot["snapshot_at"], "%Y-%m-%dT%H:%M:%SZ").year, datetime.now().year)
        self.assertEqual([p["id"] for p in snapshot["pipelines"]], ["0", "3"])
        self.assertEqual([(s["id"], s["outcome"], s["sort_order"]) for s in snapshot["pipelines"][0]["stages"]],
                         [("NEW", "open", 10), ("PREPARATION", "open", 20), ("3", "lost", 30),
                          ("WON", "won", 40), ("LOSE", "lost", 50)])
        self.assertEqual([(s["id"], s["outcome"]) for s in snapshot["pipelines"][1]["stages"]],
                         [("DTL3_1:NEW", "open"), ("UC_9QH8I1", "open"), ("DTL3_3:WON", "won"),
                          ("DTL3_5:LOSE", "lost"), ("DTL3_4:LOSE", "lost")])
        self.assertEqual([d["id"] for d in snapshot["deals"]], [str(i) for i in range(101, 110)])
        self.assertEqual(set(snapshot["deals"][0]), {"id", "pipeline_id", "stage_id", "created_at",
                                                      "updated_at", "closed_at", "budget_minor"})
        for secret in (SECRET, "TITLE", "UF_CRM", "CONTACT_ID", "ASSIGNED_BY", "CREATED_BY", "NAME"):
            self.assertNotIn(secret, repr(snapshot) + " ".join(str(r[1]) for r in transport.requests))
        calls = [(r[1].split("?")[0].rsplit("/", 1)[1], parse_qs(urlsplit(r[1]).query)) for r in transport.requests]
        self.assertEqual([name for name, _ in calls], [
            "crm.dealcategory.default.get", "crm.dealcategory.list", "crm.dealcategory.stage.list",
            "crm.dealcategory.stage.list"] + ["crm.deal.list"] * 5)
        self.assertEqual((calls[0][1], calls[1][1]), ({}, {}))
        self.assertEqual([params["ID"] for _, params in calls[2:4]], [["0"], ["3"]])
        self.assertEqual(calls[4][1]["select[]"], list(DEAL_FIELDS))
        self.assertEqual(calls[4][1]["order[ID]"], ["ASC"])
        self.assertEqual([params.get("start", [None])[0] for _, params in calls[4:]], [None, "2", "4", "6", "8"])
        for denied in ("TITLE", "NAME", "CONTACT", "PHONE", "EMAIL", "COMMENT", "UF_CRM", "ASSIGNED", "auth="):
            self.assertTrue(all(denied not in r[1] for r in transport.requests), denied)
        for method, url, headers, body, timeout, maximum in transport.requests:
            self.assertEqual(method, "GET")
            self.assertTrue(url.startswith(ORIGIN + "/rest/"))
            self.assertEqual((headers["Authorization"], headers["Accept"]), ("Bearer access-old", "application/json"))
            self.assertIsNone(body)
            self.assertLessEqual(timeout, 30)
            self.assertLessEqual(maximum, 8 * 1024 * 1024)

    def test_keyset_pagination_fast_traversal_and_monotonic_guards(self):
        # 1) < 50 deals (9 deals): single crm.deal.list request with start=-1 and no filter[>ID].
        transport = QueueTransport(keyset_rest(DEALS))
        snapshot = self.client(transport, pagination="keyset").fetch_snapshot()
        self.assertEqual([d["id"] for d in snapshot["deals"]], [str(i) for i in range(101, 110)])
        deal_calls = [(r[1].split("?")[0].rsplit("/", 1)[1], parse_qs(urlsplit(r[1]).query))
                      for r in transport.requests[4:]]
        self.assertEqual(len(deal_calls), 1)
        self.assertEqual(deal_calls[0][0], "crm.deal.list")
        self.assertEqual(deal_calls[0][1]["start"], ["-1"])
        self.assertEqual(deal_calls[0][1]["order[ID]"], ["ASC"])
        self.assertEqual(deal_calls[0][1]["select[]"], list(DEAL_FIELDS))
        self.assertNotIn("filter[>ID]", deal_calls[0][1])

        # 2) Empty deals ([]): single crm.deal.list request returning [].
        empty_tx = QueueTransport(keyset_rest([]))
        self.assertEqual(self.client(empty_tx, pagination="keyset").fetch_snapshot()["deals"], [])
        self.assertEqual(len(empty_tx.requests), 5)

        # 3) Exact 50 deals: page 1 returns 50 items, page 2 with filter[>ID]=150 returns [].
        fifty = [deal(101 + i, 0, "NEW", "P", "10.00", "2026-11-01T10:00:00+03:00",
                      "2026-11-02T10:00:00+03:00", closed="N") for i in range(50)]
        fifty_tx = QueueTransport(keyset_rest(fifty))
        fifty_snap = self.client(fifty_tx, pagination="keyset").fetch_snapshot()
        self.assertEqual(len(fifty_snap["deals"]), 50)
        fifty_calls = [parse_qs(urlsplit(r[1]).query) for r in fifty_tx.requests[4:]]
        self.assertEqual(len(fifty_calls), 2)
        self.assertNotIn("filter[>ID]", fifty_calls[0])
        self.assertEqual(fifty_calls[1]["filter[>ID]"], ["150"])
        self.assertEqual(fifty_calls[1]["start"], ["-1"])

        # 4) 55 deals: page 1 returns 50 items, page 2 with filter[>ID]=150 returns 5 (< 50) and stops!
        fifty_five = [deal(101 + i, 0, "NEW", "P", "10.00", "2026-11-01T10:00:00+03:00",
                           "2026-11-02T10:00:00+03:00", closed="N") for i in range(55)]
        ff_tx = QueueTransport(keyset_rest(fifty_five))
        ff_snap = self.client(ff_tx, pagination="keyset").fetch_snapshot()
        self.assertEqual(len(ff_snap["deals"]), 55)
        ff_calls = [parse_qs(urlsplit(r[1]).query) for r in ff_tx.requests[4:]]
        self.assertEqual(len(ff_calls), 2)
        self.assertEqual(ff_calls[1]["filter[>ID]"], ["150"])

        # 5) Non-increasing IDs within page 1 or across page 2 -> b24_invalid_pagination.
        dup_within = keyset_rest([DEALS[0], DEALS[0]])
        self.assert_safe_error("b24_invalid_pagination",
                               lambda: self.client(QueueTransport(dup_within), pagination="keyset").fetch_snapshot())
        desc_within = keyset_rest([DEALS[1], DEALS[0]])
        self.assert_safe_error("b24_invalid_pagination",
                               lambda: self.client(QueueTransport(desc_within), pagination="keyset").fetch_snapshot())
        stale_second_page = keyset_rest(fifty)[:5] + [response({"result": [fifty[-1]]})]
        self.assert_safe_error("b24_invalid_pagination",
                               lambda: self.client(QueueTransport(stale_second_page), pagination="keyset").fetch_snapshot())

        # 6) MAX_LEADS and MAX_PAGES guards in keyset mode.
        with patch("machine_bridge.bitrix24.MAX_LEADS", 8):
            self.assert_safe_error("b24_snapshot_too_large",
                                   lambda: self.client(QueueTransport(keyset_rest(DEALS)),
                                                       pagination="keyset").fetch_snapshot())
        with patch("machine_bridge.bitrix24.MAX_PAGES", 1):
            self.assert_safe_error("b24_page_limit",
                                   lambda: self.client(QueueTransport(keyset_rest(fifty)),
                                                       pagination="keyset").fetch_snapshot())

    def test_stage_semantics_mapping_and_fallbacks(self):
        stages = {0: [{"ID": "NEW", "SORT": 10, "SEMANTICS": "P"}, {"ID": "S1", "SORT": 20, "SEMANTICS": ""},
                      {"ID": "S2", "SORT": 30, "SEMANTICS": None}, {"ID": "S3", "SORT": 40},
                      {"ID": "WON", "SORT": 90, "SEMANTICS": "S"}, {"ID": "LOSE", "SORT": 95}],
                  3: [{"ID": "77", "STATUS_ID": "DTL3_1:NEW", "SORT": "10", "SEMANTICS": "P"},
                      {"ID": "78", "STATUS_ID": "DTL3_2:UC", "SORT": "20", "SEMANTICS": None},
                      {"ID": "79", "STATUS_ID": "DTL3_3:WON", "SORT": "30"},
                      {"ID": "80", "STATUS_ID": "DTL3_4:LOSE", "SORT": "40", "SEMANTICS": "F"}]}
        snapshot, _ = self.snapshot(replies=rest([], stages=stages, default={"ID": "0"}))
        self.assertEqual([(s["id"], s["outcome"]) for p in snapshot["pipelines"] for s in p["stages"]],
                         [("NEW", "open"), ("S1", "open"), ("S2", "open"), ("S3", "open"), ("WON", "won"), ("LOSE", "lost"),
                          ("DTL3_1:NEW", "open"), ("DTL3_2:UC", "open"), ("DTL3_3:WON", "won"), ("DTL3_4:LOSE", "lost")])
        self.assertEqual([p["id"] for p in self.snapshot(replies=rest([], categories=[], default=0))[0]["pipelines"]], ["0"])
        self.assertEqual([p["id"] for p in self.snapshot(replies=rest([], categories=[], default={"ID": 0}))[0]["pipelines"]], ["0"])
        for broken, code in [
                ({"stages": {0: [{"ID": "WON", "SORT": 10, "SEMANTICS": "P"}, {"ID": "LOSE", "SORT": 20}]}}, "b24_invalid_response"),
                ({"stages": {0: [{"ID": "DTL3_1:LOSE", "SORT": 10, "SEMANTICS": "S"}]}}, "b24_invalid_response"),
                ({"stages": {0: [{"ID": "A", "SORT": 10, "SEMANTICS": "X"}]}}, "b24_invalid_response"),
                ({"stages": {0: [{"ID": "A", "SORT": 10, "SEMANTICS": ["P"]}]}}, "b24_invalid_response"),
                ({"stages": {0: [{"ID": "A", "SORT": 10, "SEMANTICS": "p"}]}}, "b24_invalid_response"),
                ({"stages": {0: []}}, "b24_invalid_response"),
                ({"stages": {0: [{"ID": "A", "SORT": 10}, {"ID": "A", "SORT": 20}]}}, "b24_invalid_response"),
                ({"stages": {0: [{"ID": "A\nB", "SORT": 10}]}}, "b24_invalid_response"),
                ({"stages": {0: [{"SORT": 10}]}}, "b24_invalid_response"),
                ({"stages": {0: [{"ID": "A", "SORT": -1}]}}, "b24_invalid_response"),
                ({"stages": {0: [{"ID": "A", "SORT": 1000000001}]}}, "b24_invalid_response"),
                ({"stages": {0: [{"ID": "A", "SORT": "ten"}]}}, "b24_invalid_response"),
                ({"stages": {0: {"ID": "A"}}}, "b24_invalid_response"),
                ({"stages": {0: "NEW"}}, "b24_invalid_response"),
                ({"default": "7"}, "b24_invalid_response"),
                ({"default": None}, "b24_invalid_response"),
                ({"default": [0]}, "b24_invalid_response"),
                ({"default": "0,3"}, "b24_invalid_response"),
                ({"categories": [{"ID": "3"}, {"ID": "3"}]}, "b24_invalid_response"),
                ({"categories": [{"NAME": SECRET}]}, "b24_invalid_response"),
                ({"categories": {"ID": "3"}}, "b24_invalid_response")]:
            with self.subTest(broken=broken):
                self.assert_safe_error(code, lambda b=broken: self.snapshot(replies=rest([], **b)))
        self.assertEqual(len(self.snapshot(replies=rest([], default={"ID": "3"}))[0]["pipelines"]), 2)

    def test_deal_must_agree_with_stage_and_known_references(self):
        for broken, code in [
                ([dict(WON, STAGE_SEMANTIC_ID="P")], "b24_invalid_response"),
                ([dict(WON, STAGE_SEMANTIC_ID="F")], "b24_invalid_response"),
                ([dict(WON, STAGE_SEMANTIC_ID="X")], "b24_invalid_response"),
                ([dict(WON, STAGE_SEMANTIC_ID=["S"])], "b24_invalid_response"),
                ([dict(WON, CLOSED="N")], "b24_invalid_response"),
                ([dict(WON, CLOSED="Q")], "b24_invalid_response"),
                ([dict(WON, STAGE_ID="NEW", CLOSED="Y")], "b24_invalid_response"),
                ([dict(WON, STAGE_ID="UC_UNKNOWN")], "b24_broken_reference"),
                ([dict(WON, CATEGORY_ID="7")], "b24_broken_reference"),
                ([dict(WON, STAGE_ID="UC_9QH8I1")], "b24_broken_reference"),
                ([WON, dict(WON)], "b24_invalid_response"),
                ([dict(WON, ID="abc")], "b24_invalid_response"),
                ([dict(WON, ID=None)], "b24_invalid_response"),
                ([dict(WON, ID=True)], "b24_invalid_response"),
                ([dict(WON, STAGE_ID=5)], "b24_invalid_response"),
                ([dict(WON, DATE_CREATE="2026-11-06T12:00:00+03:00")], "b24_invalid_dates"),
                ([dict(WON, DATE_CREATE="2026-11-03T12:00:00+03:00", DATE_MODIFY="2026-11-03T09:00:00+03:00")],
                 "b24_invalid_dates")]:
            with self.subTest(code=code, broken=broken):
                self.assert_safe_error(code, lambda b=broken: self.snapshot(b))
        first = self.snapshot([dict(WON, STAGE_SEMANTIC_ID=None, CLOSED=None, CATEGORY_ID=0, ID=501)])[0]["deals"][0]
        self.assertEqual((first["id"], first["closed_at"]), ("501", WON_CLOSED))
        for category in (None, "", "0", 0):
            self.assertEqual(self.snapshot([dict(DEALS[0], CATEGORY_ID=category)])[0]["deals"][0]["pipeline_id"], "0")
        self.assertEqual(self.snapshot([dict(DEALS[0], OPPORTUNITY=0)])[0]["deals"][0]["budget_minor"], 0)

    def test_pagination_guards(self):
        for index, changes, code in [
                (4, {"next": 0}, "b24_invalid_pagination"),
                (5, {"next": 2}, "b24_invalid_pagination"),
                (4, {"next": 1001}, "b24_invalid_pagination"),
                (4, {"next": "2"}, "b24_invalid_pagination"),
                (4, {"next": 2.0}, "b24_invalid_pagination"),
                (4, {"next": True}, "b24_invalid_pagination"),
                (4, {"next": -2}, "b24_invalid_pagination"),
                (5, {"result": [], "next": 6}, "b24_invalid_pagination"),
                (4, {"total": 10}, "b24_incomplete_snapshot"),
                (8, {"total": 8}, "b24_incomplete_snapshot"),
                (4, {"total": -1}, "b24_invalid_response"),
                (4, {"total": "9"}, "b24_invalid_response"),
                (4, {"total": 100001}, "b24_snapshot_too_large"),
                (4, {"result": {"ID": "101"}}, "b24_invalid_response"),
                (4, {"result": [["101"]]}, "b24_invalid_response"),
                (4, {"result": [SECRET]}, "b24_invalid_response"),
                (4, {"result": None}, "b24_invalid_response")]:
            with self.subTest(changes=changes):
                replies = rest()
                replies[index] = edit(replies[index], **changes)
                self.assert_safe_error(code, lambda r=replies: self.client(QueueTransport(r)).fetch_snapshot())
        replies = rest()
        replies[4] = edit(replies[4], total=None)
        self.assertEqual(len(self.client(QueueTransport(replies)).fetch_snapshot()["deals"]), 9)
        with patch("machine_bridge.bitrix24.MAX_PAGES", 4):
            self.assert_safe_error("b24_page_limit", lambda: self.snapshot())
        with patch("machine_bridge.bitrix24.MAX_LEADS", 8):
            self.assert_safe_error("b24_snapshot_too_large", lambda: self.snapshot())
        with patch("machine_bridge.bitrix24.MAX_PAGE_ITEMS", 1):
            self.assert_safe_error("b24_invalid_response", lambda: self.snapshot())
        self.assertEqual(self.snapshot([])[0]["deals"], [])
        snapshot, transport = self.snapshot(replies=rest(page=50))
        self.assertEqual(len(snapshot["deals"]), 9)
        self.assertEqual(parse_qs(urlsplit(transport.requests[-1][1]).query)["select[]"], list(DEAL_FIELDS))

    def test_http_errors_are_redacted_and_bounded(self):
        denied = rest()[:1] + [response({"error": "ACCESS_DENIED", "error_description": SECRET}, 403)]
        self.assert_safe_error("b24_access_denied", lambda: self.client(QueueTransport(denied)).fetch_snapshot())
        for body, status, code in [
                ({"error": "insufficient_scope", "error_description": SECRET}, 403, "b24_access_denied"),
                ({"error": "METHOD_NOT_FOUND", "error_description": SECRET}, 400, "b24_api_error"),
                ({"error": 42, "error_description": SECRET}, 400, "b24_api_error"),
                ({"result": []}, 400, "b24_api_error"),
                ({"error_description": SECRET}, 404, "b24_http_error"),
                ({}, 503, "b24_temporarily_unavailable")]:
            replies = rest()[:1] + [response(body, status)] * 3
            with patch("machine_bridge.bitrix24.time.sleep"):
                self.assert_safe_error(code, lambda r=replies: self.client(QueueTransport(r)).fetch_snapshot())
        redirect = [(302, {"Location": "https://attacker.example/rest/"}, b"")] + rest()[1:]
        transport = QueueTransport(redirect)
        self.assert_safe_error("b24_redirect_rejected", lambda: self.client(transport).fetch_snapshot())
        self.assertEqual(len(transport.requests), 1)
        self.assertIsNone(_NoRedirect().redirect_request(None, None, 302, "", {}, "https://attacker.example/"))
        with patch("machine_bridge.bitrix24.time.sleep"):
            for reply, code in [(response({"error_description": SECRET}, 500), "b24_temporarily_unavailable"),
                                (response({"error_description": SECRET}, 429), "b24_temporarily_unavailable"),
                                (response({"error": "QUERY_LIMIT_EXCEEDED"}), "b24_temporarily_unavailable"),
                                (TimeoutError(SECRET), "b24_network_error")]:
                transport = QueueTransport(rest()[:1] + [reply] * 3)
                self.assert_safe_error(code, lambda t=transport: self.client(t).fetch_snapshot())
                self.assertEqual(len(transport.requests), 4)
            transport = QueueTransport([response({}, 500), response({"error": "QUERY_LIMIT_EXCEEDED"})] + rest())
            self.assertTrue(self.client(transport).fetch_snapshot()["complete"])

    def test_expired_token_refreshes_once_and_retries_original_get(self):
        transport = QueueTransport(rest()[:1] + [response({"error": "expired_token"}, 401),
                                                 response(tokens(access_token="access-new", refresh_token="refresh-new"))]
                                   + rest()[1:])
        snapshot = self.client(transport).fetch_snapshot()
        self.assertTrue(snapshot["complete"])
        self.assertEqual([r[0] for r in transport.requests][:4], ["GET", "GET", "POST", "GET"])
        self.assertEqual(transport.requests[3][1], transport.requests[1][1])
        self.assertEqual({r[2]["Authorization"] for r in transport.requests[3:]}, {"Bearer access-new"})
        self.assertEqual(json.loads(self.path.read_text())["refresh_token"], "refresh-new")
        for reply in [response({"error": "NO_AUTH_FOUND"}, 200), response({"error": "expired_token"}, 400),
                      (401, {}, b"")]:
            transport = QueueTransport(rest()[:1] + [reply, response(tokens(access_token="a", refresh_token="r")), reply])
            self.assert_safe_error("b24_authorization_failed", lambda t=transport: self.client(t).fetch_snapshot())
            self.assertEqual([r[0] for r in transport.requests].count("POST"), 1)

    def test_size_and_json_limits(self):
        huge = QueueTransport([(200, {}, b"x" * (MAX_BODY + 1))])
        self.assert_safe_error("b24_response_too_large", lambda: self.client(huge).fetch_snapshot())
        with patch("machine_bridge.bitrix24.MAX_TOTAL_BODY", 900):
            self.assert_safe_error("b24_snapshot_too_large", lambda: self.snapshot())
        for reply in [(200, {}, b'{"result":NaN}'), (200, {}, b'{"result":Infinity}'), (200, {}, b'not json'),
                      (200, {}, b'[]'), (200, {}, b'{"result":1}{"result":2}')]:
            self.assert_safe_error("b24_invalid_response", lambda r=reply: self.client(
                QueueTransport([r])).fetch_snapshot())
        with patch("machine_bridge.bitrix24.MAX_TOTAL_BODY", 5):
            self.assert_safe_error("b24_snapshot_too_large", lambda: self.client(
                QueueTransport([(200, {}, b'{"result":NaN}')])).fetch_snapshot())

    def test_money_is_exact_decimal_minor_units(self):
        accepted = [("1000.10", 100010), ("0.01", 1), ("90071992547409.91", 9007199254740991), (0.1, 10),
                    (1234567.0, 123456700), (123456, 12345600), ("0", 0), ("0.00", 0),
                    ("92233720368547758.07", 2 ** 63 - 1), ("007.50", 750), (1000, 100000)]
        for amount, minor in accepted:
            with self.subTest(amount=amount):
                result = self.snapshot([dict(WON, OPPORTUNITY=amount)])[0]["deals"][0]["budget_minor"]
                self.assertEqual((result, type(result)), (minor, int))
        for amount in ["-1.00", "0.001", "1 000,00", "1,5", "abc", "", None, True, "1e3", "1.2.3", "+5", " 5",
                       "5 ", "92233720368547758.08", "1" * 31, ".5", "5.", "NaN", "Infinity", [1], {"a": 1}]:
            with self.subTest(amount=amount):
                self.assert_safe_error("b24_invalid_money", lambda a=amount: self.snapshot([dict(WON, OPPORTUNITY=a)]))
        for bad_decimal in (Decimal("NaN"), Decimal("Infinity"), Decimal("-1.00"), None, ""):
            self.assert_safe_error("b24_invalid_money", lambda v=bad_decimal: _budget_minor(v))
        # Real Bitrix24 unpriced deals (OPPORTUNITY: None or "") convert to 0 when empty_opportunity_zero=True.
        for empty_amount in (None, ""):
            snap, _ = self.snapshot([dict(WON, OPPORTUNITY=empty_amount)], empty_opportunity_zero=True)
            self.assertEqual(snap["deals"][0]["budget_minor"], 0)
        for malformed in ("-1.00", "0.001", "abc", True):
            self.assert_safe_error("b24_invalid_money", lambda a=malformed: self.snapshot(
                [dict(WON, OPPORTUNITY=a)], empty_opportunity_zero=True))
        over = [dict(WON, ID=501, OPPORTUNITY="92233720368547758.07"), dict(WON, ID=502, OPPORTUNITY="0.01")]
        self.assert_safe_error("b24_invalid_money", lambda: self.snapshot(over))

    def test_dates_convert_to_exact_utc_and_zone_is_checked(self):
        created = {d["id"]: d["created_at"] for d in self.snapshot()[0]["deals"]}
        self.assertEqual((created["101"], created["107"], created["108"]), (1793516400, 1796074200, 1793478600))
        for zone, value, expected in [
                ("Europe/Moscow", "2026-11-10T14:25:00+03:00", 1794309900),
                ("Europe/Moscow", "2026-11-10T14:25:00.999999+03:00", 1794309900),
                ("UTC", "2026-11-10T11:25:00Z", 1794309900), ("UTC", "2026-11-10T14:25:00Z", 1794320700),
                ("UTC", "2026-11-10T11:25:00+00:00", 1794309900),
                ("Asia/Bishkek", "2026-11-10T17:25:00+06:00", 1794309900),
                ("America/Sao_Paulo", "2026-11-10T08:25:00-03:00", 1794309900)]:
            with self.subTest(zone=zone, value=value):
                result = self.snapshot([dict(WON, DATE_CREATE=value, DATE_MODIFY=value)], timezone=zone)[0]
                self.assertEqual(result["deals"][0]["created_at"], expected)
        for value in ["2026-11-10T14:25:00", "2026-11-10 14:25:00+03:00", "2026-02-30T00:00:00+03:00",
                      "2026-13-01T00:00:00+03:00", "2026-11-10T24:00:00+03:00", "2026-11-10T14:25:00+25:00",
                      "2026-11-10T14:25:00+03:60", "1999-12-31T23:59:59+03:00", "2101-01-01T00:00:00+03:00",
                      "2026-11-10", 1794309900, None, "", "2026-11-10T14:25:00+0300", "2026-11-10T14:25:00+03",
                      "2026-11-10T14:25:00+03:00\n"]:
            with self.subTest(value=value):
                self.assert_safe_error("b24_invalid_dates", lambda v=value: self.snapshot([dict(WON, DATE_CREATE=v)]))
        self.assert_safe_error("b24_timezone_mismatch", lambda: self.snapshot(timezone="Asia/Yekaterinburg"))
        self.assert_safe_error("b24_timezone_mismatch", lambda: self.snapshot([dict(
            WON, DATE_CREATE="2026-11-10T14:25:00+03:00")], timezone="UTC"))
        self.assert_safe_error("b24_timezone_mismatch", lambda: self.snapshot([dict(
            WON, DATE_MODIFY="2026-11-10T14:25:00+03:00")], timezone="UTC"))
        self.assertEqual(self.snapshot([dict(WON, DATE_CREATE="2026-11-10T14:25:00Z",
                                             DATE_MODIFY="2026-11-12T14:25:00Z")], timezone="UTC")[0]["deals"][0]["created_at"],
                         1794320700)
        for zone, offsets in [("Asia/Kathmandu", ["+05:45", "+05:45"]), ("Europe/Berlin", ["+02:00", "+01:00"])]:
            snapshot = self.snapshot([dict(WON, DATE_CREATE="2026-07-01T10:00:00" + offsets[0],
                                           DATE_MODIFY="2026-12-01T10:00:00" + offsets[1])], timezone=zone)[0]
            self.assertEqual((snapshot["timezone"], snapshot["deals"][0]["created_at"]),
                         (zone, {"Asia/Kathmandu": 1782879300, "Europe/Berlin": 1782892800}[zone]))
        self.assert_safe_error("b24_timezone_mismatch", lambda: self.snapshot([dict(
            WON, DATE_CREATE="2026-12-01T10:00:00+03:00")], timezone="Europe/Berlin"))

    def test_close_date_rules(self):
        snapshot, _ = self.snapshot()
        closed = {d["id"]: d["closed_at"] for d in snapshot["deals"]}
        self.assertEqual(closed, {"101": None, "102": None, "103": 1793739600, "104": 1793826000,
                                  "105": 1793912400, "106": 1793862000, "107": None, "108": 1793480400,
                                  "109": None})
        # 106 closed on its creation day: the midnight date keeps that day.
        self.assertEqual(closed["106"], next(d["created_at"] for d in snapshot["deals"] if d["id"] == "106"))
        publish_snapshot(self.root, "b24", snapshot)
        for close, expected in [("2026-11-05T00:00:00+03:00", WON_CLOSED), ("2026-11-03T00:00:00+03:00", WON_CREATED),
                                ("2026-11-04T22:00:00+05:00", 1793811600), ("", None), (None, None),
                                ("not a date", None), ("2026-11-02T00:00:00+03:00", None),
                                ("2026-12-05T00:00:00+03:00", None), ("1999-01-01T00:00:00+03:00", None),
                                ("2026-11-05T12:00:00+03:00", 1793869200)]:
            with self.subTest(close=close):
                result = self.snapshot([dict(WON, CLOSEDATE=close)])[0]["deals"][0]["closed_at"]
                self.assertEqual(result, expected)
        lost = self.snapshot([dict(DEALS[2], CLOSEDATE="2026-11-03T00:00:00+03:00")])[0]["deals"][0]
        self.assertEqual(lost["closed_at"], lost["created_at"])
        open_deal = self.snapshot([dict(DEALS[0], CLOSEDATE="2026-11-01T00:00:00+03:00")])[0]["deals"][0]
        self.assertIsNone(open_deal["closed_at"])
        summary = publish_snapshot(self.root, "b24", self.snapshot([dict(WON, CLOSEDATE="")])[0])
        self.assertEqual((summary["deal_count"], summary["unknown_close_dates"]), (1, 1))

    def test_currency_is_explicit_and_single(self):
        for currency in ["USD", "EUR", "BYN", "", None, "rub"]:
            with self.subTest(currency=currency):
                self.assert_safe_error("b24_currency_mismatch", lambda c=currency: self.snapshot([dict(WON, CURRENCY_ID=c)]))
        snapshot, _ = self.snapshot([dict(WON, CURRENCY_ID="USD")], currency="USD")
        self.assertEqual(publish_snapshot(self.root, "b24", snapshot)["currency"], "USD")

    def test_incomplete_fetch_writes_nothing_and_preserves_previous(self):
        publish_snapshot(self.root, "b24", self.snapshot()[0])
        before = analytics_path(self.root, "b24").read_bytes()
        files = self.state_files()
        transport = QueueTransport(rest()[:6] + [response({"error_description": SECRET}, 500)] * 3)
        with patch("machine_bridge.bitrix24.time.sleep"):
            self.assert_safe_error("b24_temporarily_unavailable", lambda: self.client(transport).fetch_snapshot())
        self.assertEqual(analytics_path(self.root, "b24").read_bytes(), before)
        self.assertEqual(self.state_files(), files)
        for path in self.root.rglob("*"):
            if path.is_file():
                self.assertNotIn(SECRET.encode(), path.read_bytes())
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(Analyst(analytics_path(self.root, "b24")).query(QUESTIONS[0]["sql"])["rows"], [[8]])

    def local_client(self, local, **kwargs):
        save_tokens(self.path, tokens(domain="127.0.0.1", client_endpoint=local.portal.origin + "/rest/"))
        return BitrixClient(local.portal.origin, "client-id", CLIENT_SECRET, CALLBACK, self.path, currency="RUB",
                            timezone="Europe/Moscow", portal_pin=kwargs.pop("portal_pin", {"member_id": MEMBER, "domain": "127.0.0.1"}),
                            oauth_endpoint=local.portal.origin + "/oauth/token/", transport=_stdlib_transport, **kwargs)

    def test_real_http_server_rotation_refresh_and_proxy_isolation(self):
        local = LocalPortal()
        self.addCleanup(local.close)
        client = self.local_client(local)
        # The portal rejects the stored access token: one refresh, then a retry.
        local.portal.access = "access-expired"
        with patch.dict(os.environ, {"HTTP_PROXY": "http://127.0.0.1:9", "http_proxy": "http://127.0.0.1:9",
                                     "HTTPS_PROXY": "http://127.0.0.1:9", "ALL_PROXY": "http://127.0.0.1:9",
                                     "NO_PROXY": ""}):
            snapshot = client.fetch_snapshot()
        self.assertTrue(snapshot["complete"])
        self.assertEqual([r[0] for r in local.portal.requests][:5], ["GET", "POST", "GET", "GET", "GET"])
        method, path, headers, body = local.portal.requests[1]
        self.assertEqual((method, path, headers["Content-Type"]), ("POST", "/oauth/token/", "application/x-www-form-urlencoded"))
        self.assertEqual(parse_qs(body.decode())["refresh_token"], ["refresh-old"])
        stored = json.loads(self.path.read_text())
        self.assertEqual((stored["access_token"], stored["refresh_token"]), ("access-new-1", "refresh-new-1"))
        self.assertEqual({r[2]["Authorization"] for r in local.portal.requests[2:]}, {"Bearer access-new-1"})
        client.refresh()
        self.assertEqual(json.loads(self.path.read_text())["refresh_token"], "refresh-new-2")
        result = publish_snapshot(self.root, "b24", client.fetch_snapshot())
        self.assertEqual((result["deal_count"], result["pipeline_count"], result["stage_count"]), (9, 2, 10))
        self.assertEqual(sum(1 for r in local.portal.requests if r[0] == "GET"
                             and r[2]["Authorization"] == "Bearer access-old"), 1)
        self.assertEqual(sum(1 for r in local.portal.requests if r[0] == "GET"
                             and r[2]["Authorization"] == "Bearer access-new-2"), 9)
        with closing(sqlite3.connect(analytics_path(self.root, "b24"))) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM deals").fetchone(), (9,))
        self.assertEqual(Analyst(analytics_path(self.root, "b24")).query(QUESTIONS[0]["sql"])["rows"], [[8]])

    def test_real_http_server_redirect_denied_and_never_followed(self):
        local = LocalPortal()
        self.addCleanup(local.close)
        local.portal.mode = "redirect"
        self.assert_safe_error("b24_redirect_rejected", self.local_client(local).fetch_snapshot)
        self.assertEqual([r[:2] for r in local.portal.requests],
                         [("GET", "/rest/crm.dealcategory.default.get")])
        self.assertEqual(local.portal.refresh, "refresh-old")

    def test_real_http_server_denied_and_foreign_portal(self):
        local = LocalPortal()
        self.addCleanup(local.close)
        client = self.local_client(local)
        local.portal.mode = "denied"
        self.assert_safe_error("b24_access_denied", client.fetch_snapshot)
        local.portal.mode = None
        local.portal.access = "access-expired"
        local.portal.member_id = OTHER_MEMBER
        self.assert_safe_error("b24_portal_mismatch", client.fetch_snapshot)
        stored = json.loads(self.path.read_text())
        self.assertEqual((stored["refresh_token"], stored["refresh_pending"]), ("refresh-old", True))
        self.assertEqual(sum(1 for r in local.portal.requests if r[0] == "POST"), 1)
        local.portal.member_id = MEMBER
        local.portal.refresh = "refresh-old"
        transport = QueueTransport([response(tokens(access_token="a", refresh_token="r"))])
        self.assert_safe_error("b24_portal_mismatch", lambda: exchange_code(
            local.portal.origin, "id", CLIENT_SECRET, CALLBACK, "code", transport=transport,
            oauth_endpoint=local.portal.origin + "/oauth/token/"))
        self.assert_safe_error("b24_portal_mismatch", lambda: exchange_code(
            "https://" + HOST, "id", CLIENT_SECRET, CALLBACK, "code",
            oauth_endpoint=local.portal.origin + "/oauth/token/", transport=_stdlib_transport))
        result = exchange_code(local.portal.origin, "id", CLIENT_SECRET, CALLBACK, "code",
                               oauth_endpoint=local.portal.origin + "/oauth/token/", transport=_stdlib_transport)
        self.assertEqual((result["domain"], result["client_endpoint"]), ("127.0.0.1", local.portal.origin + "/rest/"))
        self.assert_safe_error("b24_authorization_failed", lambda: exchange_code(
            local.portal.origin, "id", "wrong-secret", CALLBACK, "code",
            oauth_endpoint=local.portal.origin + "/oauth/token/", transport=_stdlib_transport))
        self.assertNotEqual(exchange_code(local.portal.origin, "id", CLIENT_SECRET, CALLBACK, "code",
                                          oauth_endpoint=local.portal.origin + "/oauth/token/",
                                          transport=_stdlib_transport)["member_id"], None)


class WebhookAndStageHistoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def assert_safe_error(self, code, operation):
        with self.assertRaises(BridgeError) as captured:
            operation()
        exc = captured.exception
        self.assertEqual((exc.code, str(exc)), (code, code))
        self.assertIsNone(exc.__cause__)
        self.assertIsNone(exc.__context__)
        for marker in (SECRET, WEBHOOK_SECRET, WEBHOOK_URL):
            self.assertNotIn(marker, repr(exc))
        return exc

    def test_webhook_url_validation_and_portal_pin(self):
        self.assertIs(WebhookBitrixClient, BitrixWebhookClient)
        accepted = [
            (PORTAL, WEBHOOK_URL, ORIGIN, "7", "webhook-7"),
            ("https://b24-demo01.bitrix24.ru", f"https://b24-demo01.bitrix24.ru/rest/1/{WEBHOOK_SECRET}",
             "https://b24-demo01.bitrix24.ru", "1", "webhook-1"),
            ("https://crm.example.com:8443", f"https://crm.example.com:8443/rest/42/{WEBHOOK_SECRET}/",
             "https://crm.example.com:8443", "42", "webhook-42"),
        ]
        for portal, url, origin, uid, member in accepted:
            client = BitrixWebhookClient(portal, url, currency="RUB", timezone="Europe/Moscow")
            self.assertEqual((client.origin, client.user_id, client.member_id), (origin, uid, member))
            self.assertNotIn(WEBHOOK_SECRET, repr(client))

        explicit = BitrixWebhookClient(PORTAL, WEBHOOK_URL, currency="RUB",
                                       timezone="Europe/Moscow", portal_pin=PIN)
        self.assertEqual(explicit.member_id, MEMBER)

        # Plain HTTP only allowed on loopback with transport or loopback_http=True.
        loop_url = f"http://127.0.0.1:8080/rest/7/{WEBHOOK_SECRET}/"
        self.assert_safe_error("b24_invalid_portal", lambda: BitrixWebhookClient(
            "http://127.0.0.1:8080", loop_url, currency="RUB", timezone="Europe/Moscow"))
        self.assert_safe_error("b24_invalid_credentials", lambda: BitrixWebhookClient(
            "https://127.0.0.1:8080", loop_url, currency="RUB", timezone="Europe/Moscow"))
        loop_client = BitrixWebhookClient("http://127.0.0.1:8080", loop_url, currency="RUB",
                                          timezone="Europe/Moscow", loopback_http=True)
        self.assertEqual((loop_client.origin, loop_client.member_id), ("http://127.0.0.1:8080", "webhook-7"))

        malformed = [
            None, 123, "", f"{HOST}/rest/7/{WEBHOOK_SECRET}/",
            f"http://{HOST}/rest/7/{WEBHOOK_SECRET}/",
            f"ftp://{HOST}/rest/7/{WEBHOOK_SECRET}/",
            f"{ORIGIN}/rest/0/{WEBHOOK_SECRET}/",
            f"{ORIGIN}/rest/07/{WEBHOOK_SECRET}/",
            f"{ORIGIN}/rest/-1/{WEBHOOK_SECRET}/",
            f"{ORIGIN}/rest/abc/{WEBHOOK_SECRET}/",
            f"{ORIGIN}/rest/{'9' * 19}/{WEBHOOK_SECRET}/",
            f"{ORIGIN}/rest/7/short/",
            f"{ORIGIN}/rest/7/{'a' * 129}/",
            f"{ORIGIN}/rest/7/bad.secret/",
            f"{ORIGIN}/rest/7/bad%20secret/",
            f"{ORIGIN}/rest/7/секрет1234/",
            f"{ORIGIN}/rest/7/{WEBHOOK_SECRET}//",
            f"{ORIGIN}/rest//7/{WEBHOOK_SECRET}/",
            f"{ORIGIN}/rest/7/{WEBHOOK_SECRET}/crm.deal.list",
            f"{ORIGIN}/api/7/{WEBHOOK_SECRET}/",
            f"{ORIGIN}/rest/7/{WEBHOOK_SECRET}/?auth=1",
            f"{ORIGIN}/rest/7/{WEBHOOK_SECRET}/?",
            f"{ORIGIN}/rest/7/{WEBHOOK_SECRET}/#frag",
            f"{ORIGIN}/rest/7/{WEBHOOK_SECRET}/#",
            f"https://user:pw@{HOST}/rest/7/{WEBHOOK_SECRET}/",
        ]
        for bad_url in malformed:
            with self.subTest(bad_url=bad_url):
                self.assert_safe_error("b24_invalid_credentials", lambda u=bad_url: BitrixWebhookClient(
                    PORTAL, u, currency="RUB", timezone="Europe/Moscow"))

        for mismatch_url in (
            f"https://other.bitrix24.ru/rest/7/{WEBHOOK_SECRET}/",
            f"https://{HOST}:8443/rest/7/{WEBHOOK_SECRET}/",
        ):
            self.assert_safe_error("b24_portal_mismatch", lambda u=mismatch_url: BitrixWebhookClient(
                PORTAL, u, currency="RUB", timezone="Europe/Moscow"))

    def test_webhook_posts_json_methods_never_refreshes_and_never_leaks_secret(self):
        unpriced = copy.deepcopy(DEALS)
        unpriced[0]["OPPORTUNITY"] = None
        unpriced[6]["OPPORTUNITY"] = ""
        transport = QueueTransport(keyset_rest(unpriced))
        client = BitrixWebhookClient(PORTAL, WEBHOOK_URL, currency="RUB",
                                     timezone="Europe/Moscow", transport=transport)
        snapshot = client.fetch_snapshot()
        self.assertEqual(snapshot["portal"], {"member_id": "webhook-7", "domain": HOST})
        self.assertEqual(snapshot["deals"][0]["budget_minor"], 0)
        self.assertEqual(snapshot["deals"][6]["budget_minor"], 0)
        self.assertEqual(len(snapshot["deals"]), 9)
        for method, url, headers, body, _, _ in transport.requests:
            self.assertEqual(method, "POST")
            self.assertTrue(url.startswith(WEBHOOK_URL) and url.endswith(".json"))
            self.assertNotIn("Authorization", headers)
            self.assertNotIn("auth=", url)
            self.assertNotIn(b"auth=", body)
            self.assertEqual(headers["Content-Type"], "application/x-www-form-urlencoded")
        self.assertEqual([r[1].rsplit("/", 1)[1] for r in transport.requests], [
            "crm.dealcategory.default.get.json", "crm.dealcategory.list.json",
            "crm.dealcategory.stage.list.json", "crm.dealcategory.stage.list.json",
            "crm.deal.list.json",
        ])

        # 401, 403, 400 auth errors, and network exceptions carrying WEBHOOK_URL never refresh or leak.
        for reply, expected_code in [
            (response({"error": "INVALID_CREDENTIALS", "error_description": SECRET}, 401), "b24_authorization_failed"),
            (response({"error": "INVALID_CREDENTIALS", "error_description": SECRET}, 400), "b24_authorization_failed"),
            (response({"error": "NO_AUTH_FOUND", "error_description": SECRET}, 200), "b24_authorization_failed"),
            (response({"error": "ACCESS_DENIED", "error_description": SECRET}, 403), "b24_access_denied"),
            (response({"error": "INSUFFICIENT_SCOPE", "error_description": SECRET}, 400), "b24_access_denied"),
            (response({"error": "INSUFFICIENT_SCOPE", "error_description": SECRET}, 200), "b24_access_denied"),
            ((302, {"Location": WEBHOOK_URL}, b""), "b24_redirect_rejected"),
        ]:
            tx = QueueTransport([reply])
            self.assert_safe_error(expected_code, lambda t=tx: BitrixWebhookClient(
                PORTAL, WEBHOOK_URL, currency="RUB", timezone="Europe/Moscow", transport=t).fetch_snapshot())
            self.assertEqual(len(tx.requests), 1)

        with patch("machine_bridge.bitrix24.time.sleep"):
            net_tx = QueueTransport([URLError(WEBHOOK_URL)] * 3)
            self.assert_safe_error("b24_network_error", lambda: BitrixWebhookClient(
                PORTAL, WEBHOOK_URL, currency="RUB", timezone="Europe/Moscow", transport=net_tx).fetch_snapshot())
            self.assertEqual(len(net_tx.requests), 3)
            # Transient 503 + QUERY_LIMIT_EXCEEDED recover cleanly on webhook POSTs.
            recover_tx = QueueTransport([response({}, 503), response({"error": "QUERY_LIMIT_EXCEEDED"})]
                                        + keyset_rest(DEALS))
            recovered = BitrixWebhookClient(PORTAL, WEBHOOK_URL, currency="RUB",
                                            timezone="Europe/Moscow", transport=recover_tx).fetch_snapshot()
            self.assertEqual(len(recovered["deals"]), 9)
        oversized = QueueTransport([(200, {}, b"x" * (MAX_BODY + 1))])
        self.assert_safe_error("b24_response_too_large", lambda: BitrixWebhookClient(
            PORTAL, WEBHOOK_URL, currency="RUB", timezone="Europe/Moscow", transport=oversized).fetch_snapshot())

    def test_real_http_server_webhook_end_to_end(self):
        local = LocalPortal()
        self.addCleanup(local.close)
        url = f"{local.portal.origin}/rest/7/{WEBHOOK_SECRET}/"
        client = BitrixWebhookClient(local.portal.origin, url, currency="RUB",
                                     timezone="Europe/Moscow", loopback_http=True)
        with patch.dict(os.environ, {"HTTP_PROXY": "http://127.0.0.1:9",
                                     "HTTPS_PROXY": "http://127.0.0.1:9"}):
            snapshot = client.fetch_snapshot()
        result = publish_snapshot(self.root, "b24wh", snapshot)
        self.assertEqual(result["deal_count"], 9)
        self.assertEqual(Analyst(analytics_path(self.root, "b24wh")).query(QUESTIONS[0]["sql"])["rows"], [[8]])

        wrong_url = f"{local.portal.origin}/rest/7/wrongSecretCode_00/"
        bad_client = BitrixWebhookClient(local.portal.origin, wrong_url, currency="RUB",
                                         timezone="Europe/Moscow", loopback_http=True)
        self.assert_safe_error("b24_authorization_failed", bad_client.fetch_snapshot)

        local.portal.mode = "redirect"
        self.assert_safe_error("b24_redirect_rejected", client.fetch_snapshot)

    def test_fetch_stage_history_items_and_list_formats_and_guards(self):
        items_page_1 = [
            {"ID": "10", "OWNER_ID": "101", "CATEGORY_ID": "0", "STAGE_ID": "NEW",
             "CREATED_TIME": "2026-11-01T10:00:00+03:00"},
            {"ID": "11", "OWNER_ID": "106", "CATEGORY_ID": 3, "STAGE_ID": "DTL3_1:NEW",
             "CREATED_TIME": "2026-11-05T10:00:00+03:00"},
            # Redundant consecutive same-stage event on deal 101 is collapsed cleanly.
            {"ID": "12", "OWNER_ID": "101", "CATEGORY_ID": "", "STAGE_ID": "NEW",
             "CREATED_TIME": "2026-11-01T11:00:00+03:00"},
        ]
        items_page_2 = [
            {"ID": "15", "OWNER_ID": "101", "CATEGORY_ID": None, "STAGE_ID": "PREPARATION",
             "CREATED_TIME": "2026-11-02T10:00:00+03:00"},
            {"ID": "18", "OWNER_ID": "106", "CATEGORY_ID": "3", "STAGE_ID": "DTL3_3:WON",
             "CREATED_TIME": "2026-11-05T15:00:00+03:00"},
            {"ID": "20", "OWNER_ID": "101", "CATEGORY_ID": "3", "STAGE_ID": "DTL3_1:NEW",
             "CREATED_TIME": "2026-11-06T10:00:00+03:00"},
        ]
        with patch("machine_bridge.bitrix24.KEYSET_PAGE_SIZE", 3):
            tx = QueueTransport([
                response({"result": {"items": items_page_1}}),
                response({"result": {"items": items_page_2}}),
                response({"result": {"items": []}}),
            ])
            client = BitrixWebhookClient(PORTAL, WEBHOOK_URL, currency="RUB",
                                         timezone="Europe/Moscow", transport=tx)
            transitions = fetch_stage_history(client)
        self.assertEqual(len(tx.requests), 3)
        first_form = parse_qs(tx.requests[0][3].decode())
        second_form = parse_qs(tx.requests[1][3].decode())
        self.assertEqual(first_form["entityTypeId"], ["2"])
        self.assertEqual(first_form["order[ID]"], ["ASC"])
        self.assertEqual(first_form["select[]"], list(STAGE_HISTORY_FIELDS))
        self.assertEqual(first_form["start"], ["-1"])
        self.assertNotIn("filter[>ID]", first_form)
        self.assertEqual(second_form["filter[>ID]"], ["12"])
        self.assertEqual(transitions, [
            {"deal": "101", "seq": 0, "from_stage": None,
             "to_stage": {"pipeline_id": "0", "stage_id": "NEW"}, "changed_at": 1793516400},
            {"deal": "106", "seq": 0, "from_stage": None,
             "to_stage": {"pipeline_id": "3", "stage_id": "DTL3_1:NEW"}, "changed_at": 1793862000},
            {"deal": "101", "seq": 1,
             "from_stage": {"pipeline_id": "0", "stage_id": "NEW"},
             "to_stage": {"pipeline_id": "0", "stage_id": "PREPARATION"}, "changed_at": 1793602800},
            {"deal": "106", "seq": 1,
             "from_stage": {"pipeline_id": "3", "stage_id": "DTL3_1:NEW"},
             "to_stage": {"pipeline_id": "3", "stage_id": "DTL3_3:WON"}, "changed_at": 1793880000},
            {"deal": "101", "seq": 2,
             "from_stage": {"pipeline_id": "0", "stage_id": "PREPARATION"},
             "to_stage": {"pipeline_id": "3", "stage_id": "DTL3_1:NEW"}, "changed_at": 1793948400},
        ])

        # Direct list `{"result": [...]}` format on offset-mode OAuth client.
        token_path = self.root / "oauth" / "tokens.json"
        save_tokens(token_path, tokens())
        oauth_tx = QueueTransport([response({"result": items_page_1[:2], "total": 2})])
        oauth_client = BitrixClient(PORTAL, "cid", CLIENT_SECRET, CALLBACK, token_path,
                                    currency="RUB", timezone="Europe/Moscow",
                                    portal_pin=PIN, transport=oauth_tx)
        self.assertEqual(len(fetch_stage_history(oauth_client)), 2)

        # Guards: non-increasing ID, backwards timestamp, timezone mismatch, bad owner/stage, non-client.
        self.assert_safe_error("b24_settings_invalid", lambda: fetch_stage_history(object()))
        for bad_items, expected_code in [
            ([{"ID": "5", "OWNER_ID": "101", "CATEGORY_ID": "0", "STAGE_ID": "NEW",
               "CREATED_TIME": "2026-11-02T10:00:00+03:00"},
              {"ID": "5", "OWNER_ID": "101", "CATEGORY_ID": "0", "STAGE_ID": "WON",
               "CREATED_TIME": "2026-11-03T10:00:00+03:00"}], "b24_invalid_pagination"),
            ([{"ID": "5", "OWNER_ID": "101", "CATEGORY_ID": "0", "STAGE_ID": "NEW",
               "CREATED_TIME": "2026-11-03T10:00:00+03:00"},
              {"ID": "6", "OWNER_ID": "101", "CATEGORY_ID": "0", "STAGE_ID": "WON",
               "CREATED_TIME": "2026-11-02T10:00:00+03:00"}], "b24_invalid_dates"),
            ([{"ID": "5", "OWNER_ID": "101", "CATEGORY_ID": "0", "STAGE_ID": "NEW",
               "CREATED_TIME": "2026-11-03T10:00:00Z"}], "b24_timezone_mismatch"),
            ([{"ID": "0", "OWNER_ID": "101", "CATEGORY_ID": "0", "STAGE_ID": "NEW",
               "CREATED_TIME": "2026-11-03T10:00:00+03:00"}], "b24_invalid_response"),
            ([{"ID": "5", "OWNER_ID": "0", "CATEGORY_ID": "0", "STAGE_ID": "NEW",
               "CREATED_TIME": "2026-11-03T10:00:00+03:00"}], "b24_invalid_response"),
            ([{"ID": "5", "OWNER_ID": "101", "CATEGORY_ID": "0", "STAGE_ID": "BAD\nSTAGE",
               "CREATED_TIME": "2026-11-03T10:00:00+03:00"}], "b24_invalid_response"),
        ]:
            err_client = BitrixWebhookClient(
                PORTAL, WEBHOOK_URL, currency="RUB", timezone="Europe/Moscow",
                transport=QueueTransport([response({"result": {"items": bad_items}})]))
            self.assert_safe_error(expected_code, lambda c=err_client: fetch_stage_history(c))
        empty_hist_client = BitrixWebhookClient(
            PORTAL, WEBHOOK_URL, currency="RUB", timezone="Europe/Moscow",
            transport=QueueTransport([response({"result": {"items": []}})]))
        self.assertEqual(fetch_stage_history(empty_hist_client), [])
        bad_wrapper_client = BitrixWebhookClient(
            PORTAL, WEBHOOK_URL, currency="RUB", timezone="Europe/Moscow",
            transport=QueueTransport([response({"result": {"unexpected": []}})]))
        self.assert_safe_error("b24_invalid_response", lambda: fetch_stage_history(bad_wrapper_client))
        with patch("machine_bridge.bitrix24.MAX_STAGE_HISTORY", 1):
            overflow_client = BitrixWebhookClient(
                PORTAL, WEBHOOK_URL, currency="RUB", timezone="Europe/Moscow",
                transport=QueueTransport([response({"result": {"items": items_page_1[:2]}})]))
            self.assert_safe_error("b24_snapshot_too_large", lambda: fetch_stage_history(overflow_client))


class BindingAndLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def assert_safe_error(self, code, operation):
        with self.assertRaises(BridgeError) as captured:
            operation()
        exc = captured.exception
        self.assertEqual((exc.code, str(exc)), (code, code))
        self.assertIsNone(exc.__cause__)
        self.assertIsNone(exc.__context__)
        for marker in (SECRET, WEBHOOK_SECRET, CLIENT_SECRET):
            self.assertNotIn(marker, repr(exc))

    def webhook_settings(self, **overrides):
        base = {
            "version": 1,
            "portal": "https://b24-demo01.bitrix24.ru/",
            "portal_pin": {"member_id": "10000001", "domain": "b24-demo01.bitrix24.ru"},
            "auth_type": "webhook",
            "currency": "RUB",
            "source_timezone": "Europe/Moscow",
        }
        base.update(overrides)
        return base

    def oauth_settings(self, **overrides):
        base = {
            "version": 1,
            "portal": PORTAL,
            "portal_pin": dict(PIN),
            "auth_type": "oauth",
            "currency": "RUB",
            "source_timezone": "Europe/Moscow",
            "client_id": "local.app.123",
            "redirect_uri": CALLBACK,
        }
        base.update(overrides)
        return base

    def test_load_b24_settings_normalizes_and_validates(self):
        wh = load_b24_settings(self.webhook_settings())
        self.assertEqual(wh, {
            "version": 1,
            "portal": "https://b24-demo01.bitrix24.ru",
            "portal_pin": {"member_id": "10000001", "domain": "b24-demo01.bitrix24.ru"},
            "auth_type": "webhook",
            "currency": "RUB",
            "source_timezone": "Europe/Moscow",
            "pagination": "keyset",
        })
        self.assertEqual(load_b24_settings(wh), wh)

        oa = load_b24_settings(self.oauth_settings(pagination="offset"))
        self.assertEqual(oa["pagination"], "offset")
        self.assertEqual(oa["oauth_endpoint"], OAUTH_ENDPOINT)
        self.assertEqual(load_b24_settings(oa), oa)

        for broken, code in [
            (None, "b24_settings_invalid"),
            (self.webhook_settings(version=2), "b24_settings_invalid"),
            (self.webhook_settings(version=True), "b24_settings_invalid"),
            (self.webhook_settings(auth_type="basic"), "b24_settings_invalid"),
            (self.webhook_settings(pagination="cursor"), "b24_settings_invalid"),
            (self.webhook_settings(webhook_url=WEBHOOK_URL), "b24_settings_invalid"),
            (self.webhook_settings(client_id="x"), "b24_settings_invalid"),
            ({k: v for k, v in self.oauth_settings().items() if k != "client_id"}, "b24_settings_invalid"),
            (self.webhook_settings(currency="CNY"), "b24_unsupported_currency"),
            (self.webhook_settings(source_timezone="Bad/Zone"), "b24_invalid_timezone"),
            (self.webhook_settings(portal="http://b24-demo01.bitrix24.ru"), "b24_invalid_portal"),
            (self.webhook_settings(portal_pin={"member_id": "10000001", "domain": HOST}), "b24_portal_mismatch"),
        ]:
            with self.subTest(code=code):
                self.assert_safe_error(code, lambda b=broken: load_b24_settings(b))

    def test_bind_and_sync_webhook_lifecycle_and_secret_rotation(self):
        self.assert_safe_error("b24_not_bound", lambda: sync_bitrix24(self.root, "nfr"))
        # Auto-derives portal_pin = {"member_id": "webhook-7", "domain": ...} when omitted!
        settings_no_pin = {
            "version": 1,
            "portal": "https://b24-demo01.bitrix24.ru",
            "auth_type": "webhook",
            "currency": "RUB",
            "source_timezone": "Europe/Moscow",
        }
        wh_url = f"https://b24-demo01.bitrix24.ru/rest/7/{WEBHOOK_SECRET}/"
        creds = {"version": 1, "auth_type": "webhook", "webhook_url": wh_url}
        bound = bind_bitrix24(self.root, "nfr", settings_no_pin, creds)
        self.assertEqual(bound, {
            "ok": True, "bound": True, "tenant": "nfr",
            "auth_type": "webhook", "pagination": "keyset",
        })
        private = self.root / "private" / "nfr"
        b24_doc = json.loads((private / BINDING_FILE).read_text())
        self.assertEqual(b24_doc["portal_pin"], {"member_id": "webhook-7", "domain": "b24-demo01.bitrix24.ru"})
        self.assertNotIn(WEBHOOK_SECRET, (private / BINDING_FILE).read_text())
        self.assertEqual(stat.S_IMODE((private / BINDING_FILE).stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((private / CREDENTIALS_FILE).stat().st_mode), 0o600)

        # sync_bitrix24 works even while runtime._lock(private) is held (as in runtime.run_once!).
        with runtime_lock(private):
            summary = sync_bitrix24(self.root, "nfr", transport=QueueTransport(keyset_rest(DEALS)))
        self.assertEqual(summary["deal_count"], 9)
        self.assertEqual(summary["source"], SOURCE)
        db = analytics_path(self.root, "nfr")
        self.assertEqual(verify_analytics(db)["source"], SOURCE)
        with closing(sqlite3.connect(db)) as conn:
            keys_before = conn.execute("SELECT deal_key FROM deals ORDER BY deal_key").fetchall()

        # Rotate webhook secret (even under a new user_id=9) while preserving pinned portal_pin:
        # deal_key pseudonyms stay 100% identical!
        rotated_creds = {
            "version": 1, "auth_type": "webhook",
            "webhook_url": "https://b24-demo01.bitrix24.ru/rest/9/rotatedWebhook_11223344/",
        }
        bind_bitrix24(self.root, "nfr", b24_doc, rotated_creds)
        sync_bitrix24(self.root, "nfr", transport=QueueTransport(keyset_rest(DEALS)))
        with closing(sqlite3.connect(db)) as conn:
            keys_after = conn.execute("SELECT deal_key FROM deals ORDER BY deal_key").fetchall()
        self.assertEqual(keys_before, keys_after)

        # Updating pagination requires update=True; immutable identity always rejects change.
        self.assert_safe_error("b24_binding_mismatch", lambda: bind_bitrix24(
            self.root, "nfr", {**b24_doc, "pagination": "offset"}, rotated_creds))
        updated = bind_bitrix24(self.root, "nfr", {**b24_doc, "pagination": "offset"},
                                rotated_creds, update=True)
        self.assertEqual(updated["pagination"], "offset")
        for field, bad_val in [
            ("currency", "USD"),
            ("source_timezone", "UTC"),
            ("portal", PORTAL),
        ]:
            mutated = copy.deepcopy(b24_doc)
            mutated[field] = bad_val
            if field == "portal":
                mutated["portal_pin"] = dict(PIN)
                bad_creds = {"version": 1, "auth_type": "webhook", "webhook_url": WEBHOOK_URL}
            else:
                bad_creds = rotated_creds
            self.assert_safe_error("b24_binding_mismatch", lambda m=mutated, c=bad_creds: bind_bitrix24(
                self.root, "nfr", m, c, update=True))

    def test_bind_and_sync_oauth_rotates_tokens_in_b24_auth_json(self):
        local = LocalPortal()
        self.addCleanup(local.close)
        pin = {"member_id": MEMBER, "domain": "127.0.0.1"}
        settings = {
            "version": 1,
            "portal": local.portal.origin,
            "portal_pin": pin,
            "auth_type": "oauth",
            "currency": "RUB",
            "source_timezone": "Europe/Moscow",
            "client_id": "local.app.123",
            "redirect_uri": CALLBACK,
            "oauth_endpoint": local.portal.origin + "/oauth/token/",
        }
        initial_tokens = exchange_code(
            local.portal.origin, "local.app.123", CLIENT_SECRET, CALLBACK, "code",
            oauth_endpoint=local.portal.origin + "/oauth/token/", transport=_stdlib_transport)
        creds = {
            "version": 1,
            "auth_type": "oauth",
            "client_secret": CLIENT_SECRET,
            "tokens": initial_tokens,
        }
        bound = bind_bitrix24(self.root, "b24oa", settings, creds, loopback_http=True)
        self.assertEqual(bound, {
            "ok": True, "bound": True, "tenant": "b24oa",
            "auth_type": "oauth", "pagination": "keyset",
        })
        # Expire portal's access token so sync_bitrix24 rotates refresh_token inside b24-auth.json!
        local.portal.access = "expired-on-server"
        result = sync_bitrix24(self.root, "b24oa", loopback_http=True)
        self.assertEqual(result["deal_count"], 9)
        auth_file = self.root / "private" / "b24oa" / CREDENTIALS_FILE
        saved_auth = json.loads(auth_file.read_text())
        self.assertEqual(saved_auth["version"], 1)
        self.assertEqual(saved_auth["auth_type"], "oauth")
        self.assertEqual(saved_auth["client_secret"], CLIENT_SECRET)
        self.assertEqual(saved_auth["tokens"]["access_token"], "access-new-1")
        self.assertEqual(saved_auth["tokens"]["refresh_token"], "refresh-new-1")
        self.assertNotIn("tokens.json", [p.name for p in auth_file.parent.iterdir()])

        # Ambiguous refresh during sync_bitrix24 leaves refresh_pending=True in b24-auth.json;
        # re-binding fresh tokens clears it and restores sync.
        fail_tx = QueueTransport([response({"error": "expired_token"}, 401), TimeoutError(SECRET)])
        self.assert_safe_error("b24_reauthorization_required",
                               lambda: sync_bitrix24(self.root, "b24oa", transport=fail_tx, loopback_http=True))
        self.assertTrue(json.loads(auth_file.read_text())["tokens"]["refresh_pending"])
        blocked_tx = QueueTransport([response({"error": "expired_token"}, 401)])
        self.assert_safe_error("b24_reauthorization_required",
                               lambda: sync_bitrix24(self.root, "b24oa", transport=blocked_tx, loopback_http=True))
        self.assertEqual(len(blocked_tx.requests), 1)
        fresh_tokens = exchange_code(
            local.portal.origin, "local.app.123", CLIENT_SECRET, CALLBACK, "code",
            oauth_endpoint=local.portal.origin + "/oauth/token/", transport=_stdlib_transport)
        bind_bitrix24(self.root, "b24oa", settings,
                      {"version": 1, "auth_type": "oauth", "client_secret": CLIENT_SECRET, "tokens": fresh_tokens},
                      loopback_http=True)
        self.assertNotIn("refresh_pending", json.loads(auth_file.read_text())["tokens"])
        self.assertEqual(sync_bitrix24(self.root, "b24oa", loopback_http=True)["deal_count"], 9)

    def test_bind_refuses_foreign_tenant_state(self):
        settings = self.webhook_settings()
        creds = {
            "version": 1, "auth_type": "webhook",
            "webhook_url": f"https://b24-demo01.bitrix24.ru/rest/1/{WEBHOOK_SECRET}/",
        }
        for index, foreign_file in enumerate(("worker.json", "tokens.json", "manual.json",
                                              "claim-pending.json", "onec.json", "onec-auth.json")):
            tenant = f"used{index}"
            private = private_directory(self.root, tenant)
            write_private_json(private / foreign_file, {"v": 1})
            self.assert_safe_error("b24_tenant_in_use",
                                   lambda t=tenant: bind_bitrix24(self.root, t, settings, creds))

        # Incompatible runtime.json mode (e.g. "live" or "manual") is rejected; mode == "bitrix24" is allowed.
        p_live = private_directory(self.root, "rtlive")
        write_private_json(p_live / "runtime.json",
                           {"schema_version": 1, "tenant": "rtlive", "mode": "live", "interval_seconds": 900})
        self.assert_safe_error("b24_tenant_in_use",
                               lambda: bind_bitrix24(self.root, "rtlive", settings, creds))

        p_b24 = private_directory(self.root, "rtb24")
        write_private_json(p_b24 / "runtime.json",
                           {"schema_version": 1, "tenant": "rtb24", "mode": "bitrix24", "interval_seconds": 900})
        self.assertTrue(bind_bitrix24(self.root, "rtb24", settings, creds)["bound"])

        # Pre-existing analytics SQLite database without b24.json is rejected.
        publish_snapshot(self.root, "existingdb", fetch_snapshot(self.root, DEALS))
        self.assert_safe_error("b24_tenant_in_use",
                               lambda: bind_bitrix24(self.root, "existingdb", settings, creds))

        # Invalid tenant name is rejected with b24_invalid_tenant.
        self.assert_safe_error("b24_invalid_tenant",
                               lambda: bind_bitrix24(self.root, "../bad", settings, creds))
        self.assert_safe_error("b24_invalid_tenant",
                               lambda: sync_bitrix24(self.root, "../bad"))


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.snapshot = fetch_snapshot(self.root, DEALS)

    def rows(self, sql, tenant="b24"):
        with closing(sqlite3.connect(analytics_path(self.root, tenant))) as connection:
            return connection.execute(sql).fetchall()

    def assert_publication_error(self, code, snapshot, tenant="b24"):
        with self.assertRaises(BridgeError) as caught:
            publish_snapshot(self.root, tenant, snapshot)
        self.assertEqual((caught.exception.code, str(caught.exception)), (code, code))
        self.assertIsNone(caught.exception.__cause__)
        self.assertIsNone(caught.exception.__context__)

    def test_publication_uses_canonical_schema_bitrix24_source_private_hmac_and_share(self):
        self.assertEqual(portal_scope(MEMBER, HOST), f"{MEMBER}\0{HOST}")
        for bad_member, bad_domain in [("", HOST), ("a\0b", HOST), ("Имя", HOST),
                                       (MEMBER, ""), (MEMBER, "https://" + HOST), (MEMBER, "a\0b.ru")]:
            with self.assertRaises(BridgeError) as err:
                portal_scope(bad_member, bad_domain)
            self.assertEqual(err.exception.code, "b24_invalid_portal_pin")
        result = publish_snapshot(self.root, "b24", self.snapshot)
        self.assertEqual(result, {"status": "published", "schema_version": "1", "source": "bitrix24",
                                  "snapshot_at": self.snapshot["snapshot_at"], "currency": "RUB",
                                  "deal_count": 9, "pipeline_count": 2, "stage_count": 10, "unknown_close_dates": 1})
        self.assertEqual(self.rows("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"),
                         [("deals",), ("pipelines",), ("snapshot_info",), ("stages",)])
        info = self.rows("SELECT * FROM snapshot_info")[0]
        self.assertEqual((info[0], info[1], info[2], info[4], info[5], info[6]),
                         ("1", "bitrix24", self.snapshot["snapshot_at"], "Europe/Moscow", "RUB", 9))
        self.assertEqual(datetime.strptime(info[3], "%Y-%m-%dT%H:%M:%SZ").year, datetime.now().year)
        self.assertEqual(self.rows("PRAGMA foreign_key_check"), [])
        self.assertEqual(self.rows("SELECT outcome, COUNT(*) FROM deals JOIN stages USING(stage_key) "
                                   "GROUP BY outcome ORDER BY outcome"), [("lost", 4), ("open", 3), ("won", 2)])
        self.assertEqual(self.rows("SELECT COUNT(*) FROM deals WHERE closed_at IS NULL"), [(4,)])
        key = (self.root / "private" / "b24" / "identity.key").read_bytes()
        self.assertEqual(len(key), 32)

        def expected(kind, *ids):
            scope = portal_scope(MEMBER, HOST)
            message = "\0".join(["machine-bridge-bitrix24-v1", "b24", scope, kind, *ids]).encode()
            digest = kind + "_" + hmac.new(key, message, hashlib.sha256).hexdigest()
            self.assertEqual(digest, pseudonym_key(key, "bitrix24", "b24", scope, kind, *ids))
            return digest

        self.assertEqual(self.rows("SELECT pipeline_key, pipeline_label FROM pipelines ORDER BY pipeline_key"),
                         sorted([(expected("p", "0"), "Pipeline " + expected("p", "0")[2:14]),
                                 (expected("p", "3"), "Pipeline " + expected("p", "3")[2:14])]))
        self.assertEqual(self.rows(
            "SELECT stage_key, stage_label, sort_order, outcome FROM stages WHERE pipeline_key='"
            + expected("p", "3") + "' ORDER BY sort_order"), [
            (expected("s", "3", "DTL3_1:NEW"), "Stage " + expected("s", "3", "DTL3_1:NEW")[2:14], 10, "open"),
            (expected("s", "3", "UC_9QH8I1"), "Stage " + expected("s", "3", "UC_9QH8I1")[2:14], 20, "open"),
            (expected("s", "3", "DTL3_3:WON"), "Stage " + expected("s", "3", "DTL3_3:WON")[2:14], 30, "won"),
            (expected("s", "3", "DTL3_5:LOSE"), "Stage " + expected("s", "3", "DTL3_5:LOSE")[2:14], 35, "lost"),
            (expected("s", "3", "DTL3_4:LOSE"), "Stage " + expected("s", "3", "DTL3_4:LOSE")[2:14], 40, "lost")])
        self.assertEqual(self.rows("SELECT deal_key, pipeline_key, stage_key, created_at, updated_at, closed_at, "
                                   "budget_minor, currency FROM deals WHERE deal_key='" + expected("d", "101") + "'"), [(
            expected("d", "101"), expected("p", "0"), expected("s", "0", "NEW"), 1793516400, 1793602800, None, 100010, "RUB")])
        for directory in ("analytics", "private"):
            for path in (self.root / directory).rglob("*"):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700 if path.is_dir() else 0o600, path)
                if path.is_file():
                    for marker in (SECRET, MEMBER, "DTL3_3:WON", "PREPARATION", "bitrix24.ru", "access-old"):
                        self.assertNotIn(marker.encode(), path.read_bytes(), (path, marker))
        self.assertEqual(sorted(p.name for p in (self.root / "private" / "b24").iterdir()), [".publish.lock", "identity.key"])
        self.assertEqual(sorted(p.name for p in (self.root / "analytics").iterdir()), ["b24.sqlite3"])
        database = analytics_path(self.root, "b24")
        analyst = Analyst(database)
        self.assertEqual(analyst.info(), {
            "schema_version": "1", "source": "bitrix24", "snapshot_at": self.snapshot["snapshot_at"],
            "loaded_at": info[3], "source_timezone": "Europe/Moscow", "currency": "RUB", "deal_count": 9})
        self.assertEqual(sorted(path.name for path in self.root.iterdir()), ["analytics", "fetch", "private"])

        # Verify share.verify_analytics, share.publish_share, and Analyst over shared DB!
        verified = verify_analytics(database)
        self.assertEqual(verified["source"], "bitrix24")
        self.assertEqual(verified["deal_count"], 9)
        share_dir = self.root / "reader-share"
        shared = publish_share(self.root, "b24", share_dir)
        self.assertEqual((shared["status"], shared["source"], shared["deal_count"]),
                         ("published", "bitrix24", 9))
        shared_analyst = Analyst(share_dir / "analytics.sqlite3")
        self.assertEqual([shared_analyst.query(q["sql"])["rows"] for q in QUESTIONS], BEFORE)

    def test_three_control_questions_before_and_after_deal_change(self):
        publish_snapshot(self.root, "b24", self.snapshot)
        analyst = Analyst(analytics_path(self.root, "b24"))
        self.assertEqual([analyst.query(q["sql"])["rows"] for q in QUESTIONS], BEFORE)
        keys_before = dict((minor, key) for key, minor in self.rows("SELECT deal_key, budget_minor FROM deals"))
        moved = copy.deepcopy(DEALS)
        moved[0].update(STAGE_ID="WON", STAGE_SEMANTIC_ID="S", CLOSED="Y", CLOSEDATE="2026-11-06T00:00:00+03:00",
                        DATE_MODIFY="2026-11-07T12:00:00+03:00")
        moved.pop(4)
        changed = fetch_snapshot(self.root, moved)
        publish_snapshot(self.root, "b24", changed)
        self.assertEqual([analyst.query(q["sql"])["rows"] for q in QUESTIONS], AFTER)
        self.assertEqual(analyst.query("SELECT SUM(budget_minor) FROM deals")["rows"], [[1631016]])
        keys_after = dict((minor, key) for key, minor in self.rows("SELECT deal_key, budget_minor FROM deals"))
        self.assertEqual((len(keys_after), keys_after[100010]), (8, keys_before[100010]))
        self.assertNotIn(keys_before[75050], set(keys_after.values()))
        self.assertEqual(analyst.query("SELECT outcome, COUNT(*) FROM deals JOIN stages USING(stage_key) "
                                       "WHERE budget_minor=100010")["rows"], [["won", 1]])
        self.assertEqual(analyst.info()["snapshot_at"], changed["snapshot_at"])
        publish_snapshot(self.root, "b24", self.snapshot)
        self.assertEqual([analyst.query(q["sql"])["rows"] for q in QUESTIONS], BEFORE)
        self.assertEqual(self.rows("SELECT deal_key FROM deals ORDER BY deal_key"),
                         sorted((k,) for k in keys_before.values()))
        publish_snapshot(self.root, "b24", fetch_snapshot(self.root, []))
        self.assertEqual((self.rows("SELECT COUNT(*) FROM deals"), self.rows("SELECT COUNT(*) FROM pipelines")),
                         ([(0,)], [(2,)]))
        self.assertEqual([analyst.query(q["sql"])["rows"] for q in QUESTIONS], [[[0]], [], []])

    def test_failed_publication_preserves_previous_database(self):
        publish_snapshot(self.root, "b24", self.snapshot)
        database = analytics_path(self.root, "b24")
        before, previous = database.read_bytes(), Analyst(database).info()
        for target, error in [("machine_bridge.core._write_database", sqlite3.OperationalError(SECRET)),
                              ("machine_bridge.core.os.replace", OSError(SECRET)),
                              ("machine_bridge.core.private_directory", OSError(SECRET)),
                              ("machine_bridge.bitrix24._publish_validated", BridgeError("unsafe_state_path"))]:
            with self.subTest(target=target), patch(target, side_effect=error):
                self.assert_publication_error("b24_publication_failed", self.snapshot)
            self.assertEqual(database.read_bytes(), before)
            self.assertEqual(sorted(p.name for p in (self.root / "analytics").iterdir()), ["b24.sqlite3"])
            self.assertEqual(Analyst(database).info(), previous)
        with patch("machine_bridge.bitrix24._tenant", side_effect=BridgeError("invalid_tenant")):
            self.assert_publication_error("b24_invalid_tenant", self.snapshot)
        (self.root / "analytics" / "linked.sqlite3").symlink_to(database)
        self.assert_publication_error("b24_publication_failed", self.snapshot, tenant="linked")
        self.assertEqual(database.read_bytes(), before)

    def test_publish_rejects_tampered_snapshots_and_bad_tenants(self):
        publish_snapshot(self.root, "b24", self.snapshot)
        before = analytics_path(self.root, "b24").read_bytes()
        first = self.snapshot["deals"][0]

        def mutate(function):
            snapshot = copy.deepcopy(self.snapshot)
            function(snapshot)
            return snapshot

        cases = [
            (lambda s: s.update(complete=False), "b24_incomplete_snapshot"),
            (lambda s: s.update(complete=1), "b24_incomplete_snapshot"),
            (lambda s: s.update(source="amocrm"), "b24_invalid_snapshot"),
            (lambda s: s.update(source="manual"), "b24_invalid_snapshot"),
            (lambda s: s.update(name=SECRET), "b24_invalid_snapshot"),
            (lambda s: s.pop("portal"), "b24_invalid_snapshot"),
            (lambda s: s["portal"].update(account_id=1), "b24_invalid_snapshot"),
            (lambda s: s["portal"].update(member_id="Имя"), "b24_invalid_snapshot"),
            (lambda s: s["portal"].update(domain="https://" + HOST), "b24_invalid_snapshot"),
            (lambda s: s.update(snapshot_at="2026-11-10T14:25:00+03:00"), "b24_invalid_dates"),
            (lambda s: s.update(snapshot_at="2026-02-30T12:00:00Z"), "b24_invalid_dates"),
            (lambda s: s.update(currency="BTC"), "b24_unsupported_currency"),
            (lambda s: s.update(timezone="RAWSECRET"), "b24_invalid_timezone"),
            (lambda s: s.update(timezone=None), "b24_invalid_timezone"),
            (lambda s: s["deals"].append(copy.deepcopy(first)), "b24_duplicate_id"),
            (lambda s: s["pipelines"].append(copy.deepcopy(s["pipelines"][0])), "b24_duplicate_id"),
            (lambda s: s["pipelines"][0]["stages"].append(copy.deepcopy(s["pipelines"][0]["stages"][0])), "b24_duplicate_id"),
            (lambda s: s["deals"][0].update(stage_id="UNKNOWN"), "b24_broken_reference"),
            (lambda s: s["deals"][0].update(pipeline_id="3"), "b24_broken_reference"),
            (lambda s: s["deals"][0].update(name=SECRET), "b24_invalid_snapshot"),
            (lambda s: s["deals"][0].pop("closed_at"), "b24_invalid_snapshot"),
            (lambda s: s["deals"][0].update(closed_at=1793491200), "b24_invalid_dates"),
            (lambda s: s["deals"][0].update(updated_at=1793491200), "b24_invalid_dates"),
            (lambda s: s["deals"][0].update(created_at=946684799), "b24_invalid_dates"),
            (lambda s: s["deals"][0].update(created_at=1793516400.0), "b24_invalid_dates"),
            (lambda s: s["deals"][0].update(budget_minor=0.01), "b24_invalid_money"),
            (lambda s: s["deals"][0].update(budget_minor=-1), "b24_invalid_money"),
            (lambda s: s["deals"][0].update(budget_minor=2 ** 63), "b24_invalid_money"),
            (lambda s: s["deals"].append(dict(first, id="900", budget_minor=2 ** 63 - 1)), "b24_invalid_money"),
            (lambda s: s["pipelines"][0].update(stages=[]), "b24_invalid_snapshot"),
            (lambda s: s["pipelines"][0]["stages"][0].update(outcome=SECRET), "b24_invalid_snapshot"),
            (lambda s: s["pipelines"][0]["stages"][0].update(sort_order=True), "b24_invalid_snapshot"),
            (lambda s: s["deals"][0].update(id="01"), "b24_invalid_snapshot"),
            (lambda s: s["deals"][0].update(id=101), "b24_invalid_snapshot"),
            (lambda s: s.update(deals=[dict(first, id=str(i)) for i in range(100001)]), "b24_snapshot_too_large"),
            (lambda s: s.update(pipelines=[{"id": str(i), "stages": [dict(s["pipelines"][0]["stages"][0])]}
                                           for i in range(101)]), "b24_snapshot_too_large"),
        ]
        for function, code in cases:
            with self.subTest(code=code):
                self.assert_publication_error(code, mutate(function))
        for broken in [None, [], SECRET, {}, self.snapshot["deals"]]:
            self.assert_publication_error("b24_invalid_snapshot", broken)
        self.assertEqual(analytics_path(self.root, "b24").read_bytes(), before)
        for tenant in ["", "UPPER", "a" * 49, "1abc", "a b", None, 5, "../b24"]:
            with self.subTest(tenant=tenant):
                self.assert_publication_error("b24_invalid_tenant", self.snapshot, tenant)
        self.assertEqual(sorted(p.name for p in (self.root / "analytics").iterdir()), ["b24.sqlite3"])

    def test_tenant_and_portal_scope_separate_identities(self):
        publish_snapshot(self.root, "one", self.snapshot)
        publish_snapshot(self.root, "two", self.snapshot)
        (self.root / "private" / "two" / "identity.key").write_bytes(
            (self.root / "private" / "one" / "identity.key").read_bytes())
        (self.root / "private" / "two" / "identity.key").chmod(0o600)
        publish_snapshot(self.root, "two", self.snapshot)
        rows_one = self.rows("SELECT deal_key FROM deals ORDER BY deal_key", "one")
        self.assertNotEqual(self.rows("SELECT deal_key FROM deals ORDER BY deal_key", "two"), rows_one)
        foreign_member = copy.deepcopy(self.snapshot)
        foreign_member["portal"]["member_id"] = OTHER_MEMBER
        publish_snapshot(self.root, "one", foreign_member)
        rows_foreign_member = self.rows("SELECT deal_key FROM deals ORDER BY deal_key", "one")
        self.assertNotEqual(rows_foreign_member, rows_one)
        foreign_domain = copy.deepcopy(self.snapshot)
        foreign_domain["portal"]["domain"] = "other.bitrix24.ru"
        publish_snapshot(self.root, "one", foreign_domain)
        rows_foreign_domain = self.rows("SELECT deal_key FROM deals ORDER BY deal_key", "one")
        self.assertNotEqual(rows_foreign_domain, rows_one)
        self.assertNotEqual(rows_foreign_domain, rows_foreign_member)
        self.assertEqual(Analyst(analytics_path(self.root, "two")).query("SELECT COUNT(*) FROM deals")["rows"], [[9]])


@unittest.skipUnless(HAS_MCP, "Install the optional MCP dependency")
class MCPTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        publish_snapshot(self.root, "b24", fetch_snapshot(self.root, DEALS))
        self.database = analytics_path(self.root, "b24")

    async def check(self, client, expected):
        schema = await client.call_tool("bridge_schema", {})
        self.assertFalse(schema.is_error)
        self.assertEqual(schema.structured_content["snapshot"]["source"], "bitrix24")
        encoded = json.dumps(schema.structured_content)
        for marker in (SECRET, MEMBER, HOST, "DTL3_3:WON", "PREPARATION"):
            self.assertNotIn(marker, encoded)
        for question, rows in zip(QUESTIONS, expected):
            answer = await client.call_tool("bridge_query", {"sql": question["sql"]})
            self.assertFalse(answer.is_error)
            self.assertEqual(answer.structured_content["rows"], rows)
            self.assertFalse(answer.structured_content["truncated"])
        denied = await client.call_tool("bridge_query", {"sql": "SELECT readfile('/etc/passwd')"})
        self.assertTrue(denied.is_error)
        self.assertNotIn("root:", json.dumps([x.model_dump() for x in denied.content]))

    async def test_same_three_answers_in_memory_and_stdio_before_and_after_change(self):
        async with Client(build_server(self.database), read_timeout_seconds=10) as client:
            await self.check(client, BEFORE)
            unbound = await client.call_tool("bridge_query", {"sql": "SELECT COUNT(*) FROM deals", "database": "/etc/passwd"})
            self.assertEqual(unbound.structured_content["rows"], [[9]])
        parameters = StdioServerParameters(command=sys.executable, args=[
            "-m", "machine_bridge", "mcp", "--database", str(self.database)],
            env={"PYTHONPATH": str(Path(__file__).parents[1] / "src")})
        async with Client(parameters, read_timeout_seconds=10) as client:
            await self.check(client, BEFORE)
        moved = copy.deepcopy(DEALS)
        moved[0].update(STAGE_ID="WON", STAGE_SEMANTIC_ID="S", CLOSED="Y",
                        CLOSEDATE="2026-11-06T00:00:00+03:00", DATE_MODIFY="2026-11-07T12:00:00+03:00")
        moved.pop(4)
        publish_snapshot(self.root, "b24", fetch_snapshot(self.root, moved))
        async with Client(build_server(self.database), read_timeout_seconds=10) as client:
            await self.check(client, AFTER)


class BitrixLiveDiscoveryRegressionTests(unittest.TestCase):
    def test_stage_list_without_semantics_enriches_apology_and_custom_failed_via_status_list(self):
        def transport(method, url, headers, body, timeout, max_body):
            if url.endswith("crm.dealcategory.default.get.json"):
                return response({"result": {"ID": 0, "NAME": "Общая воронка"}})
            if url.endswith("crm.dealcategory.list.json"):
                return response({"result": [{"ID": "1", "NAME": "B2B"}]})
            if url.endswith("crm.dealcategory.stage.list.json"):
                if b"ID=1" in (body or b""):
                    return response({"result": [
                        {"STATUS_ID": "C1:NEW", "SORT": 10},
                        {"STATUS_ID": "C1:WON", "SORT": 20},
                        {"STATUS_ID": "C1:UC_CUSTOM_FAIL", "SORT": 30},
                    ]})
                return response({"result": [
                    {"STATUS_ID": "NEW", "SORT": 10},
                    {"STATUS_ID": "WON", "SORT": 60},
                    {"STATUS_ID": "LOSE", "SORT": 70},
                    {"STATUS_ID": "APOLOGY", "SORT": 80},
                ]})
            if url.endswith("crm.status.list.json"):
                if b"DEAL_STAGE_1" in (body or b""):
                    return response({"result": [
                        {"STATUS_ID": "C1:NEW", "SEMANTICS": None},
                        {"STATUS_ID": "C1:WON", "SEMANTICS": "S"},
                        {"STATUS_ID": "C1:UC_CUSTOM_FAIL", "SEMANTICS": "F"},
                    ]})
                return response({"result": [
                    {"STATUS_ID": "NEW", "SEMANTICS": None},
                    {"STATUS_ID": "WON", "SEMANTICS": "S"},
                    {"STATUS_ID": "LOSE", "SEMANTICS": "F"},
                    {"STATUS_ID": "APOLOGY", "SEMANTICS": "F"},
                ]})
            if url.endswith("crm.deal.list.json"):
                return response({"result": [
                    deal(1, 0, "APOLOGY", "F", "0.00", "2026-12-12T11:13:48+03:00",
                         "2026-12-12T11:13:48+03:00", "2026-12-12T03:00:00+03:00", "Y"),
                    deal(2, 1, "C1:WON", "S", "5000.00", "2026-12-12T11:13:48+03:00",
                         "2026-12-12T11:13:48+03:00", "2026-12-12T03:00:00+03:00", "Y"),
                    deal(3, 1, "C1:UC_CUSTOM_FAIL", "F", "1000.00", "2026-12-12T11:13:48+03:00",
                         "2026-12-12T11:13:48+03:00", "2026-12-12T03:00:00+03:00", "Y"),
                ], "total": 0})
            return 404, {}, b""

        client = BitrixWebhookClient(
            ORIGIN,
            WEBHOOK_URL,
            currency="RUB",
            timezone="Europe/Moscow",
            portal_pin={"member_id": MEMBER, "domain": HOST},
            transport=transport,
        )
        snap = client.fetch_snapshot()
        outcomes = {
            (p["id"], s["id"]): s["outcome"]
            for p in snap["pipelines"]
            for s in p["stages"]
        }
        self.assertEqual(outcomes[("0", "APOLOGY")], "lost")
        self.assertEqual(outcomes[("1", "C1:WON")], "won")
        self.assertEqual(outcomes[("1", "C1:UC_CUSTOM_FAIL")], "lost")
        self.assertEqual(len(snap["deals"]), 3)


if __name__ == "__main__":
    unittest.main()
