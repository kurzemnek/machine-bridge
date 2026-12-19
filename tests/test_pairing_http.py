"""Real loopback HTTP pairing; amoCRM upstream is entirely synthetic."""
import base64
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import hmac
from http.client import HTTPConnection
from importlib.resources import files
import io
import json
from pathlib import Path
import secrets
import sqlite3
import tempfile
import threading
import time
import unittest
from urllib.parse import parse_qs, urlencode, urlsplit
from uuid import uuid4

from machine_bridge.analyst import Analyst
from machine_bridge.auth_http import make_server
from machine_bridge.errors import BridgeError
from machine_bridge.oauth import OAuthBroker
from machine_bridge.pairing import PairingService
from machine_bridge.pairing_client import redeem_invitation
from machine_bridge.private_files import read_private_json, write_private_json
from machine_bridge.setup_web import SetupPanel, make_setup_server

CLIENT = "cb8e84c8-d24e-4bf8-a1da-c4bb6872691d"
SECRET = "SYNTHETIC_PAIRING_HTTP_SECRET"
SERVICE = "https://bridge.example"
CRM = "https://synthetic.amocrm.ru"
CANARY = "SYNTHETIC_PRIVATE_SOURCE_NEVER_LOG"


def encode(value):
    raw = value if isinstance(value, bytes) else json.dumps(value, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


class PairingHttpTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state = self.root / "state"
        self.fixture = json.loads(files("machine_bridge").joinpath("data/amocrm.synthetic.json").read_text())
        self.now = int(time.time())
        self.upstream_calls, self.worker_calls, self.servers = [], [], []
        self.broker = OAuthBroker(self.root / "auth/broker.sqlite3", CLIENT, SECRET,
            SERVICE + "/callback", transport=self.upstream, clock=lambda: self.now)
        self.pairing = PairingService(self.broker, {90001: "synthetic"})
        self.auth = make_server(self.broker, SERVICE + "/callback", port=0, pairing=self.pairing)
        self.start_server(self.auth)
        self.panel = SetupPanel(self.state, "pilot", mode="live", auth_origin=SERVICE,
                                transport=self.worker_transport)
        self.setup = make_setup_server(self.panel, port=0, auto_sync=False)
        self.start_server(self.setup)
        self.addCleanup(self.stop_servers)

    def start_server(self, server):
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        self.servers.append((server, thread))

    def stop_servers(self):
        for server, thread in reversed(self.servers):
            server.shutdown()
            server.server_close()
            thread.join(3)
            self.assertFalse(thread.is_alive())

    def request(self, server, method, path, value=None, *, raw=None, headers=None, duplicates=()):
        body = raw if raw is not None else (json.dumps(value).encode() if value is not None else None)
        base = {"Host": server.expected_host}
        if body is not None:
            base.update({"Content-Type": "application/json", "Content-Length": str(len(body))})
        base.update(headers or {})
        conn = HTTPConnection("127.0.0.1", server.server_port, timeout=3)
        try:
            conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            for name, val in base.items():
                conn.putheader(name, val)
            for name, val in duplicates:
                conn.putheader(name, val)
            conn.endheaders(body)
            response = conn.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            conn.close()

    def panel_request(self, method, path, value=None, *, authorized=True, headers=None, duplicates=()):
        base = {"Origin": self.setup.origin}
        if authorized:
            base["Authorization"] = "Bearer " + self.setup.setup_key
        return self.request(self.setup, method, path, value, headers={**base, **(headers or {})},
                            duplicates=duplicates)

    def jwt(self, **changes):
        claims = {"iss": CRM, "aud": SERVICE, "jti": str(uuid4()), "iat": self.now,
            "nbf": self.now, "exp": self.now + 1800, "account_id": 90001,
            "user_id": 67890, "client_uuid": CLIENT, **changes}
        left = encode({"alg": "HS256", "typ": "JWT"}) + "." + encode(claims)
        return left + "." + encode(hmac.new(SECRET.encode(), left.encode(), hashlib.sha256).digest())

    def issue(self):
        status, headers, body = self.request(self.auth, "POST", "/widget/pairing",
            {"mode": "self_hosted", "currency": "RUB"}, headers={"Origin": CRM, "X-Auth-Token": self.jwt()})
        self.assertEqual(status, 200, body)
        self.assertEqual(headers["Access-Control-Allow-Origin"], CRM)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(headers["Referrer-Policy"], "no-referrer")
        return json.loads(body)

    def upstream(self, method, url, headers, body, timeout, maximum):
        self.upstream_calls.append((method, url))
        if method == "POST":
            result = {"access_token": "ACCESS_" + CANARY, "refresh_token": "REFRESH_" + CANARY,
                      "expires_in": 86400}
        elif "/api/v4/account" in url:
            result = {"id": 90001, "subdomain": "synthetic", "name": CANARY,
                      "_embedded": {"datetime_settings": {"timezone": "Europe/Moscow"}}}
        else:
            name = "pipelines" if "/pipelines" in url else "leads"
            result = {"_page": 1, "_links": {}, "_embedded": {name: self.fixture[name]}}
        return 200, {}, json.dumps(result).encode()

    def worker_transport(self, method, url, headers, body, timeout, maximum):
        self.worker_calls.append((method, url))
        parsed = urlsplit(url)
        if parsed.scheme + "://" + parsed.netloc == SERVICE:
            path = parsed.path + ("?" + parsed.query if parsed.query else "")
            # A real socket is used; synthetic HTTPS origin is explicitly mapped
            # to loopback only in this test transport, with exact Host preserved.
            return self.request(self.auth, method, path, raw=body, headers=headers)
        return self.upstream(method, url, headers, body, timeout, maximum)

    def join_job(self):
        thread = self.panel._thread
        self.assertIsNotNone(thread)
        thread.join(3)
        self.assertFalse(thread.is_alive())

    def count(self, table):
        with sqlite3.connect(self.broker._db_path) as connection:
            count = connection.execute("SELECT COUNT(*) FROM " + table).fetchone()[0]
        connection.close()
        return count

    def test_socket_roundtrip_widget_worker_browser_claim_and_snapshot_no_logs(self):
        logs = io.StringIO()
        with redirect_stdout(logs), redirect_stderr(logs):
            issued = self.issue()
            self.assertEqual(self.panel_request("POST", "/api/pair",
                {"code": issued["code"], "currency": "RUB"})[0], 200)
            invitation = read_private_json(self.panel.invitation_path)
            self.assertEqual(self.panel.invitation_path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(self.count("pairing_codes"), 0)
            self.assertEqual(self.count("installations"), 1)
            # Readiness polling must leave the one-time handoff untouched.
            self.assertEqual(self.panel_request("POST", "/api/connect", {})[0], 200)
            self.join_job()
            state = json.loads(self.panel_request("GET", "/api/status")[2])
            self.assertEqual(state["job"]["notice"], "waiting_authorization")
            self.assertFalse((self.panel.private / "claim-pending.json").exists())
            status, _, body = self.panel_request("POST", "/api/authorize", {})
            self.assertEqual(status, 200)
            connect = urlsplit(json.loads(body)["authorization_url"])
            status, headers, _ = self.request(self.auth, "GET", connect.path + "?" + connect.query)
            self.assertEqual(status, 302)
            for flag in ["Secure", "HttpOnly", "SameSite=Lax", "Path=/"]:
                self.assertIn(flag, headers["Set-Cookie"])
            state = parse_qs(urlsplit(headers["Location"]).query)["state"][0]
            cookie = headers["Set-Cookie"].split(";", 1)[0]
            callback = "/callback?" + urlencode({"state": state, "code": CANARY,
                "referer": "synthetic.amocrm.ru", "platform": "1", "from_widget": "1", "client_id": CLIENT})
            self.assertEqual(self.request(self.auth, "GET", callback)[0], 400)
            self.assertEqual(self.upstream_calls, [])
            self.assertEqual(self.request(self.auth, "GET", callback, headers={"Cookie": cookie})[0], 200)
            claim = {"installation_id": invitation["installation_id"], "proof": invitation["proof"]}
            for _ in range(2):
                self.assertEqual(json.loads(self.request(self.auth, "POST", "/claim-status", claim)[2])["phase"], "ready")
            self.assertEqual(self.panel_request("POST", "/api/connect", {})[0], 200)
            self.join_job()
            status, _, body = self.panel_request("GET", "/api/status")
            result = json.loads(body)
            self.assertEqual((status, result["phase"], result["deal_count"]), (200, "ready", 8))
            self.assertEqual(result["job"]["notice"], "connected")
            for forbidden in [CANARY, invitation["proof"], issued["code"], SECRET]:
                self.assertNotIn(forbidden.encode(), body)
            self.assertFalse(self.panel.invitation_path.exists())
            self.assertEqual(self.count("installations"), 0)
            self.assertEqual(self.request(self.auth, "POST", "/claim", claim)[0], 400)
            self.assertEqual(sum(url == SERVICE + "/claim" for _, url in self.worker_calls), 1)
            reader = Analyst(self.state / "analytics/pilot.sqlite3")
            self.assertEqual(reader.query("SELECT COUNT(*) FROM deals")["rows"], [[8]])
            self.assertEqual(reader.query("SELECT SUM(budget_minor) FROM deals JOIN stages USING(stage_key) WHERE outcome='won'")["rows"], [[3000100]])
            database = (self.state / "analytics/pilot.sqlite3").read_bytes()
            for forbidden in (CANARY, SECRET, invitation["proof"], issued["code"], "FAKE_CANARY"):
                self.assertNotIn(forbidden.encode(), database)
        self.assertEqual(logs.getvalue(), "")

    def test_widget_preflight_strict_origin_method_headers_and_no_credentials(self):
        headers = {"Origin": CRM, "Access-Control-Request-Method": "POST",
                   "Access-Control-Request-Headers": "Content-Type, X-Auth-Token"}
        status, result, _ = self.request(self.auth, "OPTIONS", "/widget/pairing", headers=headers)
        self.assertEqual(status, 200)
        self.assertEqual(result["Access-Control-Allow-Origin"], CRM)
        self.assertEqual(result["Access-Control-Allow-Methods"], "POST")
        self.assertNotIn("Access-Control-Allow-Credentials", result)
        for changed, duplicates in [({"Origin": "null"}, ()), ({"Origin": CRM + "/"}, ()),
                ({"Origin": "https://attacker.example"}, ()),
                ({"Access-Control-Request-Method": "GET"}, ()),
                ({"Access-Control-Request-Headers": "Authorization"}, ()),
                ({}, (("Origin", CRM),)), ({}, (("Access-Control-Request-Method", "POST"),))]:
            self.assertEqual(self.request(self.auth, "OPTIONS", "/widget/pairing",
                headers={**headers, **changed}, duplicates=duplicates)[0], 400)
        self.assertEqual(self.request(self.auth, "OPTIONS", "/pairing/redeem", headers=headers)[0], 400)
        self.assertEqual(self.count("pairing_codes"), 0)

    def test_widget_jwt_origin_json_and_duplicate_headers_rejected_before_issue(self):
        token = self.jwt()
        base = {"Origin": CRM, "X-Auth-Token": token}
        value = {"mode": "self_hosted", "currency": "RUB"}
        cases = [({"X-Auth-Token": "invalid"}, None, ()),
            ({"X-Auth-Token": self.jwt(account_id=99999)}, None, ()),
            ({"Origin": "https://attacker.example"}, None, ()),
            ({}, b'{"mode":"self_hosted","currency":"RUB","currency":"RUB"}', ()),
            ({}, b'{"mode":"self_hosted","currency":NaN}', ()),
            ({}, None, (("X-Auth-Token", token),)), ({}, None, (("Origin", CRM),)),
            ({}, None, (("Content-Type", "application/json"),)),
            ({}, None, (("Content-Length", str(len(json.dumps(value).encode()))),))]
        for changed, raw, duplicates in cases:
            status, _, body = self.request(self.auth, "POST", "/widget/pairing", value,
                raw=raw, headers={**base, **changed}, duplicates=duplicates)
            self.assertEqual(status, 400)
            self.assertNotIn(token.encode(), body)
            self.assertNotIn(SECRET.encode(), body)
        self.assertEqual(self.request(self.auth, "POST", "/widget/pairing", value,
                                     headers={"Origin": CRM})[0], 400)
        self.assertEqual(self.count("pairing_codes"), 0)
        # Invalid HTTP requests must not consume a legitimate JWT jti.
        self.assertEqual(self.request(self.auth, "POST", "/widget/pairing", value, headers=base)[0], 200)
        self.assertEqual(self.request(self.auth, "POST", "/widget/pairing", value, headers=base)[0], 400)

    def test_worker_redeem_and_claim_reject_browser_origin(self):
        issued = self.issue()
        proof = secrets.token_urlsafe(32)
        value = {"code": issued["code"], "challenge": hashlib.sha256(proof.encode()).hexdigest(),
                 "tenant": "pilot", "currency": "RUB"}
        for origin in (CRM, SERVICE, "null"):
            status, headers, _ = self.request(self.auth, "POST", "/pairing/redeem", value,
                                             headers={"Origin": origin})
            self.assertEqual(status, 400)
            self.assertNotIn("Access-Control-Allow-Origin", headers)
        self.assertEqual(self.count("pairing_codes"), 1)
        status, _, raw = self.request(self.auth, "POST", "/pairing/redeem", value)
        self.assertEqual(status, 200)
        installation = json.loads(raw)
        claim = {"installation_id": installation["installation_id"], "proof": proof}
        for path in ("/claim", "/claim-status"):
            self.assertEqual(self.request(self.auth, "POST", path, claim, headers={"Origin": CRM})[0], 400)
        status, _, raw = self.request(self.auth, "POST", "/claim-status", claim)
        self.assertEqual((status, json.loads(raw)["phase"]), (200, "waiting"))

    def test_panel_pair_requires_bearer_exact_origin_host_and_unique_headers(self):
        issued = self.issue()
        value = {"code": issued["code"], "currency": "RUB"}
        for authorized, headers, duplicates in [(False, {}, ()),
                (True, {"Origin": "https://attacker.example"}, ()),
                (True, {"Host": "attacker.example"}, ()),
                (True, {"Sec-Fetch-Site": "cross-site"}, ()),
                (True, {}, (("Authorization", "Bearer " + self.setup.setup_key),)),
                (True, {}, (("Origin", self.setup.origin),))]:
            self.assertEqual(self.panel_request("POST", "/api/pair", value, authorized=authorized,
                headers=headers, duplicates=duplicates)[0], 400)
        self.assertEqual(self.worker_calls, [])
        self.assertFalse((self.panel.private / "pairing-attempt.json").exists())
        self.assertFalse(self.panel.invitation_path.exists())
        self.assertEqual(self.count("pairing_codes"), 1)

    def test_lost_redeem_response_keeps_marker_and_never_replays_same_code(self):
        issued = self.issue()
        marker = self.panel.private / "pairing-attempt.json"
        attempts = []
        def lost(method, url, headers, body, timeout, maximum):
            value = read_private_json(marker)
            self.assertEqual(value, {"code_sha256": hashlib.sha256(issued["code"].encode()).hexdigest()})
            self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
            attempts.append(url)
            self.worker_transport(method, url, headers, body, timeout, maximum)
            raise TimeoutError(CANARY)
        self.panel.transport = lost
        payload = {"code": issued["code"], "currency": "RUB"}
        for _ in range(2):
            status, _, body = self.panel_request("POST", "/api/pair", payload)
            self.assertEqual(status, 400)
            self.assertEqual(json.loads(body)["error"], "pairing_new_code_required")
            self.assertNotIn(CANARY.encode(), body)
        self.assertEqual(attempts, [SERVICE + "/pairing/redeem"])
        self.assertFalse(self.panel.invitation_path.exists())
        self.assertEqual(self.count("pairing_codes"), 0)
        self.assertEqual(self.count("installations"), 1)
        self.assertNotIn(issued["code"].encode(), marker.read_bytes())
        # A fresh authenticated code can safely create another installation.
        self.panel.transport = self.worker_transport
        fresh = self.issue()
        self.assertEqual(self.panel_request("POST", "/api/pair",
            {"code": fresh["code"], "currency": "RUB"})[0], 200)

    def test_bad_redeem_metadata_and_malformed_reply_preserve_existing_binding(self):
        existing = {"subdomain": "synthetic", "tenant": "pilot", "currency": "RUB",
                    "client_id": CLIENT, "redirect_uri": SERVICE + "/callback", "account_id": 90001}
        write_private_json(self.panel.private / "worker.json", existing)
        sentinel = {"existing_private_invitation": CANARY}
        write_private_json(self.panel.invitation_path, sentinel)
        before_worker = (self.panel.private / "worker.json").read_bytes()
        before_invitation = self.panel.invitation_path.read_bytes()
        variants = [lambda v: dict(v, tenant="other"), lambda v: dict(v, currency="EUR"),
            lambda v: dict(v, subdomain="other"), lambda v: dict(v, client_id=str(uuid4())),
            lambda v: dict(v, service_origin="https://attacker.example"),
            lambda v: dict(v, redirect_uri="https://attacker.example/callback"),
            lambda v: dict(v, connect_url="https://attacker.example/connect?ticket=" + secrets.token_urlsafe(32)),
            lambda v: dict(v, connect_url=v["connect_url"] + "&ticket=" + secrets.token_urlsafe(32)),
            lambda v: dict(v, proof=CANARY), lambda v: b'{"malformed":',
            lambda v: json.dumps(v).encode()[:-1] + b',"version":1}',
            lambda v: b"x" * 65537]
        for variant in variants:
            issued = self.issue()
            attempts = []
            def malformed(method, url, headers, body, timeout, maximum):
                attempts.append(url)
                status, response_headers, raw = self.worker_transport(method, url, headers, body, timeout, maximum)
                changed = variant(json.loads(raw))
                return status, response_headers, changed if isinstance(changed, bytes) else json.dumps(changed).encode()
            self.panel.transport = malformed
            payload = {"code": issued["code"], "currency": "RUB"}
            for _ in range(2):
                status, _, body = self.panel_request("POST", "/api/pair", payload)
                self.assertEqual(status, 400)
                self.assertEqual(json.loads(body)["error"], "pairing_new_code_required")
                self.assertNotIn(CANARY.encode(), body)
            self.assertEqual(attempts, [SERVICE + "/pairing/redeem"])
            self.assertEqual((self.panel.private / "worker.json").read_bytes(), before_worker)
            self.assertEqual(self.panel.invitation_path.read_bytes(), before_invitation)

    def test_redeem_rejects_loose_existing_state_before_chmod_or_network(self):
        for index, depth in enumerate((0, 1, 2)):
            with self.subTest(loose_directory_depth=depth):
                loose = self.root / ("loose-state-" + str(index))
                loose.mkdir(mode=0o700)
                target = loose
                for name in ("private", "pilot")[:depth]:
                    target = target / name
                    target.mkdir(mode=0o700)
                target.chmod(0o755)
                canary = target / "owner-file"
                canary.write_text(CANARY)
                def snapshot():
                    return {str(path.relative_to(loose)): (path.stat().st_mode,
                        path.read_bytes() if path.is_file() else None)
                        for path in [loose, *loose.rglob("*")]}
                before, calls = snapshot(), []
                with self.assertRaises(BridgeError) as caught:
                    redeem_invitation(loose, "pilot", SERVICE, secrets.token_urlsafe(32), "RUB",
                                      transport=lambda *args: calls.append(args))
                self.assertEqual(caught.exception.code, "runtime_configuration_invalid")
                self.assertEqual(snapshot(), before)
                self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
