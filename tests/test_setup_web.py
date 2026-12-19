from contextlib import redirect_stderr, redirect_stdout
from http.client import HTTPConnection
from importlib.resources import files
import io
import json
from pathlib import Path
import secrets
import tempfile
import threading
import unittest

from machine_bridge.analyst import Analyst
from machine_bridge.errors import BridgeError
from machine_bridge.private_files import read_private_json
from machine_bridge.setup_web import SetupPanel, make_setup_server

CANARY = "secret-canary-never-in-ui"
AUTH_ORIGIN = "https://bridge.example"


def response(value):
    return 200, {}, json.dumps(value).encode()


class SetupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "state"
        self.servers = []
        self.addCleanup(self.stop)

    def server(self, *, mode="demo", transport=None, auto_sync=False):
        panel = SetupPanel(self.root, "pilot", mode=mode, auth_origin=AUTH_ORIGIN, transport=transport)
        server = make_setup_server(panel, port=0, auto_sync=auto_sync)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        self.servers.append((server, thread))
        self.current = server
        return server

    def stop(self):
        for server, thread in reversed(self.servers):
            server.shutdown()
            server.server_close()
            thread.join(3)
            self.assertFalse(thread.is_alive())

    def request(self, method, path, value=None, *, headers=None, authorized=True, raw=None):
        base = {"Host": self.current.expected_host}
        if authorized:
            base["Authorization"] = "Bearer " + self.current.setup_key
        if method == "POST":
            base.update({"Content-Type": "application/json", "Origin": self.current.origin})
        body = raw if raw is not None else json.dumps(value).encode() if value is not None else None
        conn = HTTPConnection("127.0.0.1", self.current.server_port, timeout=3)
        try:
            conn.request(method, path, body=body, headers={**base, **(headers or {})})
            result = conn.getresponse()
            return result.status, dict(result.getheaders()), result.read()
        finally:
            conn.close()

    def join_job(self):
        thread = self.current.panel._thread
        self.assertIsNotNone(thread)
        thread.join(3)
        self.assertFalse(thread.is_alive())

    def invitation(self):
        return {"version": 1, "installation_id": secrets.token_urlsafe(32),
                "proof": secrets.token_urlsafe(32), "subdomain": "example", "tenant": "pilot",
                "currency": "RUB", "client_id": "synthetic-client", "redirect_uri": AUTH_ORIGIN + "/callback",
                "service_origin": AUTH_ORIGIN,
                "connect_url": AUTH_ORIGIN + "/connect?ticket=" + secrets.token_urlsafe(32)}

    def test_demo_real_http_to_sync_status_and_public_mcp_config(self):
        def never(*args):
            self.fail("demo must not use network")
        self.server(transport=never)
        logs = io.StringIO()
        with redirect_stderr(logs), redirect_stdout(logs):
            self.assertEqual(self.request("POST", "/api/sync", {})[0], 200)
            self.join_job()
            status, headers, body = self.request("GET", "/api/status")
            self.assertEqual(status, 200)
            state = json.loads(body)
            self.assertEqual((state["mode"], state["phase"], state["deal_count"]), ("demo", "ready", 8))
            self.assertFalse(state["scheduler_running"])
            self.assertNotIn(CANARY.encode(), body)
            status, _, body = self.request("GET", "/api/mcp-config")
            self.assertEqual(status, 200)
            config = json.loads(body)["mcpServers"]["machine-bridge"]
            self.assertEqual(config["args"][-2], "--database")
            self.assertTrue(config["args"][-1].endswith("analytics/pilot.sqlite3"))
            for forbidden in ["private/", "proof", "client_secret", "access_token", "invitation"]:
                self.assertNotIn(forbidden.encode(), body)
            self.assertEqual(headers["Cache-Control"], "no-store")
            self.assertEqual(headers["Referrer-Policy"], "no-referrer")
        self.assertEqual(logs.getvalue(), "")
        result = Analyst(self.root / "analytics/pilot.sqlite3").query("SELECT COUNT(*) FROM deals")
        self.assertEqual(result["rows"], [[8]])

    def test_private_endpoints_require_bearer_host_and_same_origin(self):
        self.server()
        for path in ["/api/status", "/api/mcp-config"]:
            self.assertEqual(self.request("GET", path, authorized=False)[0], 400)
            self.assertEqual(self.request("GET", path, headers={"Origin": "null"})[0], 400)
            self.assertEqual(self.request("GET", path, headers={"Host": "attacker.example"})[0], 400)
            self.assertEqual(self.request("GET", path, headers={"Sec-Fetch-Site": "cross-site"})[0], 400)
        for headers in [{"Origin": "https://attacker.example"}, {"Origin": "null"},
                        {"Content-Type": "text/plain"}, {"Authorization": "Bearer " + CANARY}]:
            self.assertEqual(self.request("POST", "/api/sync", {}, headers=headers)[0], 400)
        self.assertEqual(self.request("GET", "/api/status?setup_key=" + self.current.setup_key)[0], 400)
        self.assertEqual(self.request("GET", self.current.origin + "/api/status")[0], 400)
        self.assertFalse((self.root / "analytics/pilot.sqlite3").exists())

    def test_static_assets_never_embed_bootstrap_and_have_no_external_dependencies(self):
        self.server()
        for path, kind in [("/", "text/html"), ("/setup.js", "text/javascript"), ("/setup.css", "text/css")]:
            status, headers, body = self.request("GET", path, authorized=False)
            self.assertEqual(status, 200)
            self.assertIn(kind, headers["Content-Type"])
            self.assertNotIn(self.current.setup_key.encode(), body)
            self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
            self.assertNotIn(b"https://", body)

    def test_duplicate_auth_host_type_length_and_json_are_rejected(self):
        self.server()
        for duplicate in ["Host", "Authorization", "Content-Type", "Content-Length", "Origin"]:
            conn = HTTPConnection("127.0.0.1", self.current.server_port, timeout=3)
            try:
                conn.putrequest("POST", "/api/sync", skip_host=True)
                values = {"Host": self.current.expected_host, "Authorization": "Bearer " + self.current.setup_key,
                          "Origin": self.current.origin, "Content-Type": "application/json", "Content-Length": "2"}
                for name, value in values.items():
                    conn.putheader(name, value)
                    if name == duplicate:
                        conn.putheader(name, value)
                conn.endheaders(b"{}")
                result = conn.getresponse()
                self.assertEqual(result.status, 400)
                result.read()
            finally:
                conn.close()
        for raw in [b'{"a":1,"a":2}', b'{"a":NaN}', b"x" * 65537]:
            try:
                self.assertEqual(self.request("POST", "/api/sync", raw=raw)[0], 400)
            except ConnectionResetError:
                # Rejecting an oversized body before reading it may close with
                # TCP RST. It must never be accepted or initiate a sync.
                self.assertGreater(len(raw), 65536)
        self.assertIsNone(self.current.panel._thread)

    def test_invitation_requires_pinned_service_and_tenant_and_safe_connect_url(self):
        calls = []
        self.server(mode="live", transport=lambda *args: calls.append(args))
        valid = self.invitation()
        variants = [dict(valid, service_origin="https://attacker.example"), dict(valid, tenant="other"),
                    dict(valid, redirect_uri="https://attacker.example/callback"),
                    dict(valid, connect_url="javascript:alert(1)"),
                    dict(valid, connect_url="https://attacker.example/connect?ticket=" + secrets.token_urlsafe(32)),
                    dict(valid, connect_url=valid["connect_url"] + "&ticket=" + secrets.token_urlsafe(32))]
        for variant in variants:
            self.assertEqual(self.request("POST", "/api/invitation", {"invitation": variant})[0], 400)
            self.assertFalse(self.current.panel.invitation_path.exists())
        self.assertEqual(calls, [])
        self.assertEqual(self.request("POST", "/api/invitation", {"invitation": valid})[0], 200)
        self.assertEqual(self.current.panel.invitation_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(read_private_json(self.current.panel.invitation_path)["proof"], valid["proof"])

    def test_live_wait_does_not_consume_then_claim_and_load_once(self):
        ready = [False]
        calls = []
        invite = self.invitation()
        fixture = json.loads(files("machine_bridge").joinpath("data/amocrm.synthetic.json").read_text())
        def transport(method, url, headers, body, timeout, maximum):
            calls.append((method, url))
            if url == AUTH_ORIGIN + "/claim-status":
                return response({"phase": "ready" if ready[0] else "waiting", "expires_in": 800})
            if url == AUTH_ORIGIN + "/claim":
                return response({**{key: invite[key] for key in ["subdomain", "tenant", "currency", "client_id", "redirect_uri"]},
                                 "account_id": 99, "tokens": {"access_token": CANARY, "refresh_token": "refresh-" + CANARY}})
            if "/api/v4/account" in url:
                return response({"id": 99, "name": CANARY, "_embedded": {"datetime_settings": {"timezone": "UTC"}}})
            name = "pipelines" if "/pipelines" in url else "leads"
            return response({"_page": 1, "_links": {}, "_embedded": {name: fixture[name]}})
        self.server(mode="live", transport=transport)
        self.assertEqual(self.request("POST", "/api/invitation", {"invitation": invite})[0], 200)
        status, _, body = self.request("POST", "/api/authorize", {})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), {"authorization_url": invite["connect_url"]})
        self.assertEqual(self.request("POST", "/api/connect", {})[0], 200)
        self.join_job()
        self.assertEqual(len(calls), 1)
        self.assertFalse((self.root / "private/pilot/claim-pending.json").exists())
        state = json.loads(self.request("GET", "/api/status")[2])
        self.assertEqual(state["job"]["notice"], "waiting_authorization")
        ready[0] = True
        self.assertEqual(self.request("POST", "/api/connect", {})[0], 200)
        self.join_job()
        body = self.request("GET", "/api/status")[2]
        state = json.loads(body)
        self.assertEqual((state["mode"], state["deal_count"], state["phase"]), ("live", 8, "ready"))
        self.assertNotIn(CANARY.encode(), body)
        self.assertNotIn(invite["proof"].encode(), body)
        self.assertNotIn(invite["connect_url"].encode(), body)
        self.assertFalse(self.current.panel.invitation_path.exists())
        self.assertEqual(sum(url == AUTH_ORIGIN + "/claim" for _, url in calls), 1)

    def test_busy_job_does_not_spawn_another_and_restart_changes_key(self):
        entered, release = threading.Event(), threading.Event()
        def slow(*args):
            entered.set()
            release.wait(2)
            return response({"phase": "waiting", "expires_in": 800})
        first = self.server(mode="live", transport=slow)
        self.request("POST", "/api/invitation", {"invitation": self.invitation()})
        self.request("POST", "/api/connect", {})
        self.assertTrue(entered.wait(1))
        self.assertEqual(self.request("POST", "/api/connect", {})[0], 400)
        release.set()
        self.join_job()
        second = self.server(mode="live", transport=slow)
        self.assertNotEqual(first.setup_key, second.setup_key)
        self.assertEqual(self.request("GET", "/api/status", headers={"Authorization": "Bearer " + first.setup_key})[0], 400)

    def test_mode_cannot_switch_same_tenant_to_or_from_demo(self):
        self.server()
        with self.assertRaises(BridgeError):
            SetupPanel(self.root, "pilot", mode="live", auth_origin=AUTH_ORIGIN)
        self.assertEqual(self.request("POST", "/api/invitation", {"invitation": self.invitation()})[0], 400)


if __name__ == "__main__":
    unittest.main()
