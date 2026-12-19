from __future__ import annotations

import base64
import hashlib
import hmac
from http.client import HTTPConnection
import json
from pathlib import Path
import tempfile
import threading
import unittest
from urllib.parse import parse_qs, urlencode, urlsplit
from uuid import uuid4

from machine_bridge.auth_http import COOKIE, make_server
from machine_bridge.demo import synthetic_snapshot
from machine_bridge.hosted import HostedStore
from machine_bridge.hosted_gateway import make_hosted_gateway
from machine_bridge.hosted_runtime import HostedRuntime
from machine_bridge.oauth import OAuthBroker
from machine_bridge.pairing import PairingService

CLIENT_ID = "11111111-2222-3333-4444-555555555555"
CLIENT_SECRET = "synthetic-app-secret-for-hosted-e2e-test-only"
HOST = "amo.kurzemnek.ru"
REDIRECT_URI = f"https://{HOST}/callback"
SUBDOMAIN = "clientdemo"
ORIGIN = f"https://{SUBDOMAIN}.amocrm.ru"
ACCOUNT_ID = 777001


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _jwt(now: float, *, account_id=ACCOUNT_ID, subdomain=SUBDOMAIN, jti=None):
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    claims = _b64(json.dumps({
        "iat": int(now),
        "nbf": int(now),
        "exp": int(now) + 120,
        "iss": f"https://{subdomain}.amocrm.ru",
        "aud": f"https://{HOST}",
        "client_uuid": CLIENT_ID,
        "account_id": account_id,
        "user_id": 42,
        "subdomain": subdomain,
        "jti": jti or str(uuid4()),
    }, separators=(",", ":")).encode())
    sig = hmac.new(CLIENT_SECRET.encode(), f"{header}.{claims}".encode("ascii"), hashlib.sha256).digest()
    return f"{header}.{claims}.{_b64(sig)}"


class HostedEndToEndTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.broker_dir = self.base / "broker"
        self.grants_dir = self.base / "grants"
        self.state_dir = self.base / "state"
        self.share_dir = self.base / "share"
        for d in (self.broker_dir, self.grants_dir, self.state_dir, self.share_dir):
            d.mkdir(mode=0o700)

        self.now = 1_800_000_000.0
        self.amo_calls = []
        self.snapshot = synthetic_snapshot()
        self.snapshot["account"] = {"id": ACCOUNT_ID, "subdomain": SUBDOMAIN, "timezone": "Europe/Moscow"}

        def amo_transport(method, url, headers, body, timeout, max_body):
            self.amo_calls.append((method, url))
            if url.endswith("/oauth2/access_token"):
                payload = {
                    "token_type": "Bearer",
                    "expires_in": 86400,
                    "access_token": "amo-live-access-token-synthetic-1234567890",
                    "refresh_token": "amo-live-refresh-token-synthetic-1234567890",
                }
                return 200, {"Content-Type": "application/json"}, json.dumps(payload).encode()
            if "/api/v4/account" in url:
                return 200, {"Content-Type": "application/json"}, json.dumps({
                    "id": self.snapshot["account"]["id"],
                    "subdomain": self.snapshot["account"]["subdomain"],
                    "_embedded": {"datetime_settings": {"timezone": "Europe/Moscow"}},
                }).encode()
            if "/api/v4/leads/pipelines" in url:
                return 200, {"Content-Type": "application/json"}, json.dumps({
                    "_embedded": {"pipelines": self.snapshot["pipelines"]},
                }).encode()
            if "/api/v4/leads" in url:
                return 200, {"Content-Type": "application/json"}, json.dumps({
                    "_embedded": {"leads": self.snapshot["leads"]},
                }).encode()
            raise AssertionError(f"Unexpected upstream URL: {url}")

        self.store = HostedStore(self.grants_dir / "hosted.sqlite3", clock=lambda: self.now)
        self.broker = OAuthBroker(
            self.broker_dir / "broker.sqlite3", CLIENT_ID, CLIENT_SECRET, REDIRECT_URI,
            transport=amo_transport, clock=lambda: self.now,
        )
        self.runtime = HostedRuntime(self.store, self.state_dir, self.share_dir, transport=amo_transport)
        self.pairing = PairingService(
            self.broker, {999111: "ownclient"}, clock=lambda: self.now, hosted_store=self.store
        )
        self.auth_server = make_server(
            self.broker, REDIRECT_URI, port=0, pairing=self.pairing, hosted_runtime=self.runtime
        )
        self.gateway_server = make_hosted_gateway(self.store, self.share_dir, HOST, port=0)

        self.auth_thread = threading.Thread(
            target=self.auth_server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self.gw_thread = threading.Thread(
            target=self.gateway_server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self.auth_thread.start()
        self.gw_thread.start()

    def tearDown(self):
        for server, thread in ((self.auth_server, self.auth_thread), (self.gateway_server, self.gw_thread)):
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
        self.tmp.cleanup()

    def http(self, server, method, path, body=None, headers=None):
        conn = HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        req_headers = {"Host": HOST, **(headers or {})}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            req_headers["Content-Type"] = "application/json"
            req_headers["Content-Length"] = str(len(payload))
        try:
            conn.request(method, path, body=payload, headers=req_headers)
            resp = conn.getresponse()
            raw = resp.read()
            return resp.status, dict(resp.getheaders()), json.loads(raw) if raw else None
        finally:
            conn.close()

    def test_full_hosted_lifecycle_and_self_hosted_coexistence(self):
        # 1. Operator issues a time-limited token (1 hour) for a new client.
        grant = self.store.create_grant("acme", ttl="1h", label="Acme 1h trial")
        token = grant["access_token"]

        # 2. CORS preflight for dynamic amoCRM origin succeeds for hosted mode.
        st, hdrs, _ = self.http(self.auth_server, "OPTIONS", "/widget/pairing", headers={
            "Origin": ORIGIN,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "Content-Type, X-Auth-Token",
        })
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("Access-Control-Allow-Origin"), ORIGIN)

        # 3. Bad token rejected cleanly with explicit error code.
        st, _, bad = self.http(self.auth_server, "POST", "/widget/pairing",
                               {"mode": "hosted", "currency": "RUB", "grant_token": "mbh_" + "X" * 43},
                               headers={"Origin": ORIGIN, "X-Auth-Token": _jwt(self.now)})
        self.assertEqual((st, bad["error"]), (400, "hosted_token_invalid"))

        # 4. Widget submits signed amoCRM JWT + valid operator grant token.
        st, _, issued = self.http(self.auth_server, "POST", "/widget/pairing",
                                  {"mode": "hosted", "currency": "RUB", "grant_token": token},
                                  headers={"Origin": ORIGIN, "X-Auth-Token": _jwt(self.now)})
        self.assertEqual(st, 200)
        self.assertEqual(issued["mode"], "hosted")
        self.assertEqual(issued["tenant"], "acme")
        self.assertEqual(issued["grant_expires_at"], grant["expires_at"])
        ticket = parse_qs(urlsplit(issued["connect_url"]).query)["ticket"][0]

        # 5. Browser opens /connect -> gets __Host-bridge_session cookie + OAuth redirect.
        st, hdrs, _ = self.http(self.auth_server, "GET", "/connect?" + urlencode({"ticket": ticket}))
        self.assertEqual(st, 302)
        state = parse_qs(urlsplit(hdrs["Location"]).query)["state"][0]
        cookie_val = hdrs["Set-Cookie"].split(";", 1)[0]
        self.assertTrue(cookie_val.startswith(COOKIE + "="))

        # 6. amoCRM redirects to /callback -> server exchanges OAuth, claims, syncs 8 deals, publishes share!
        st, _, cb = self.http(
            self.auth_server, "GET",
            "/callback?" + urlencode({
                "state": state, "code": "synthetic-oauth-code-12345",
                "referer": f"{SUBDOMAIN}.amocrm.ru", "platform": "1", "client_id": CLIENT_ID,
            }),
            headers={"Cookie": cookie_val},
        )
        self.assertEqual(st, 200)
        self.assertTrue(cb["hosted"])
        self.assertEqual(cb["tenant"], "acme")
        self.assertEqual(cb["deal_count"], 8)
        self.assertTrue(cb["published"])

        # 7. Client's AI analyst connects via native MCP Streamable HTTP with Bearer token.
        st, _, mcp_resp = self.http(
            self.gateway_server, "POST", "/mcp",
            {
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "bridge_query", "arguments": {"sql": "SELECT COUNT(*) FROM deals"}},
            },
            headers={"Authorization": "Bearer " + token},
        )
        self.assertEqual(st, 200)
        self.assertEqual(mcp_resp["result"]["structuredContent"]["rows"], [[8]])

        # 8. Background hosted worker syncs while active.
        before_calls = len(self.amo_calls)
        sync_active = self.runtime.sync_all()
        self.assertEqual(sync_active["synced"], 1)
        self.assertEqual(sync_active["skipped_inactive"], 0)
        self.assertGreater(len(self.amo_calls), before_calls)

        # 9. Timer expires -> MCP immediately returns 401 AND background sync makes ZERO CRM API calls!
        self.now += 3600
        st, _, expired_mcp = self.http(
            self.gateway_server, "POST", "/mcp",
            {
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "bridge_schema", "arguments": {}},
            },
            headers={"Authorization": "Bearer " + token},
        )
        self.assertEqual((st, expired_mcp["error"]), (401, "hosted_token_expired"))

        calls_at_expiry = len(self.amo_calls)
        sync_expired = self.runtime.sync_all()
        self.assertEqual(sync_expired["synced"], 0)
        self.assertEqual(sync_expired["skipped_inactive"], 1)
        self.assertEqual(len(self.amo_calls), calls_at_expiry)

        # 10. Operator extends timer -> same token immediately resumes MCP & sync!
        self.store.extend_grant(grant["grant_id"], ttl="7d")
        st, _, revived_mcp = self.http(
            self.gateway_server, "POST", "/mcp",
            {
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "bridge_query", "arguments": {"sql": "SELECT SUM(budget_minor) FROM deals"}},
            },
            headers={"Authorization": "Bearer " + token},
        )
        self.assertEqual(st, 200)
        self.assertEqual(revived_mcp["result"]["structuredContent"]["rows"], [[3335160]])
        sync_revived = self.runtime.sync_all()
        self.assertEqual(sync_revived["synced"], 1)

        # 11. Scheduled worker respects --interval and skips not-due tenants.
        sync_not_due = self.runtime.sync_all(respect_schedule=True)
        self.assertEqual(sync_not_due["synced"], 0)
        self.assertEqual(sync_not_due["skipped_not_due"], 1)
        self.now += 901
        sync_due = self.runtime.sync_all(respect_schedule=True)
        self.assertEqual(sync_due["synced"], 1)

        # 12. Self-hosted mode continues to work on the exact same server alongside hosted mode.
        st, _, self_issued = self.http(
            self.auth_server, "POST", "/widget/pairing",
            {"mode": "self_hosted", "currency": "RUB"},
            headers={"Origin": "https://ownclient.amocrm.ru",
                     "X-Auth-Token": _jwt(self.now, account_id=999111, subdomain="ownclient")},
        )
        self.assertEqual(st, 200)
        self.assertEqual(self_issued["mode"], "self_hosted")
        self.assertIn("code", self_issued)

    def test_mid_oauth_revoke_and_rotate_burn_broker_tokens_and_reject_callback(self):
        import sqlite3

        for action in ("revoke", "rotate"):
            with self.subTest(action=action):
                sub = f"mid{action}"
                orig = f"https://{sub}.amocrm.ru"
                acc_id = 888001 if action == "revoke" else 888002
                self.snapshot["account"] = {"id": acc_id, "subdomain": sub, "timezone": "Europe/Moscow"}

                grant = self.store.create_grant(f"tenant_{action}", ttl="1h")
                st, _, issued = self.http(
                    self.auth_server, "POST", "/widget/pairing",
                    {"mode": "hosted", "currency": "RUB", "grant_token": grant["access_token"]},
                    headers={"Origin": orig, "X-Auth-Token": _jwt(self.now, account_id=acc_id, subdomain=sub)},
                )
                self.assertEqual(st, 200)
                ticket = parse_qs(urlsplit(issued["connect_url"]).query)["ticket"][0]
                st, hdrs, _ = self.http(self.auth_server, "GET", "/connect?" + urlencode({"ticket": ticket}))
                self.assertEqual(st, 302)
                state = parse_qs(urlsplit(hdrs["Location"]).query)["state"][0]
                cookie_val = hdrs["Set-Cookie"].split(";", 1)[0]

                # Mutate grant mid-OAuth before /callback arrives.
                if action == "revoke":
                    self.store.revoke_grant(grant["grant_id"])
                else:
                    self.store.rotate_grant(grant["grant_id"], ttl="2h")

                st, _, cb = self.http(
                    self.auth_server, "GET",
                    "/callback?" + urlencode({
                        "state": state, "code": "synthetic-oauth-code-mid",
                        "referer": f"{sub}.amocrm.ru", "platform": "1", "client_id": CLIENT_ID,
                    }),
                    headers={"Cookie": cookie_val},
                )
                self.assertEqual(st, 400)
                self.assertFalse(cb["ok"])
                # Broker installation must be burned (zero live tokens retained).
                from contextlib import closing
                with closing(sqlite3.connect(self.broker_dir / "broker.sqlite3")) as con:
                    remaining = con.execute("SELECT COUNT(*) FROM installations WHERE phase='ready'").fetchone()[0]
                self.assertEqual(remaining, 0)

    def test_replayed_jwt_does_not_bind_unbound_grant(self):
        first = self.store.create_grant("tenant_first", ttl="1h")
        second = self.store.create_grant("tenant_second", ttl="1h")
        reused_jti = str(uuid4())
        tok = _jwt(self.now, account_id=666001, subdomain="replayone", jti=reused_jti)
        st, _, _ = self.http(
            self.auth_server, "POST", "/widget/pairing",
            {"mode": "hosted", "currency": "RUB", "grant_token": first["access_token"]},
            headers={"Origin": "https://replayone.amocrm.ru", "X-Auth-Token": tok},
        )
        self.assertEqual(st, 200)
        # Replaying the exact same JWT against a fresh unbound grant must fail AND leave it unbound!
        tok_replay = _jwt(self.now, account_id=666002, subdomain="replaytwo", jti=reused_jti)
        st, _, _ = self.http(
            self.auth_server, "POST", "/widget/pairing",
            {"mode": "hosted", "currency": "RUB", "grant_token": second["access_token"]},
            headers={"Origin": "https://replaytwo.amocrm.ru", "X-Auth-Token": tok_replay},
        )
        self.assertEqual(st, 400)
        inspected = self.store.inspect_grant(second["grant_id"])
        self.assertIsNone(inspected["account_id"])
        self.assertIsNone(inspected["subdomain"])
        self.assertIsNone(inspected["currency"])

    def test_group_readable_hosted_share_keeps_state_strictly_private(self):
        import stat
        g_dir = self.base / "g_grants"
        g_state = self.base / "g_state"
        g_share = self.base / "g_share"
        g_dir.mkdir(mode=0o750)
        g_dir.chmod(0o750)
        g_state.mkdir(mode=0o700)
        g_share.mkdir(mode=0o750)
        g_share.chmod(0o750)
        store = HostedStore(g_dir / "hosted.sqlite3", clock=lambda: self.now, group_readable=True)
        grant = store.create_grant("grp_client", ttl="1h")
        self.assertEqual(stat.S_IMODE((g_dir / "hosted.sqlite3").stat().st_mode), 0o640)
        ro = HostedStore(g_dir / "hosted.sqlite3", clock=lambda: self.now, read_only=True)
        self.assertEqual(ro.authenticate(grant["access_token"])["tenant"], "grp_client")
        from machine_bridge.core import ingest_snapshot
        from machine_bridge.share import publish_share
        ingest_snapshot(g_state, "grp_client", synthetic_snapshot())
        publish_share(g_state, "grp_client", g_share / "grp_client", group_readable=True)
        self.assertEqual(stat.S_IMODE((g_share / "grp_client").stat().st_mode), 0o750)
        self.assertEqual(stat.S_IMODE((g_share / "grp_client/analytics.sqlite3").stat().st_mode), 0o640)
        self.assertEqual(stat.S_IMODE((g_state / "private/grp_client").stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((g_state / "private/grp_client/identity.key").stat().st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
