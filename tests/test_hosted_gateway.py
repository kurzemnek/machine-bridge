from __future__ import annotations

from http.client import HTTPConnection
import json
from pathlib import Path
import tempfile
import threading
import unittest

from machine_bridge.core import ingest_snapshot
from machine_bridge.demo import synthetic_snapshot
from machine_bridge.errors import BridgeError
from machine_bridge.hosted import HostedStore
from machine_bridge.hosted_gateway import make_hosted_gateway
from machine_bridge.mcp_remote import RemoteAnalystClient
from machine_bridge.share import publish_share


class HostedGatewayTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.state = self.base / "state"
        self.share = self.base / "share"
        self.grants_dir = self.base / "grants"
        for d in (self.state, self.share, self.grants_dir):
            d.mkdir(mode=0o700)

        self.now = 1_800_000_000.0
        self.mono = 100.0
        self.store = HostedStore(self.grants_dir / "hosted.sqlite3", clock=lambda: self.now)

        # Publish two isolated tenants with distinct deal counts.
        snap_a = synthetic_snapshot()
        ingest_snapshot(self.state, "tenant_a", snap_a)
        publish_share(self.state, "tenant_a", self.share / "tenant_a")

        snap_b = synthetic_snapshot()
        snap_b["leads"] = snap_b["leads"][:3]
        ingest_snapshot(self.state, "tenant_b", snap_b)
        publish_share(self.state, "tenant_b", self.share / "tenant_b")

        self.grant_a = self.store.create_grant("tenant_a", ttl="10m", max_queries_per_minute=20)
        self.grant_b = self.store.create_grant("tenant_b", ttl="10m", max_queries_per_minute=20)
        self.grant_empty = self.store.create_grant("tenant_empty", ttl="10m")

        self.host = "amo.kurzemnek.ru"
        self.ro_store = HostedStore(self.grants_dir / "hosted.sqlite3", clock=lambda: self.now, read_only=True)
        self.server = make_hosted_gateway(self.ro_store, self.share, self.host, port=0, clock=lambda: self.mono)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tmp.cleanup()

    def request(self, method, path, body=None, *, token=None, host=None, extra_headers=None):
        conn = HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        headers = {"Host": host or self.host}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        payload = None
        if body is not None:
            payload = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(payload))
        if extra_headers:
            headers.update(extra_headers)
        try:
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            return resp.status, dict(resp.getheaders()), json.loads(raw) if raw else None
        finally:
            conn.close()

    def test_status_schema_query_and_tenant_isolation(self):
        st, headers, data = self.request("GET", "/hosted/v1/status", token=self.grant_a["access_token"])
        self.assertEqual(st, 200)
        self.assertEqual(data["tenant"], "tenant_a")
        self.assertEqual(data["snapshot"]["deal_count"], 8)
        self.assertEqual(headers.get("Cache-Control"), "no-store")

        st, _, schema = self.request("GET", "/hosted/v1/schema", token=self.grant_a["access_token"])
        self.assertEqual(st, 200)
        self.assertIn("deals", schema["tables"])
        self.assertEqual(schema["access"]["remaining_seconds"], 600)

        # Tenant A sees 8 deals; Tenant B sees 3 deals; neither can cross into the other.
        st_a, _, qa = self.request("POST", "/hosted/v1/query", {"sql": "SELECT COUNT(*) FROM deals"},
                                   token=self.grant_a["access_token"])
        st_b, _, qb = self.request("POST", "/hosted/v1/query", {"sql": "SELECT COUNT(*) FROM deals"},
                                   token=self.grant_b["access_token"])
        self.assertEqual((st_a, qa["rows"]), (200, [[8]]))
        self.assertEqual((st_b, qb["rows"]), (200, [[3]]))

        # SQL sandbox still blocks writes, ATTACH and file functions.
        for bad_sql in (
            "DELETE FROM deals",
            f"ATTACH DATABASE '{self.share}/tenant_b/analytics.sqlite3' AS other",
            "SELECT readfile('/etc/passwd')",
        ):
            st, _, err = self.request("POST", "/hosted/v1/query", {"sql": bad_sql},
                                      token=self.grant_a["access_token"])
            self.assertEqual(st, 400)
            self.assertIn(err["error"], ("query_invalid", "query_rejected"))

        # Unconnected tenant without snapshot returns 409 snapshot_missing.
        st, _, err = self.request("GET", "/hosted/v1/schema", token=self.grant_empty["access_token"])
        self.assertEqual(st, 409)
        self.assertEqual(err["error"], "snapshot_missing")

    def test_mcp_streamable_http_and_exact_mid_session_expiry_and_revocation(self):
        tok = self.grant_a["access_token"]

        st, _, init = self.request("POST", "/mcp", {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}},
        }, token=tok)
        self.assertEqual(st, 200)
        self.assertEqual(init["result"]["serverInfo"]["name"], "Машинный мост")

        st, _, notif = self.request("POST", "/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, token=tok)
        self.assertEqual(st, 202)
        self.assertIsNone(notif)

        st, _, tools = self.request("POST", "/mcp", {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, token=tok)
        self.assertEqual(st, 200)
        self.assertEqual({t["name"] for t in tools["result"]["tools"]}, {"bridge_schema", "bridge_query"})

        st, _, call = self.request("POST", "/mcp", {
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {
                "name": "bridge_query",
                "arguments": {"sql": "SELECT currency, SUM(budget_minor) FROM deals JOIN stages USING(stage_key) WHERE outcome='won' GROUP BY currency"},
            },
        }, token=tok)
        self.assertEqual(st, 200)
        self.assertFalse(call["result"]["isError"])
        self.assertEqual(call["result"]["structuredContent"]["rows"], [["RUB", 3000100]])

        # Advance clock to exact expiration -> immediate 401 hosted_token_expired!
        self.now += 600
        st, _, expired = self.request("POST", "/mcp", {
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "bridge_schema", "arguments": {}},
        }, token=tok)
        self.assertEqual(st, 401)
        self.assertEqual(expired["error"], "hosted_token_expired")

        # Extend timer -> same token works again!
        self.store.extend_grant(self.grant_a["grant_id"], ttl="1h")
        st, _, revived = self.request("POST", "/mcp", {
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {"name": "bridge_schema", "arguments": {}},
        }, token=tok)
        self.assertEqual(st, 200)
        self.assertFalse(revived["result"]["isError"])

        # Revoke -> immediate 401 hosted_token_revoked!
        self.store.revoke_grant(self.grant_a["grant_id"])
        st, _, revoked = self.request("POST", "/mcp", {
            "jsonrpc": "2.0", "id": 6, "method": "tools/call",
            "params": {"name": "bridge_schema", "arguments": {}},
        }, token=tok)
        self.assertEqual(st, 401)
        self.assertEqual(revoked["error"], "hosted_token_revoked")

    def test_rate_limit_and_http_hardening(self):
        tight = self.store.create_grant("tenant_tight", ttl="10m", max_queries_per_minute=2)
        ingest_snapshot(self.state, "tenant_tight", synthetic_snapshot())
        publish_share(self.state, "tenant_tight", self.share / "tenant_tight")

        self.assertEqual(self.request("GET", "/hosted/v1/status", token=tight["access_token"])[0], 200)
        self.assertEqual(self.request("GET", "/hosted/v1/status", token=tight["access_token"])[0], 200)
        st, _, err = self.request("GET", "/hosted/v1/status", token=tight["access_token"])
        self.assertEqual((st, err["error"]), (429, "hosted_rate_limited"))

        # Next minute window allows requests again.
        self.mono += 61.0
        self.assertEqual(self.request("GET", "/hosted/v1/status", token=tight["access_token"])[0], 200)

        # Wrong Host, Origin header, missing/bad Bearer all rejected.
        self.assertEqual(self.request("GET", "/hosted/v1/status", token=self.grant_b["access_token"], host="evil.test")[0], 400)
        self.assertEqual(self.request("GET", "/hosted/v1/status", token=self.grant_b["access_token"],
                                      extra_headers={"Origin": "https://evil.test"})[0], 400)
        self.assertEqual(self.request("GET", "/hosted/v1/status")[0], 401)
        self.assertEqual(self.request("GET", "/hosted/v1/status", token="mbh_" + "z" * 43)[0], 401)

    def test_remote_analyst_client_proxies_and_propagates_expiry(self):
        def loopback_transport(method, url, headers, body, timeout, max_body):
            path = "/" + url.split("://", 1)[1].split("/", 1)[1]
            conn = HTTPConnection("127.0.0.1", self.server.server_port, timeout=timeout)
            try:
                conn.request(method, path, body=body, headers={**headers, "Host": self.host})
                resp = conn.getresponse()
                return resp.status, dict(resp.getheaders()), resp.read()
            finally:
                conn.close()

        client = RemoteAnalystClient("https://" + self.host, self.grant_b["access_token"], transport=loopback_transport)
        self.assertEqual(client.schema()["snapshot"]["deal_count"], 3)
        self.assertEqual(client.query("SELECT COUNT(*) FROM deals")["rows"], [[3]])

        self.now += 601
        with self.assertRaisesRegex(BridgeError, "^hosted_token_expired$"):
            client.query("SELECT COUNT(*) FROM deals")

    def test_real_urllib_hosted_transport_preserves_401_error_code(self):
        from machine_bridge.mcp_remote import _hosted_http_transport

        url = f"http://127.0.0.1:{self.server.server_port}/hosted/v1/schema"
        status, _, body = _hosted_http_transport(
            "GET", url,
            {"Host": self.host, "Authorization": "Bearer mbh_" + "z" * 43, "Accept": "application/json"},
            None, 5, 256 * 1024,
        )
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(body)["error"], "hosted_token_invalid")

        # Verify hosted.sqlite3 has zero pending OAuth claims table (strict boundary).
        from contextlib import closing
        import sqlite3
        with closing(sqlite3.connect(self.grants_dir / "hosted.sqlite3")) as con:
            tables = {row[0] for row in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertEqual(tables, {"hosted_grants"})


if __name__ == "__main__":
    unittest.main()
