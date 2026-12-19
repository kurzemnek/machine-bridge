"""Loopback HTTP and security tests for machine_bridge.b24_app."""

from contextlib import redirect_stderr, redirect_stdout
from http.client import HTTPConnection
import io
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest
from urllib.parse import urlencode

from machine_bridge import __version__
from machine_bridge.b24_app import (
    AppConfig,
    BITRIX24_SDK_URL,
    CSP_HEADER,
    DOCS_BITRIX24_URL,
    EULA_URL,
    MAX_REQUEST_BODY,
    PRIVACY_URL,
    SECURITY_HEADERS,
    SUPPORT_EMAIL,
    load_config,
    make_server,
    probe_portal_app_info,
    render_handler_page,
    render_install_page,
    render_oauth_callback_page,
    validate_domain,
)
from machine_bridge.errors import BridgeError

CLIENT_SECRET_CANARY = "b24-client-secret-canary-998877"
AUTH_ID_CANARY = "b24-auth-id-secret-canary-112233"
REFRESH_ID_CANARY = "b24-refresh-id-secret-canary-445566"
APP_SID_CANARY = "b24-app-sid-secret-canary-778899"
OAUTH_CODE_CANARY = "b24-oauth-code-secret-canary-aabbccdd"
OAUTH_STATE_CANARY = "b24-oauth-state-secret-canary-eeff0011"
UPSTREAM_ERROR_CANARY = "upstream-raw-pii-canary-ivanov-phone"


class B24AppHttpTests(unittest.TestCase):
    def setUp(self):
        self.probe_calls = []
        self.oauth_calls = []

        def fake_probe_transport(method, url, headers, timeout, max_body):
            self.probe_calls.append((method, url, dict(headers), timeout, max_body))
            if headers.get("Authorization") == f"Bearer {AUTH_ID_CANARY}":
                payload = json.dumps({
                    "result": {
                        "ID": 42,
                        "CODE": "kurzemnek.machinebridge",
                        "INSTALLED": True,
                        "SCOPE": ["crm", "invalid scope!"],
                    }
                }).encode("utf-8")
                return 200, payload
            if headers.get("Authorization") == "Bearer redirect-token-123456":
                return 302, b"redirect"
            if headers.get("Authorization") == "Bearer boom-token-123456":
                raise RuntimeError(f"boom {UPSTREAM_ERROR_CANARY}")
            return 401, f'{{"error":"EXPIRED_TOKEN","error_description":"{UPSTREAM_ERROR_CANARY}"}}'.encode()

        def fake_oauth_transport(url, timeout, max_body):
            self.oauth_calls.append((url, timeout, max_body))
            return 200, json.dumps({
                "access_token": AUTH_ID_CANARY,
                "refresh_token": REFRESH_ID_CANARY,
                "expires_in": 3600,
            }).encode("utf-8")

        self.config = AppConfig(
            app_code="kurzemnek.machinebridge",
            client_id="app.1234567890.abcdef",
            client_secret=CLIENT_SECRET_CANARY,
            public_origin="https://amo.kurzemnek.ru",
        )
        self.server = make_server(
            self.config,
            host="127.0.0.1",
            port=0,
            allow_loopback_host=False,
            probe_transport=fake_probe_transport,
            oauth_transport=fake_oauth_transport,
        )
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.01},
        )
        self.thread.start()
        self.addCleanup(self._stop_server)

    def _stop_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(3)
        self.assertFalse(self.thread.is_alive())

    def request(self, method, path, body=None, *, headers=None, host="amo.kurzemnek.ru"):
        conn = HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        req_headers = {}
        if host is not None:
            req_headers["Host"] = host
        if headers:
            req_headers.update(headers)
        try:
            conn.request(method, path, body=body, headers=req_headers)
            resp = conn.getresponse()
            raw_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, raw_headers, resp.read()
        finally:
            conn.close()

    def assert_security_headers(self, headers):
        for name, expected in SECURITY_HEADERS.items():
            self.assertEqual(headers.get(name.lower()), expected, f"Header mismatch for {name}")
        csp = headers["content-security-policy"]
        self.assertIn("frame-ancestors https://*.bitrix24.ru", csp)
        self.assertIn("https://*.bitrix24.by", csp)
        self.assertIn("https://*.bitrix24.kz", csp)
        self.assertIn("https://*.bitrix24.com", csp)
        self.assertIn("https://*.bitrix24.tech", csp)
        self.assertEqual(csp, CSP_HEADER)

    def assert_no_secrets(self, body: bytes, headers: dict):
        haystack = body + "\n".join(f"{k}:{v}" for k, v in headers.items()).encode("utf-8")
        for secret in (
            CLIENT_SECRET_CANARY,
            AUTH_ID_CANARY,
            REFRESH_ID_CANARY,
            APP_SID_CANARY,
            OAUTH_CODE_CANARY,
            OAUTH_STATE_CANARY,
            UPSTREAM_ERROR_CANARY,
        ):
            self.assertNotIn(secret.encode("utf-8"), haystack)

    def test_health_endpoint_and_headers(self):
        status, headers, body = self.request("GET", "/b24/health")
        self.assertEqual(status, 200)
        self.assertEqual(headers["content-type"], "application/json; charset=utf-8")
        self.assert_security_headers(headers)
        self.assert_no_secrets(body, headers)
        self.assertEqual(
            json.loads(body),
            {"ok": True, "app_code": "kurzemnek.machinebridge", "version": __version__},
        )
        self.assertEqual(__version__, "0.8.0")

        # Unexpected query string rejected on /b24/health.
        bad_status, bad_headers, _ = self.request("GET", "/b24/health?foo=bar")
        self.assertEqual(bad_status, 400)
        self.assert_security_headers(bad_headers)

    def test_install_get_and_post_with_bx24_install_finish_and_no_secret_leak(self):
        # Direct browser/moderator GET probe (no Bitrix24 params).
        status, headers, body = self.request("GET", "/b24/install")
        self.assertEqual(status, 200)
        self.assertEqual(headers["content-type"], "text/html; charset=utf-8")
        self.assert_security_headers(headers)
        text = body.decode("utf-8")
        self.assertIn(BITRIX24_SDK_URL, text)
        self.assertIn("BX24.init", text)
        self.assertIn("BX24.installFinish()", text)
        self.assertIn("typeof window.BX24 !== 'undefined'", text)
        self.assertIn("Машинный мост", text)
        self.assertNotIn("На наших ресурсах", text)
        self.assertNotIn("mbh_", text)

        # Bitrix24 marketplace POST payload with query DOMAIN + form credentials.
        form = urlencode({
            "AUTH_ID": AUTH_ID_CANARY,
            "REFRESH_ID": REFRESH_ID_CANARY,
            "AUTH_EXPIRES": "3600",
            "member_id": "10000001",
            "status": "L",
            "PLACEMENT": "DEFAULT",
        }).encode("utf-8")
        query = urlencode({
            "DOMAIN": "B24-DEMO01.BITRIX24.RU",
            "PROTOCOL": "1",
            "LANG": "ru",
            "APP_SID": APP_SID_CANARY,
        })
        status, headers, body = self.request(
            "POST",
            f"/b24/install?{query}",
            body=form,
            headers={"Content-Type": "application/x-www-form-urlencoded; charset=UTF-8"},
        )
        self.assertEqual(status, 200)
        self.assert_security_headers(headers)
        self.assert_no_secrets(body, headers)
        text = body.decode("utf-8")
        self.assertIn("b24-demo01.bitrix24.ru", text)
        self.assertIn("10000001", text)
        self.assertIn("BX24.installFinish()", text)

        # Empty POST body also returns 200 cleanly.
        empty_status, empty_headers, _ = self.request("POST", "/b24/install", body=b"")
        self.assertEqual(empty_status, 200)
        self.assert_security_headers(empty_headers)

    def test_handler_and_settings_get_and_post_modes_links_and_fast_render(self):
        form = urlencode({
            "AUTH_ID": AUTH_ID_CANARY,
            "REFRESH_ID": REFRESH_ID_CANARY,
            "member_id": "portal_abc_123",
            "PLACEMENT": "CRM_DEAL_DETAIL_TAB",
            "PLACEMENT_OPTIONS": '{"ID":"123","SECRET":"ignored"}',
            "LANG": "ru",
        }).encode("utf-8")
        query = urlencode({
            "DOMAIN": "acme.bitrix24.ru",
            "PROTOCOL": "1",
            "APP_SID": APP_SID_CANARY,
        })

        for endpoint in ("/b24/handler", "/b24/settings"):
            # GET direct probe
            g_status, g_headers, g_body = self.request("GET", endpoint)
            self.assertEqual(g_status, 200)
            self.assert_security_headers(g_headers)
            self.assert_no_secrets(g_body, g_headers)
            g_text = g_body.decode("utf-8")
            self.assertNotIn("На наших ресурсах", g_text)
            self.assertNotIn("mbh_", g_text)
            self.assertNotIn("hosted-token-form", g_text)

            # POST iframe open — must not block on outbound probe network.
            started = time.monotonic()
            status, headers, body = self.request(
                "POST",
                f"{endpoint}?{query}",
                body=form,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            elapsed = time.monotonic() - started
            self.assertEqual(status, 200)
            self.assertLess(elapsed, 0.5)
            self.assertEqual(self.probe_calls, [])
            self.assert_security_headers(headers)
            self.assert_no_secrets(body, headers)

            text = body.decode("utf-8")
            self.assertIn("acme.bitrix24.ru", text)
            self.assertIn("portal_abc_123", text)
            self.assertIn("Развёртывание на вашем сервере (Docker / Linux, 0 ₽)", text)
            self.assertIn("Подключение AI-аналитика по Read-Only MCP", text)
            self.assertIn("Только CRM (crm) · 0 ПДн (152-ФЗ)", text)
            self.assertIn("machine-bridge b24-bind", text)
            self.assertIn("machine-bridge b24-sync", text)
            self.assertIn("machine-bridge doctor", text)
            self.assertIn('"command": "machine-bridge"', text)
            self.assertIn("/var/lib/machine-bridge/analytics/bitrix24.sqlite3", text)
            self.assertIn("PRAGMA query_only = ON", text)
            self.assertIn("Сеть отключена", text)
            self.assertIn("0 ФИО / телефонов / email", text)
            self.assertIn('id="btn-test-crm"', text)
            self.assertIn('id="eula-gate"', text)
            self.assertIn('id="btn-accept-eula"', text)
            self.assertIn("ООО «1С-Битрикс»", text)
            self.assertIn("crm.status.list", text)
            self.assertIn("DEAL_STAGE", text)
            self.assertIn('id="btn-copy-cli"', text)
            self.assertIn('id="btn-copy-mcp"', text)
            self.assertIn("execCommand('copy')", text)
            self.assertNotIn("На наших ресурсах", text)
            self.assertNotIn("mbh_", text)
            self.assertNotIn("hosted-token-form", text)
            self.assertNotIn("amo.kurzemnek.ru/mcp", text)
            self.assertIn(DOCS_BITRIX24_URL, text)
            self.assertIn(EULA_URL, text)
            self.assertIn(PRIVACY_URL, text)
            self.assertIn(SUPPORT_EMAIL, text)
            self.assertIn(BITRIX24_SDK_URL, text)

    def test_xss_injection_in_domain_and_member_id_rejected_and_escaped(self):
        xss_domains = [
            "<script>alert(1)</script>",
            'evil.bitrix24.ru"><svg onload=alert(1)>',
            "javascript:alert(1)",
            "127.0.0.1",
            "localhost",
            "a.bitrix24.ru/evil",
            "a..bitrix24.ru",
            "-bad.bitrix24.ru",
        ]
        for bad_domain in xss_domains:
            for endpoint in ("/b24/install", "/b24/handler", "/b24/settings"):
                query = urlencode({"DOMAIN": bad_domain})
                status, headers, body = self.request("GET", f"{endpoint}?{query}")
                self.assertEqual(status, 400, f"Expected 400 for DOMAIN={bad_domain!r} on {endpoint}")
                self.assert_security_headers(headers)
                self.assertNotIn(b"<script>alert", body)
                self.assertNotIn(b"onload=alert", body)
                self.assertNotIn(bad_domain.encode("utf-8"), body)

        xss_members = [
            "<img src=x onerror=alert(1)>",
            '123" onmouseover="alert(1)',
            "id with spaces",
            "../etc/passwd",
        ]
        for bad_member in xss_members:
            form = urlencode({
                "DOMAIN": "safe.bitrix24.ru",
                "member_id": bad_member,
                "AUTH_ID": AUTH_ID_CANARY,
            }).encode("utf-8")
            status, headers, body = self.request(
                "POST",
                "/b24/handler",
                body=form,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            self.assertEqual(status, 400, f"Expected 400 for member_id={bad_member!r}")
            self.assert_security_headers(headers)
            self.assert_no_secrets(body, headers)
            self.assertNotIn(b"onerror=alert", body)
            self.assertNotIn(b"onmouseover=", body)

        # Defense-in-depth: direct renderers escape special HTML characters too.
        raw_xss = '<script>"&\'</script>'
        for rendered in (
            render_install_page(self.config, domain=raw_xss, member_id=raw_xss),
            render_handler_page(self.config, domain=raw_xss, member_id=raw_xss, placement=raw_xss),
            render_oauth_callback_page(self.config, domain=raw_xss, member_id=raw_xss),
        ):
            self.assertNotIn(b"<script>&", rendered)
            self.assertNotIn(raw_xss.encode("utf-8"), rendered)
            self.assertIn(b"&lt;script&gt;&quot;&amp;&#x27;&lt;/script&gt;", rendered)

    def test_oversized_post_body_returns_413_and_rejects_chunked(self):
        oversized = b"DOMAIN=a.bitrix24.ru&PAD=" + (b"x" * (MAX_REQUEST_BODY + 1))
        for endpoint in ("/b24/install", "/b24/handler", "/b24/settings"):
            status, headers, body = self.request(
                "POST",
                endpoint,
                body=oversized,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            self.assertEqual(status, 413, f"Expected 413 on {endpoint}")
            self.assert_security_headers(headers)

        oversized_json = json.dumps({"domain": "a.bitrix24.ru", "auth_id": "a" * MAX_REQUEST_BODY}).encode()
        status, headers, _ = self.request(
            "POST",
            "/b24/probe",
            body=oversized_json,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 413)
        self.assert_security_headers(headers)

        # Transfer-Encoding rejected with 400.
        raw_req = (
            b"POST /b24/handler HTTP/1.1\r\n"
            b"Host: amo.kurzemnek.ru\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Content-Type: application/x-www-form-urlencoded\r\n"
            b"Connection: close\r\n\r\n"
            b"0\r\n\r\n"
        )
        with socket.create_connection(("127.0.0.1", self.server.server_port), timeout=3) as sock:
            sock.sendall(raw_req)
            raw_reply = b""
            while chunk := sock.recv(4096):
                raw_reply += chunk
        self.assertTrue(raw_reply.startswith(b"HTTP/1.0 400 "))

    def test_host_header_validation_strict_and_loopback_mode(self):
        # Bad hosts rejected when allow_loopback_host=False.
        for bad_host in (
            "evil.example",
            "amo.kurzemnek.ru.evil.example",
            f"127.0.0.1:{self.server.server_port}",
            "127.0.0.1",
            "localhost",
        ):
            status, headers, _ = self.request("GET", "/b24/health", host=bad_host)
            self.assertEqual(status, 400, f"Expected 400 for Host={bad_host!r}")
            self.assert_security_headers(headers)

        # Duplicate Host header rejected with 400.
        raw_req = (
            b"GET /b24/health HTTP/1.1\r\n"
            b"Host: amo.kurzemnek.ru\r\n"
            b"Host: amo.kurzemnek.ru\r\n"
            b"Connection: close\r\n\r\n"
        )
        with socket.create_connection(("127.0.0.1", self.server.server_port), timeout=3) as sock:
            sock.sendall(raw_req)
            raw_reply = b""
            while chunk := sock.recv(4096):
                raw_reply += chunk
        self.assertTrue(raw_reply.startswith(b"HTTP/1.0 400 "))

        # Server with allow_loopback_host=True accepts 127.0.0.1[:port] but still rejects evil hosts.
        loop_server = make_server(self.config, host="127.0.0.1", port=0, allow_loopback_host=True)
        loop_thread = threading.Thread(target=loop_server.serve_forever, kwargs={"poll_interval": 0.01})
        loop_thread.start()
        try:
            for allowed in ("amo.kurzemnek.ru", "127.0.0.1", f"127.0.0.1:{loop_server.server_port}"):
                conn = HTTPConnection("127.0.0.1", loop_server.server_port, timeout=3)
                try:
                    conn.request("GET", "/b24/health", headers={"Host": allowed})
                    resp = conn.getresponse()
                    resp.read()
                    self.assertEqual(resp.status, 200, f"Expected 200 for Host={allowed!r}")
                finally:
                    conn.close()
            conn = HTTPConnection("127.0.0.1", loop_server.server_port, timeout=3)
            try:
                conn.request("GET", "/b24/health", headers={"Host": "evil.example"})
                resp = conn.getresponse()
                resp.read()
                self.assertEqual(resp.status, 400)
            finally:
                conn.close()
        finally:
            loop_server.shutdown()
            loop_server.server_close()
            loop_thread.join(3)
            self.assertFalse(loop_thread.is_alive())

    def test_oauth_callback_valid_and_invalid_and_never_echoes_code(self):
        valid_query = urlencode({
            "code": OAUTH_CODE_CANARY,
            "domain": "client.bitrix24.ru",
            "member_id": "abc123def456",
            "state": OAUTH_STATE_CANARY,
            "scope": "crm",
            "server_domain": "oauth.bitrix.info",
        })
        status, headers, body = self.request("GET", f"/b24/oauth-callback?{valid_query}")
        self.assertEqual(status, 200)
        self.assert_security_headers(headers)
        self.assert_no_secrets(body, headers)
        text = body.decode("utf-8")
        self.assertIn("client.bitrix24.ru", text)
        self.assertIn("abc123def456", text)
        self.assertNotIn(OAUTH_CODE_CANARY, text)
        self.assertNotIn(OAUTH_STATE_CANARY, text)

        invalid_queries = [
            "",
            urlencode({"domain": "client.bitrix24.ru", "member_id": "abc", "state": OAUTH_STATE_CANARY}),
            urlencode({"code": "short", "domain": "client.bitrix24.ru", "member_id": "abc", "state": OAUTH_STATE_CANARY}),
            urlencode({"code": OAUTH_CODE_CANARY, "domain": "<script>x</script>", "member_id": "abc", "state": OAUTH_STATE_CANARY}),
            urlencode({"code": OAUTH_CODE_CANARY, "domain": "client.bitrix24.ru", "member_id": "<svg>", "state": OAUTH_STATE_CANARY}),
            urlencode({"code": OAUTH_CODE_CANARY, "domain": "client.bitrix24.ru", "member_id": "abc", "state": "bad"}),
            urlencode({"code": OAUTH_CODE_CANARY, "domain": "client.bitrix24.ru", "member_id": "abc", "state": OAUTH_STATE_CANARY, "extra": "1"}),
        ]
        for bad_q in invalid_queries:
            path = f"/b24/oauth-callback?{bad_q}" if bad_q else "/b24/oauth-callback"
            status, headers, body = self.request("GET", path)
            self.assertEqual(status, 400, f"Expected 400 for oauth-callback query={bad_q!r}")
            self.assert_security_headers(headers)
            self.assert_no_secrets(body, headers)

    def test_optional_probe_endpoint_ssrf_and_error_isolation(self):
        # Valid Bitrix24 cloud domain probe succeeds and sanitizes scopes.
        payload = json.dumps({"domain": "acme.bitrix24.ru", "auth_id": AUTH_ID_CANARY}).encode()
        status, headers, body = self.request(
            "POST",
            "/b24/probe",
            body=payload,
            headers={
                "Content-Type": "application/json",
                "Origin": "https://amo.kurzemnek.ru",
            },
        )
        self.assertEqual(status, 200)
        self.assert_security_headers(headers)
        self.assert_no_secrets(body, headers)
        self.assertEqual(
            json.loads(body),
            {"ok": True, "domain": "acme.bitrix24.ru", "installed": True, "scope": ["crm"]},
        )
        self.assertEqual(len(self.probe_calls), 1)
        self.assertEqual(self.probe_calls[0][1], "https://acme.bitrix24.ru/rest/app.info.json")
        self.assertEqual(self.probe_calls[0][3], 5)

        # Cross-origin rejected.
        status, headers, _ = self.request(
            "POST",
            "/b24/probe",
            body=payload,
            headers={"Content-Type": "application/json", "Origin": "https://evil.example"},
        )
        self.assertEqual(status, 400)
        self.assert_security_headers(headers)

        # Non-Bitrix24 domain rejected to prevent SSRF.
        ssrf_payload = json.dumps({"domain": "internal.example.com", "auth_id": AUTH_ID_CANARY}).encode()
        status, headers, body = self.request(
            "POST",
            "/b24/probe",
            body=ssrf_payload,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 400)
        self.assert_security_headers(headers)
        self.assert_no_secrets(body, headers)

        # Upstream 401/302/exception never leak raw body or auth_id.
        for token in ("expired-token-123456", "redirect-token-123456", "boom-token-123456"):
            err_payload = json.dumps({"domain": "acme.bitrix24.ru", "auth_id": token}).encode()
            status, headers, body = self.request(
                "POST",
                "/b24/probe",
                body=err_payload,
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(status, 502)
            self.assert_security_headers(headers)
            self.assert_no_secrets(body, headers)
            self.assertNotIn(token.encode("utf-8"), body)

    def test_zero_logs_on_stdout_and_stderr_across_requests(self):
        logs = io.StringIO()
        with redirect_stdout(logs), redirect_stderr(logs):
            self.assertEqual(self.request("GET", "/b24/health")[0], 200)
            self.assertEqual(
                self.request(
                    "POST",
                    "/b24/install?DOMAIN=acme.bitrix24.ru",
                    body=urlencode({"AUTH_ID": AUTH_ID_CANARY, "REFRESH_ID": REFRESH_ID_CANARY}).encode(),
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )[0],
                200,
            )
            self.assertEqual(self.request("GET", "/b24/handler?DOMAIN=<script>")[0], 400)
            self.assertEqual(self.request("GET", "/b24/unknown")[0], 404)
            self.assertEqual(self.request("DELETE", "/b24/health")[0], 405)
            self.assertEqual(self.request("GET", "/b24/health", host="evil.example")[0], 400)
        self.assertEqual(logs.getvalue(), "")

    def test_unknown_paths_and_methods_carry_security_headers(self):
        status, headers, body = self.request("GET", "/b24/does-not-exist")
        self.assertEqual(status, 404)
        self.assert_security_headers(headers)
        self.assertEqual(json.loads(body), {"ok": False, "error": "b24_app_not_found"})

        for method in ("PUT", "DELETE", "PATCH"):
            status, headers, body = self.request(method, "/b24/handler")
            self.assertEqual(status, 405, f"Expected 405 for {method}")
            self.assert_security_headers(headers)
            self.assertEqual(json.loads(body), {"ok": False, "error": "b24_app_method_not_allowed"})

        # HEAD and OPTIONS must succeed on handler/install/settings/health for Bitrix24 URL checks.
        for endpoint in ("/b24/health", "/b24/install", "/b24/handler", "/b24/settings"):
            h_status, h_headers, h_body = self.request("HEAD", endpoint)
            self.assertEqual(h_status, 200, f"Expected HEAD 200 on {endpoint}")
            self.assert_security_headers(h_headers)
            self.assertEqual(h_body, b"")
            self.assertGreater(int(h_headers["content-length"]), 10)

            o_status, o_headers, o_body = self.request("OPTIONS", endpoint)
            self.assertEqual(o_status, 204, f"Expected OPTIONS 204 on {endpoint}")
            self.assert_security_headers(o_headers)
            self.assertEqual(o_headers.get("allow"), "GET, HEAD, POST, OPTIONS")
            self.assertEqual(o_body, b"")

        # Handler OAuth code redirect performs stateless exchange only against official Bitrix24 OAuth hosts.
        self.oauth_calls.clear()
        q = urlencode({
            "code": OAUTH_CODE_CANARY,
            "domain": "client.bitrix24.ru",
            "member_id": "10000001",
            "server_domain": "evil.attacker.com",
        })
        status, headers, body = self.request("GET", f"/b24/handler?{q}")
        self.assertEqual(status, 200)
        self.assert_security_headers(headers)
        self.assert_no_secrets(body, headers)
        self.assertEqual(len(self.oauth_calls), 1)
        self.assertTrue(self.oauth_calls[0][0].startswith("https://oauth.bitrix.info/oauth/token/?"))

        # HEAD with code must NOT trigger OAuth code exchange.
        self.oauth_calls.clear()
        h_status, _, _ = self.request("HEAD", f"/b24/handler?{q}")
        self.assertEqual(h_status, 200)
        self.assertEqual(self.oauth_calls, [])


class B24AppConfigAndUnitTests(unittest.TestCase):
    def test_config_0600_loading_repr_and_permission_enforcement(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_path = root / "b24-app.json"
            raw = {
                "app_code": "kurzemnek.machinebridge",
                "client_id": "app.999.xyz",
                "client_secret": CLIENT_SECRET_CANARY,
                "public_origin": "https://amo.kurzemnek.ru",
            }
            cfg_path.write_text(json.dumps(raw), encoding="utf-8")
            os.chmod(cfg_path, 0o600)

            cfg = load_config(cfg_path)
            self.assertEqual(cfg.app_code, "kurzemnek.machinebridge")
            self.assertEqual(cfg.public_origin, "https://amo.kurzemnek.ru")
            self.assertEqual(cfg.effective_hosts(), frozenset({"amo.kurzemnek.ru"}))
            self.assertNotIn(CLIENT_SECRET_CANARY, repr(cfg))
            self.assertNotIn("app.999.xyz", repr(cfg))

            # World/group readable config must be rejected with __context__ is None.
            os.chmod(cfg_path, 0o644)
            with self.assertRaises(BridgeError) as ctx:
                load_config(cfg_path)
            self.assertEqual(ctx.exception.code, "b24_app_config_invalid")
            self.assertIsNone(ctx.exception.__context__)
            self.assertIsNone(ctx.exception.__cause__)

            # Symlink rejected.
            os.chmod(cfg_path, 0o600)
            link_path = root / "link.json"
            os.symlink(cfg_path, link_path)
            with self.assertRaises(BridgeError) as ctx:
                load_config(link_path)
            self.assertEqual(ctx.exception.code, "b24_app_config_invalid")
            self.assertIsNone(ctx.exception.__context__)

            # Bad public_origin (plain HTTP) rejected cleanly.
            bad_path = root / "bad.json"
            bad_path.write_text(
                json.dumps({**raw, "public_origin": "http://amo.kurzemnek.ru"}),
                encoding="utf-8",
            )
            os.chmod(bad_path, 0o600)
            with self.assertRaises(BridgeError) as ctx:
                load_config(bad_path)
            self.assertEqual(ctx.exception.code, "b24_app_config_invalid")
            self.assertIsNone(ctx.exception.__context__)

    def test_non_loopback_bind_rejected_and_probe_exception_has_no_context(self):
        with self.assertRaises(BridgeError) as ctx:
            make_server(AppConfig(), host="0.0.0.0", port=0)
        self.assertEqual(ctx.exception.code, "b24_app_bind_host_invalid")
        self.assertIsNone(ctx.exception.__context__)

        def exploding_transport(method, url, headers, timeout, max_body):
            raise RuntimeError(f"secret leak {AUTH_ID_CANARY} {UPSTREAM_ERROR_CANARY}")

        with self.assertRaises(BridgeError) as ctx:
            probe_portal_app_info("acme.bitrix24.ru", AUTH_ID_CANARY, transport=exploding_transport)
        self.assertEqual(ctx.exception.code, "b24_probe_network_error")
        self.assertIsNone(ctx.exception.__context__)
        self.assertIsNone(ctx.exception.__cause__)
        self.assertNotIn(AUTH_ID_CANARY, str(ctx.exception))
        self.assertNotIn(UPSTREAM_ERROR_CANARY, str(ctx.exception))

    def test_validate_domain_accepts_bitrix_and_fqdn_rejects_unsafe(self):
        self.assertEqual(validate_domain("B24-DEMO01.BITRIX24.RU"), "b24-demo01.bitrix24.ru")
        self.assertEqual(validate_domain("crm.company.ru"), "crm.company.ru")
        for invalid in ("", "localhost", "127.0.0.1", "https://a.bitrix24.ru", "a.b.", ".a.b", "a_b.ru"):
            with self.assertRaises(BridgeError) as ctx:
                validate_domain(invalid)
            self.assertEqual(ctx.exception.code, "b24_app_invalid_domain")
            self.assertIsNone(ctx.exception.__context__)


if __name__ == "__main__":
    unittest.main()
