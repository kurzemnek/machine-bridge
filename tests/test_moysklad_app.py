"""Unit & integration tests for MoySklad Vendor API 1.0 stateless handler."""

from __future__ import annotations

import base64
import gzip
import hashlib
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
import uuid

from machine_bridge.moysklad_app import (
    MoySkladAppConfig,
    MoySkladHTTPServer,
    load_config,
)


def _make_jwt(secret: str, payload: dict, header: dict | None = None) -> str:
    hdr = {"alg": "HS256", "typ": "JWT"} if header is None else header
    h_b64 = base64.urlsafe_b64encode(json.dumps(hdr).encode()).rstrip(b"=").decode()
    p_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    sig = hmac.new(secret.encode(), f"{h_b64}.{p_b64}".encode(), hashlib.sha256).digest()
    s_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode()
    return f"{h_b64}.{p_b64}.{s_b64}"


class _MockContextAPIHandler(BaseHTTPRequestHandler):
    last_headers: dict[str, str] = {}

    def log_message(self, *args):
        return

    def do_POST(self):  # noqa: N802
        _MockContextAPIHandler.last_headers = dict(self.headers)
        if self.path.endswith("/ctx-admin-key"):
            raw = gzip.compress(
                json.dumps(
                    {
                        "uid": "admin@v173",
                        "fullName": "Sensitive Name Must Not Leak",
                        "permissions": {"admin": {"view": True}},
                    }
                ).encode("utf-8")
            )
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        elif self.path.endswith("/ctx-cashier-key"):
            raw = json.dumps(
                {
                    "uid": "cashier@v173",
                    "permissions": {"admin": {"view": False}},
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        else:
            self.send_response(404)
            self.end_headers()


class MoySkladAppTests(unittest.TestCase):
    def setUp(self) -> None:
        self.secret = "S" * 128
        self.app_id = "313e0785-b690-4e6e-a5c4-8137856aae56"
        self.app_uid = "machine-bridge.machinebridge"
        self.account_id = "99999999-aaaa-bbbb-cccc-111111111111"

        self.ctx_srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockContextAPIHandler)
        self.ctx_thread = threading.Thread(target=self.ctx_srv.serve_forever, daemon=True)
        self.ctx_thread.start()

        self.cfg = MoySkladAppConfig(
            app_id=self.app_id,
            app_uid=self.app_uid,
            secret_key=self.secret,
            public_origin="https://amo.kurzemnek.ru",
            context_api_base=f"http://127.0.0.1:{self.ctx_srv.server_port}/api/vendor/1.0/context",
        )
        self.srv = MoySkladHTTPServer(("127.0.0.1", 0), self.cfg)
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.ctx_srv.shutdown()
        self.ctx_srv.server_close()

    def _req(self, method: str, path: str, body: dict | bytes | None = None, headers: dict | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.srv.server_port, timeout=5)
        hdrs = {"Host": "amo.kurzemnek.ru"}
        if headers:
            hdrs.update(headers)
        payload = None
        if isinstance(body, dict):
            payload = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif isinstance(body, bytes):
            payload = body
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        return resp.status, dict(resp.getheaders()), raw

    def _valid_bearer(self) -> dict[str, str]:
        now = int(time.time())
        tok = _make_jwt(
            self.secret,
            {"sub": self.app_uid, "iat": now, "exp": now + 120, "jti": uuid.uuid4().hex},
        )
        return {"Authorization": f"Bearer {tok}"}

    def test_health_and_root_and_host_enforcement(self) -> None:
        st, hdrs, raw = self._req("GET", "/moysklad/health")
        self.assertEqual(st, 200)
        data = json.loads(raw)
        self.assertTrue(data["ok"])
        self.assertEqual(data["app_uid"], self.app_uid)
        self.assertIn("frame-ancestors https://online.moysklad.ru", hdrs.get("Content-Security-Policy", ""))

        st2, _, _ = self._req("GET", "/moysklad")
        self.assertEqual(st2, 200)

        st_evil, _, _ = self._req("GET", "/moysklad/health", headers={"Host": "evil.example.com"})
        self.assertEqual(st_evil, 400)

    def test_vendor_put_activation_stateless_and_replay_blocked(self) -> None:
        route = f"/moysklad/api/moysklad/vendor/1.0/apps/{self.app_id}/{self.account_id}"
        auth = self._valid_bearer()
        install_body = {
            "appUid": self.app_uid,
            "accountName": "v173",
            "cause": "Install",
            "access": [{"resource": "https://api.moysklad.ru/api/remap/1.2", "scope": ["admin"], "access_token": "SECRET_REMAP_TOKEN"}],
        }
        st, _, raw = self._req("PUT", route, body=install_body, headers=auth)
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw), {"status": "Activated"})
        self.assertNotIn(b"SECRET_REMAP_TOKEN", raw)

        # Exact same JWT (same jti) replayed must fail with 401
        st_replay, _, _ = self._req("PUT", route, body=install_body, headers=auth)
        self.assertEqual(st_replay, 401)

    def test_vendor_jwt_rejects_missing_wrong_secret_alg_none_and_expired(self) -> None:
        route = f"/moysklad/api/moysklad/vendor/1.0/apps/{self.app_id}/{self.account_id}"
        self.assertEqual(self._req("PUT", route, body={})[0], 401)

        now = int(time.time())
        bad_sig = _make_jwt("W" * 128, {"sub": self.app_uid, "iat": now, "exp": now + 60, "jti": "j1"})
        self.assertEqual(self._req("PUT", route, headers={"Authorization": f"Bearer {bad_sig}"})[0], 401)

        alg_none = _make_jwt(self.secret, {"sub": self.app_uid, "jti": "j2"}, header={"alg": "none", "typ": "JWT"})
        self.assertEqual(self._req("PUT", route, headers={"Authorization": f"Bearer {alg_none}"})[0], 401)

        expired = _make_jwt(self.secret, {"sub": self.app_uid, "iat": now - 600, "exp": now - 300, "jti": "j3"})
        self.assertEqual(self._req("PUT", route, headers={"Authorization": f"Bearer {expired}"})[0], 401)

    def test_vendor_status_and_delete(self) -> None:
        base = f"/moysklad/api/moysklad/vendor/1.0/apps/{self.app_id}/{self.account_id}"
        st_status, _, raw_status = self._req("GET", f"{base}/status", headers=self._valid_bearer())
        self.assertEqual(st_status, 200)
        self.assertEqual(json.loads(raw_status), {"status": "Activated"})

        st_del, _, raw_del = self._req("DELETE", base, body={"cause": "Uninstall"}, headers=self._valid_bearer())
        self.assertEqual(st_del, 200)
        self.assertEqual(raw_del, b"")

    def test_iframe_context_admin_vs_non_admin_and_zero_pii_leak(self) -> None:
        st_adm, _, raw_adm = self._req("GET", "/moysklad/iframe?contextKey=ctx-admin-key")
        self.assertEqual(st_adm, 200)
        html_adm = raw_adm.decode("utf-8")
        self.assertIn("Контекст администратора МойСклад подтверждён", html_adm)
        self.assertNotIn("Sensitive Name Must Not Leak", html_adm)
        self.assertNotIn("admin@v173", html_adm)
        self.assertEqual(_MockContextAPIHandler.last_headers.get("Accept-Encoding"), "gzip")
        self.assertTrue((_MockContextAPIHandler.last_headers.get("Authorization") or "").startswith("Bearer "))

        st_non, _, raw_non = self._req("GET", "/moysklad/iframe?contextKey=ctx-cashier-key")
        self.assertEqual(st_non, 200)
        html_non = raw_non.decode("utf-8")
        self.assertIn("разрешён только администратору аккаунта МойСклад", html_non)

    def test_private_config_loader(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            os.chmod(td, 0o700)
            cfg_path = Path(td) / "moysklad-app.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "app_id": self.app_id,
                        "app_uid": self.app_uid,
                        "secret_key": self.secret,
                        "public_origin": "https://amo.kurzemnek.ru",
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(cfg_path, 0o600)
            loaded = load_config(cfg_path)
            self.assertEqual(loaded.app_uid, self.app_uid)


if __name__ == "__main__":
    unittest.main()
