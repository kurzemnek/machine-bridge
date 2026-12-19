"""Loopback HTTP adapter for the OAuth broker, for a future trusted TLS proxy.

This is a local pilot server. It never binds a public interface, logs requests,
or trusts forwarding headers. The reverse proxy must preserve the configured
Host and disable request/query/header/body logging on these routes.
"""

from http.cookies import SimpleCookie, CookieError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import time
from urllib.parse import parse_qs, urlsplit

from .amocrm import _configuration
from .errors import BridgeError

COOKIE = "__Host-bridge_session"
MAX_REQUEST_BODY = 32768
_HOSTED_PUBLIC_ERRORS = frozenset({
    "hosted_token_invalid",
    "hosted_token_expired",
    "hosted_token_revoked",
    "hosted_account_mismatch",
    "hosted_currency_mismatch",
    "hosted_grant_conflict",
    "pairing_hosted_unavailable",
})


def _query(raw: str, allowed: set[str]) -> dict:
    try:
        values = parse_qs(raw, keep_blank_values=True, strict_parsing=True,
                          max_num_fields=10, errors="strict")
        if set(values) - allowed or any(len(v) != 1 for v in values.values()):
            raise ValueError
        return {key: items[0] for key, items in values.items()}
    except (ValueError, UnicodeError):
        raise BridgeError("oauth_http_invalid") from None


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = True

    def __init__(self, address, handler, broker, host, pairing=None, hosted_runtime=None):
        self.broker, self.expected_host = broker, host
        self.pairing = pairing
        self.hosted_runtime = hosted_runtime
        self._slots = threading.BoundedSemaphore(8)
        self._last_cleanup = time.monotonic()
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            self.shutdown_request(request)

    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(5)
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def service_actions(self):
        if time.monotonic() - self._last_cleanup >= 30:
            try:
                self.broker.cleanup()
            except BridgeError:
                pass
            self._last_cleanup = time.monotonic()

    def handle_error(self, request, client_address):
        pass  # no raw request or exception traceback, even on a disconnected peer


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "MachineBridge"
    sys_version = ""

    def log_message(self, format, *args):
        pass

    def _reply(self, status, body=None, *, headers=None):
        payload = json.dumps(body or {}, ensure_ascii=True).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        self.send_header("Connection", "close")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(payload)
        self.close_connection = True

    def send_error(self, code, message=None, explain=None):
        self._reply(code, {"ok": False, "error": "oauth_http_invalid"})

    def _route(self):
        if len(self.path) > 8192 or len(self.headers.get_all("Host", [])) != 1:
            raise BridgeError("oauth_http_invalid")
        if self.headers["Host"] != self.server.expected_host:
            raise BridgeError("oauth_http_invalid")
        parsed = urlsplit(self.path)
        if parsed.scheme or parsed.netloc or parsed.fragment:
            raise BridgeError("oauth_http_invalid")
        return parsed

    def do_GET(self):
        try:
            route = self._route()
            if route.path == "/connect":
                values = _query(route.query, {"ticket"})
                if set(values) != {"ticket"}:
                    raise BridgeError("oauth_http_invalid")
                begin = self.server.broker.begin(values["ticket"])
                self._reply(302, headers={
                    "Location": begin["authorization_url"],
                    "Set-Cookie": f"{COOKIE}={begin['session']}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=900",
                })
            elif route.path == "/callback":
                values = _query(route.query, {
                    "state", "code", "referer", "platform", "error", "from_widget", "client_id",
                })
                if "state" not in values or (("code" in values) == ("error" in values)):
                    raise BridgeError("oauth_http_invalid")
                if "client_id" in values and values["client_id"] != self.server.broker.client_id:
                    raise BridgeError("oauth_http_invalid")
                if len(self.headers.get_all("Cookie", [])) != 1:
                    raise BridgeError("oauth_http_invalid")
                raw_cookie = self.headers["Cookie"]
                if sum(part.partition("=")[0].strip() == COOKIE for part in raw_cookie.split(";")) != 1:
                    raise BridgeError("oauth_http_invalid")
                cookies = SimpleCookie()
                cookies.load(raw_cookie)
                if COOKIE not in cookies:
                    raise BridgeError("oauth_http_invalid")
                installation_id = self.server.broker.callback(
                    values["state"], cookies[COOKIE].value, values.get("referer", ""),
                    code=values.get("code"), error=values.get("error"),
                    platform=values.get("platform", ""),
                )
                clear_cookie = {"Set-Cookie": f"{COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0"}
                if self.server.hosted_runtime is not None:
                    hosted_result = self.server.hosted_runtime.complete_oauth_callback(
                        self.server.broker, installation_id
                    )
                    if hosted_result.get("hosted"):
                        ready_msg = (
                            "Authorization processed. Hosted analytics database is ready."
                            if hosted_result["published"]
                            else "Authorization saved. Initial sync failed and will be retried."
                        )
                        self._reply(200, {
                            "ok": True,
                            "hosted": True,
                            "tenant": hosted_result["tenant"],
                            "phase": hosted_result["phase"],
                            "deal_count": hosted_result["deal_count"],
                            "published": hosted_result["published"],
                            "message": ready_msg,
                        }, headers=clear_cookie)
                        return
                self._reply(200, {"ok": True, "message": "Authorization processed. Return to the installer."},
                            headers=clear_cookie)
            else:
                self._reply(404, {"ok": False, "error": "oauth_http_not_found"})
        except (BridgeError, CookieError, ValueError, UnicodeError):
            self._reply(400, {"ok": False, "error": "oauth_request_rejected"})
        except Exception:
            self._reply(500, {"ok": False, "error": "oauth_operation_failed"})

    def _widget_cors(self):
        origins = self.headers.get_all("Origin", [])
        if (self.server.pairing is None or len(origins) != 1
                or not self.server.pairing.allowed_origin(origins[0])):
            raise BridgeError("oauth_http_invalid")
        return {"Access-Control-Allow-Origin": origins[0], "Vary": "Origin"}

    def do_OPTIONS(self):
        try:
            route = self._route()
            if route.path != "/widget/pairing" or route.query:
                raise BridgeError("oauth_http_invalid")
            headers = self._widget_cors()
            if (self.headers.get_all("Access-Control-Request-Method", []) != ["POST"]
                    or len(self.headers.get_all("Access-Control-Request-Headers", [])) != 1
                    or set(x.strip().lower() for x in self.headers["Access-Control-Request-Headers"].split(","))
                    - {"content-type", "x-auth-token"}):
                raise BridgeError("oauth_http_invalid")
            headers.update({"Access-Control-Allow-Methods": "POST",
                            "Access-Control-Allow-Headers": "Content-Type, X-Auth-Token",
                            "Access-Control-Max-Age": "300"})
            self._reply(200, headers=headers)
        except (BridgeError, ValueError, UnicodeError):
            self._reply(400, {"ok": False, "error": "oauth_request_rejected"})

    def do_POST(self):
        cors = {}
        try:
            route = self._route()
            if route.path not in ("/claim", "/claim-status", "/widget/pairing", "/pairing/redeem") or route.query:
                raise BridgeError("oauth_http_invalid")
            if route.path in ("/widget/pairing", "/pairing/redeem") and self.server.pairing is None:
                self._reply(404, {"ok": False, "error": "oauth_http_not_found"})
                return
            if route.path == "/widget/pairing":
                cors = self._widget_cors()
                if len(self.headers.get_all("X-Auth-Token", [])) != 1:
                    raise BridgeError("oauth_http_invalid")
            elif self.headers.get_all("Origin"):
                # Claim and worker redemption are never browser CORS endpoints.
                raise BridgeError("oauth_http_invalid")
            if self.headers.get_all("Transfer-Encoding"):
                raise BridgeError("oauth_http_invalid")
            if (self.headers.get_content_type() != "application/json"
                    or len(self.headers.get_all("Content-Type", [])) != 1
                    or len(self.headers.get_all("Content-Length", [])) != 1):
                raise BridgeError("oauth_http_invalid")
            length = int(self.headers["Content-Length"])
            if not 1 <= length <= MAX_REQUEST_BODY:
                raise BridgeError("oauth_http_invalid")
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise BridgeError("oauth_http_invalid")
            def unique_pairs(pairs):
                result = {}
                for key, value in pairs:
                    if key in result:
                        raise ValueError
                    result[key] = value
                return result
            def invalid_constant(_):
                raise ValueError
            values = json.loads(raw, object_pairs_hook=unique_pairs, parse_constant=invalid_constant)
            if not isinstance(values, dict):
                raise BridgeError("oauth_http_invalid")
            if route.path == "/widget/pairing":
                if set(values) == {"currency", "mode"}:
                    result = self.server.pairing.issue(
                        self.headers["X-Auth-Token"], values["currency"],
                        values["mode"], self.headers["Origin"],
                    )
                elif set(values) == {"currency", "mode", "grant_token"} and values.get("mode") == "hosted":
                    result = self.server.pairing.issue(
                        self.headers["X-Auth-Token"], values["currency"],
                        values["mode"], self.headers["Origin"],
                        grant_token=values["grant_token"],
                    )
                else:
                    raise BridgeError("oauth_http_invalid")
            elif route.path == "/pairing/redeem":
                if set(values) != {"code", "challenge", "tenant", "currency"}:
                    raise BridgeError("oauth_http_invalid")
                result = self.server.pairing.redeem(values["code"], values["challenge"],
                                                   values["tenant"], values["currency"])
            else:
                if set(values) != {"installation_id", "proof"}:
                    raise BridgeError("oauth_http_invalid")
                action = (self.server.broker.claim_status if route.path == "/claim-status"
                          else self.server.broker.claim)
                result = action(values["installation_id"], values["proof"])
            self._reply(200, result, headers=cors)
        except BridgeError as error:
            code = error.code if error.code in _HOSTED_PUBLIC_ERRORS else "oauth_request_rejected"
            self._reply(400, {"ok": False, "error": code}, headers=cors)
        except (ValueError, TypeError, UnicodeError, RecursionError):
            self._reply(400, {"ok": False, "error": "oauth_request_rejected"}, headers=cors)
        except Exception:
            self._reply(500, {"ok": False, "error": "oauth_operation_failed"}, headers=cors)


def make_server(broker, redirect_uri: str, *, port: int = 8765, pairing=None, hosted_runtime=None):
    _configuration("configuration-check", redirect_uri)
    callback = urlsplit(redirect_uri)
    if callback.path != "/callback" or callback.query:
        raise BridgeError("oauth_callback_path_invalid")
    return _Server(("127.0.0.1", port), _Handler, broker, callback.netloc, pairing, hosted_runtime)
