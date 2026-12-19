"""Token-gated remote analyst & MCP Streamable HTTP gateway for hosted mode.

This server only needs read-only access to the canonical published share
directory (<share_root>/<tenant>/analytics.sqlite3) and the HostedStore
database (SHA-256 token hashes and UTC expiry timers). It never mounts CRM
OAuth tokens or tenant HMAC keys.

Every HTTP request verifies Authorization: Bearer <token> against exact UTC
expiration and revocation before touching any analytics database.
"""

from __future__ import annotations

from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import stat
import threading
import time
from urllib.parse import urlsplit

from . import __version__
from .analyst import Analyst
from .core import _tenant
from .errors import BridgeError
from .hosted import HostedStore

MAX_REQUEST_BODY = 32768
MCP_PROTOCOL_VERSION = "2025-03-26"
MCP_INSTRUCTIONS = (
    "Read bridge_schema before querying. Query only published analytics. "
    "Budget is not payment/revenue. Report snapshot freshness, period and SQL. "
    "No payment/spend/history sources are available. Money is integer minor units. "
    "Do not infer missing metrics or merge different currencies."
)
MCP_TOOLS = [
    {
        "name": "bridge_schema",
        "description": "Get the permitted tables, joins, units, metric limits and snapshot freshness.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "bridge_query",
        "description": "Execute a bounded, read-only SELECT for this installation. No tenant/path parameter.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sql": {"type": "string", "description": "Read-only SELECT or WITH query."},
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 200,
                    "default": 200,
                    "description": "Maximum number of returned rows (1..200).",
                },
            },
            "required": ["sql"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
]


def _json(raw: bytes) -> dict:
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError
            result[key] = value
        return result

    def invalid(_):
        raise ValueError

    value = json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)
    if not isinstance(value, dict):
        raise ValueError
    return value


class _RateLimiter:
    def __init__(self, *, clock=time.monotonic):
        self._clock = clock
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def allow(self, grant_id: str, limit_per_minute: int) -> bool:
        now = self._clock()
        cutoff = now - 60.0
        with self._lock:
            if len(self._buckets) > 2048:
                stale = [key for key, bucket in self._buckets.items() if not bucket or bucket[-1] <= cutoff]
                for key in stale:
                    del self._buckets[key]
            bucket = self._buckets.setdefault(grant_id, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit_per_minute:
                return False
            bucket.append(now)
            return True


def _tenant_database(share_root: Path, tenant: str) -> Path:
    _tenant(tenant)
    root = Path(share_root).absolute()
    tenant_dir = root / tenant
    db = tenant_dir / "analytics.sqlite3"
    try:
        if root.is_symlink() or not root.is_dir():
            raise BridgeError("snapshot_missing")
        if tenant_dir.is_symlink() or not tenant_dir.is_dir():
            raise BridgeError("snapshot_missing")
        info = db.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise BridgeError("snapshot_missing")
    except FileNotFoundError:
        raise BridgeError("snapshot_missing") from None
    except OSError:
        raise BridgeError("snapshot_unavailable") from None
    return db


def hosted_mcp_configuration(service_url: str, *, mode: str = "http", token_file: str | None = None) -> dict:
    """Generate a public MCP client configuration without embedding raw secrets."""
    try:
        parsed = urlsplit(service_url)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
                or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
            raise ValueError
        parsed.port
    except (ValueError, TypeError):
        raise BridgeError("hosted_url_invalid") from None
    origin = "https://" + parsed.netloc
    if mode == "http":
        return {
            "mcpServers": {
                "machine-bridge-hosted": {
                    "type": "http",
                    "url": origin + "/mcp",
                    "headers": {
                        "Authorization": "Bearer ${BRIDGE_HOSTED_TOKEN}",
                    },
                }
            }
        }
    if mode == "stdio":
        args = ["mcp-remote", "--url", origin]
        if token_file:
            args.extend(["--token-file", token_file])
        return {
            "mcpServers": {
                "machine-bridge-hosted": {
                    "command": "machine-bridge",
                    "args": args,
                }
            }
        }
    raise BridgeError("hosted_configuration_invalid")


class _GatewayServer(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = True

    def __init__(self, address, store: HostedStore, share_root: Path, expected_host: str, *, clock=None):
        self.store = store
        self.share_root = Path(share_root).absolute()
        self.expected_host = expected_host
        self.rate_limiter = _RateLimiter(clock=clock or time.monotonic)
        self._slots = threading.BoundedSemaphore(16)
        super().__init__(address, _GatewayHandler)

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

    def handle_error(self, request, client_address):
        pass


class _GatewayHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "MachineBridge"
    sys_version = ""

    def log_message(self, format, *args):
        pass

    def _reply(self, status: int, body: dict | None = None, *, headers: dict[str, str] | None = None):
        payload = b"" if status == 202 and body is None else json.dumps(
            body if body is not None else {}, ensure_ascii=False, allow_nan=False
        ).encode("utf-8")
        self.send_response(status)
        if payload:
            self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        self.send_header("Connection", "close")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if payload:
            self.wfile.write(payload)
        self.close_connection = True

    def send_error(self, code, message=None, explain=None):
        self._reply(code, {"ok": False, "error": "hosted_http_invalid"})

    def _route(self):
        if len(self.path) > 2048 or len(self.headers.get_all("Host", [])) != 1:
            raise BridgeError("hosted_http_invalid")
        if self.headers["Host"] != self.server.expected_host:
            raise BridgeError("hosted_http_invalid")
        if self.headers.get_all("Origin"):
            raise BridgeError("hosted_http_invalid")
        parsed = urlsplit(self.path)
        if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment:
            raise BridgeError("hosted_http_invalid")
        return parsed.path

    def _authenticate(self) -> dict:
        auth_headers = self.headers.get_all("Authorization", [])
        if len(auth_headers) != 1:
            raise BridgeError("hosted_token_invalid")
        header = auth_headers[0]
        if not header.startswith("Bearer "):
            raise BridgeError("hosted_token_invalid")
        token = header[7:]
        grant = self.server.store.authenticate(token)
        if not self.server.rate_limiter.allow(grant["grant_id"], grant["max_queries_per_minute"]):
            raise BridgeError("hosted_rate_limited")
        return grant

    def _read_json_body(self) -> dict:
        if (self.headers.get_all("Transfer-Encoding")
                or len(self.headers.get_all("Content-Type", [])) != 1
                or self.headers.get_content_type() != "application/json"
                or len(self.headers.get_all("Content-Length", [])) != 1):
            raise BridgeError("hosted_http_invalid")
        length = int(self.headers["Content-Length"])
        if not 1 <= length <= MAX_REQUEST_BODY:
            raise BridgeError("hosted_http_invalid")
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise BridgeError("hosted_http_invalid")
        return _json(raw)

    def _analyst(self, grant: dict) -> Analyst:
        return Analyst(_tenant_database(self.server.share_root, grant["tenant"]))

    def _handle_auth_error(self, error: BridgeError):
        if error.code in ("hosted_token_invalid", "hosted_token_expired", "hosted_token_revoked"):
            self._reply(401, {"ok": False, "error": error.code},
                        headers={"WWW-Authenticate": 'Bearer realm="machine-bridge"'})
        elif error.code == "hosted_rate_limited":
            self._reply(429, {"ok": False, "error": error.code})
        elif error.code in ("snapshot_missing", "snapshot_unavailable", "snapshot_invalid"):
            self._reply(409, {"ok": False, "error": error.code})
        elif error.code in ("query_invalid", "query_rejected", "query_result_too_large"):
            self._reply(400, {"ok": False, "error": error.code})
        else:
            self._reply(400, {"ok": False, "error": "hosted_request_rejected"})

    def do_GET(self):
        try:
            route = self._route()
            if route not in ("/hosted/v1/status", "/hosted/v1/schema"):
                self._reply(404, {"ok": False, "error": "hosted_not_found"})
                return
            grant = self._authenticate()
            if route == "/hosted/v1/status":
                snapshot = None
                try:
                    snapshot = self._analyst(grant).info()
                except BridgeError:
                    snapshot = None
                self._reply(200, {
                    "ok": True,
                    "grant_id": grant["grant_id"],
                    "tenant": grant["tenant"],
                    "connected": grant["connected"],
                    "status": grant["status"],
                    "expires_at": grant["expires_at"],
                    "remaining_seconds": grant["remaining_seconds"],
                    "snapshot": snapshot,
                })
                return
            schema = self._analyst(grant).schema()
            self.server.store.record_usage(grant["grant_id"])
            schema["access"] = {
                "expires_at": grant["expires_at"],
                "remaining_seconds": grant["remaining_seconds"],
            }
            self._reply(200, schema)
        except BridgeError as error:
            self._handle_auth_error(error)
        except Exception:
            self._reply(500, {"ok": False, "error": "hosted_operation_failed"})

    def _mcp_result(self, req_id, result: dict) -> dict:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def _mcp_error(self, req_id, code: int, message: str) -> dict:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    def _handle_mcp(self, grant: dict, payload: dict):
        if payload.get("jsonrpc") != "2.0" or type(payload.get("method")) is not str:
            self._reply(400, self._mcp_error(payload.get("id"), -32600, "invalid_request"))
            return
        method = payload["method"]
        req_id = payload.get("id")
        params = payload.get("params", {})
        if params is None:
            params = {}
        if not isinstance(params, dict):
            self._reply(200, self._mcp_error(req_id, -32602, "invalid_params"))
            return

        if method == "notifications/initialized":
            self._reply(202, None)
            return
        if req_id is None or type(req_id) not in (int, str):
            self._reply(400, self._mcp_error(None, -32600, "invalid_request"))
            return
        if method == "ping":
            self._reply(200, self._mcp_result(req_id, {}))
            return
        if method == "initialize":
            self._reply(200, self._mcp_result(req_id, {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "Машинный мост", "version": __version__},
                "instructions": MCP_INSTRUCTIONS,
            }))
            return
        if method == "tools/list":
            self._reply(200, self._mcp_result(req_id, {"tools": MCP_TOOLS}))
            return
        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments", {})
            if not isinstance(arguments, dict):
                self._reply(200, self._mcp_error(req_id, -32602, "invalid_params"))
                return
            try:
                if tool_name == "bridge_schema":
                    if arguments:
                        raise BridgeError("query_invalid")
                    data = self._analyst(grant).schema()
                    self.server.store.record_usage(grant["grant_id"])
                elif tool_name == "bridge_query":
                    if set(arguments) - {"sql", "limit"} or "sql" not in arguments:
                        raise BridgeError("query_invalid")
                    limit = arguments.get("limit", 200)
                    data = self._analyst(grant).query(arguments["sql"], limit)
                    self.server.store.record_usage(grant["grant_id"])
                else:
                    self._reply(200, self._mcp_error(req_id, -32602, "unknown_tool"))
                    return
                self._reply(200, self._mcp_result(req_id, {
                    "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False, allow_nan=False)}],
                    "structuredContent": data,
                    "isError": False,
                }))
            except BridgeError as exc:
                self._reply(200, self._mcp_result(req_id, {
                    "content": [{"type": "text", "text": exc.code}],
                    "isError": True,
                }))
            return
        self._reply(200, self._mcp_error(req_id, -32601, "method_not_found"))

    def do_POST(self):
        try:
            route = self._route()
            if route not in ("/hosted/v1/query", "/mcp"):
                self._reply(404, {"ok": False, "error": "hosted_not_found"})
                return
            grant = self._authenticate()
            body = self._read_json_body()
            if route == "/mcp":
                self._handle_mcp(grant, body)
                return
            if set(body) - {"sql", "limit"} or "sql" not in body:
                raise BridgeError("query_invalid")
            limit = body.get("limit", 200)
            result = self._analyst(grant).query(body["sql"], limit)
            self.server.store.record_usage(grant["grant_id"])
            self._reply(200, result)
        except BridgeError as error:
            self._handle_auth_error(error)
        except (ValueError, TypeError, UnicodeError, RecursionError):
            self._reply(400, {"ok": False, "error": "hosted_request_rejected"})
        except Exception:
            self._reply(500, {"ok": False, "error": "hosted_operation_failed"})


def make_hosted_gateway(
    store: HostedStore,
    share_root: Path | str,
    expected_host: str,
    *,
    port: int = 8769,
    clock=None,
) -> _GatewayServer:
    if (type(expected_host) is not str or not expected_host or len(expected_host) > 255
            or any(c in expected_host for c in " /\r\n\t@")
            or type(port) is not int or not 0 <= port <= 65535):
        raise BridgeError("hosted_configuration_invalid")
    return _GatewayServer(("127.0.0.1", port), store, Path(share_root), expected_host, clock=clock)
