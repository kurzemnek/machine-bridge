"""Stdio MCP client bridge to a token-gated Machine Bridge hosted gateway.

Used by MCP hosts that only support stdio servers (instead of native Streamable
HTTP MCP). The bearer token is read from a private 0600 file or the
BRIDGE_HOSTED_TOKEN environment variable — never from CLI arguments.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from . import __version__
from .errors import BridgeError
from .hosted import _TOKEN
from .hosted_gateway import MCP_INSTRUCTIONS

TIMEOUT = 20
MAX_RESPONSE_BYTES = 256 * 1024
MAX_ERROR_BYTES = 4096


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise BridgeError("hosted_response_invalid")


def _hosted_http_transport(method: str, url: str, headers: dict, body: bytes | None,
                           timeout: int, max_bytes: int):
    """Dedicated HTTPS transport that preserves bounded JSON error bodies on 4xx/5xx."""
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    req = Request(url, data=body, headers=headers, method=method)
    try:
        with opener.open(req, timeout=timeout) as response:
            payload = response.read(max_bytes + 1)
            if len(payload) > max_bytes:
                raise BridgeError("hosted_response_too_large")
            return response.status, dict(response.headers.items()), payload
    except HTTPError as exc:
        try:
            payload = exc.read(MAX_ERROR_BYTES)
        except OSError:
            payload = b""
        finally:
            try:
                exc.close()
            except OSError:
                pass
        return exc.code, {}, payload
    except (URLError, TimeoutError, OSError):
        raise BridgeError("hosted_network_error") from None


def read_token(*, token_file: Path | None = None, env_var: str = "BRIDGE_HOSTED_TOKEN") -> str:
    if token_file is not None:
        path = Path(token_file)
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(descriptor, "rb") as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_size > 256:
                    raise BridgeError("hosted_token_file_invalid")
                raw = stream.read(257).decode("ascii").strip()
        except BridgeError:
            raise
        except (OSError, UnicodeError):
            raise BridgeError("hosted_token_file_invalid") from None
    else:
        raw = os.environ.get(env_var, "").strip()
    if not _TOKEN.fullmatch(raw):
        raise BridgeError("hosted_token_invalid")
    return raw


def _validate_origin(url: str) -> str:
    try:
        parsed = urlsplit(url)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
                or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
            raise ValueError
        parsed.port
        return "https://" + parsed.netloc
    except (ValueError, TypeError):
        raise BridgeError("hosted_url_invalid") from None


class RemoteAnalystClient:
    """Calls /hosted/v1/schema and /hosted/v1/query with a time-limited Bearer token."""

    def __init__(self, service_url: str, token: str, *, transport=None):
        self._origin = _validate_origin(service_url)
        if not _TOKEN.fullmatch(token):
            raise BridgeError("hosted_token_invalid")
        self._token = token
        self._transport = transport or _hosted_http_transport

    def _call(self, method: str, path: str, payload: dict | None = None) -> dict:
        headers = {
            "Authorization": "Bearer " + self._token,
            "Accept": "application/json",
        }
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
        try:
            status, _, raw = self._transport(method, self._origin + path, headers, body, TIMEOUT, MAX_RESPONSE_BYTES)
        except BridgeError:
            raise
        except Exception:
            raise BridgeError("hosted_network_error") from None
        if len(raw) > MAX_RESPONSE_BYTES:
            raise BridgeError("hosted_response_too_large")
        data = None
        if raw:
            try:
                data = json.loads(raw)
            except (ValueError, UnicodeError):
                data = None
        if status != 200:
            code = (data.get("error") if isinstance(data, dict) and isinstance(data.get("error"), str)
                    else ("hosted_token_invalid" if status == 401
                          else "hosted_rate_limited" if status == 429
                          else "hosted_request_failed"))
            raise BridgeError(code)
        if not isinstance(data, dict):
            raise BridgeError("hosted_response_invalid")
        return data

    def status(self) -> dict:
        return self._call("GET", "/hosted/v1/status")

    def schema(self) -> dict:
        return self._call("GET", "/hosted/v1/schema")

    def query(self, sql: str, limit: int = 200) -> dict:
        return self._call("POST", "/hosted/v1/query", {"sql": sql, "limit": limit})


def build_remote_server(service_url: str, token: str, *, transport=None):
    try:
        from mcp.server import MCPServer
        from mcp.server.mcpserver.exceptions import ToolError
        from mcp.types import ToolAnnotations
    except ImportError:
        raise BridgeError("mcp_dependency_missing") from None

    client = RemoteAnalystClient(service_url, token, transport=transport)
    server = MCPServer(
        "Машинный мост", version=__version__, log_level="ERROR",
        instructions=MCP_INSTRUCTIONS,
    )
    hints = ToolAnnotations(readOnlyHint=True, destructiveHint=False,
                            idempotentHint=True, openWorldHint=False)

    @server.tool(annotations=hints, structured_output=True)
    def bridge_schema() -> dict[str, Any]:
        """Get the permitted tables, joins, units, metric limits and snapshot freshness."""
        try:
            return client.schema()
        except BridgeError as exc:
            raise ToolError(exc.code) from None

    @server.tool(annotations=hints, structured_output=True)
    def bridge_query(sql: str, limit: int = 200) -> dict[str, Any]:
        """Execute a bounded, read-only SELECT for this installation. No tenant/path parameter."""
        try:
            return client.query(sql, limit)
        except BridgeError as exc:
            raise ToolError(exc.code) from None

    return server


def serve_remote(service_url: str, *, token_file: Path | None = None) -> None:
    token = read_token(token_file=token_file)
    build_remote_server(service_url, token).run(transport="stdio")
