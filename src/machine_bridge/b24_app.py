"""Bitrix24 Marketplace HTTPS Application Handler (kurzemnek.machinebridge).

Pure Python stdlib loopback HTTP server designed to run behind a TLS reverse
proxy (nginx on amo.kurzemnek.ru). Never logs access logs, query strings,
POST bodies, AUTH_ID, REFRESH_ID, client_secret, or tokens. Never leaks
secrets or raw upstream error bodies in HTML, JSON, or exceptions.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
from pathlib import Path
import re
import signal
import sys
import threading
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from . import __version__
from .errors import BridgeError
from .private_files import read_private_json

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8769
DEFAULT_APP_CODE = "kurzemnek.machinebridge"
DEFAULT_PUBLIC_ORIGIN = "https://amo.kurzemnek.ru"

MAX_REQUEST_BODY = 32768
MAX_PATH_LENGTH = 8192
MAX_QUERY_FIELDS = 32
MAX_FORM_FIELDS = 64
PROBE_TIMEOUT = 5
PROBE_MAX_BODY = 65536
MAX_CONCURRENT_REQUESTS = 16

BITRIX24_SDK_URL = "https://api.bitrix24.com/api/v1/"
DOCS_BITRIX24_URL = "https://kurzemnek.ru/tools/bridge/bitrix24"
EULA_URL = "https://kurzemnek.ru/tools/bridge/eula"
PRIVACY_URL = "https://kurzemnek.ru/tools/bridge/privacy"
SUPPORT_EMAIL = "v@kurzemnek.ru"

CSP_HEADER = (
    "default-src 'self' 'unsafe-inline'; "
    "script-src 'self' 'unsafe-inline' https://api.bitrix24.com; "
    "img-src 'self' data:; "
    "style-src 'self' 'unsafe-inline'; "
    "frame-ancestors https://*.bitrix24.ru https://*.bitrix24.by "
    "https://*.bitrix24.kz https://*.bitrix24.com https://*.bitrix24.tech"
)

SECURITY_HEADERS = {
    "X-Robots-Tag": "noindex, nofollow, noarchive",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": CSP_HEADER,
}

_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_TLD_RE = re.compile(r"[a-z]{2,63}\Z")
_APP_CODE_RE = re.compile(r"[A-Za-z0-9._-]{1,128}\Z")
_MEMBER_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
_PLACEMENT_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}\Z")
_OAUTH_CODE_RE = re.compile(r"[A-Za-z0-9._~-]{8,512}\Z")
_OAUTH_STATE_RE = re.compile(r"[A-Za-z0-9._~-]{8,256}\Z")
_SCOPE_RE = re.compile(r"[a-z0-9_,.:-]{1,128}\Z")
_SCOPE_ITEM_RE = re.compile(r"[a-z0-9_.:-]{1,64}\Z")
_HOST_HEADER_RE = re.compile(r"[a-z0-9.-]{1,253}(?::[0-9]{1,5})?\Z")

_BITRIX24_CLOUD_SUFFIXES = (
    ".bitrix24.ru",
    ".bitrix24.by",
    ".bitrix24.kz",
    ".bitrix24.com",
    ".bitrix24.tech",
    ".bitrix24.eu",
    ".bitrix24.de",
    ".bitrix24.ua",
    ".bitrix24.pl",
    ".bitrix24.fr",
    ".bitrix24.es",
    ".bitrix24.it",
    ".bitrix24.br",
    ".bitrix24.in",
    ".bitrix24.cn",
    ".bitrix24.jp",
    ".bitrix24.tr",
    ".bitrix24.vn",
    ".bitrix24.id",
    ".bitrix24.com.br",
    ".bitrix24.com.tr",
)

_ALLOWED_LANGS = frozenset({"ru", "en", "de", "ua", "kz", "by"})
_ALLOWED_PROTOCOLS = frozenset({"0", "1", "http", "https"})
_OAUTH_CALLBACK_KEYS = frozenset({"code", "domain", "member_id", "state", "scope", "server_domain"})
_BITRIX24_OAUTH_HOSTS = frozenset({"oauth.bitrix.info", "oauth.bitrix24.tech"})
_HANDLER_OAUTH_CODE_RE = re.compile(r"[A-Za-z0-9._~-]{4,512}\Z")
_CONFIG_REQUIRED_KEYS = frozenset({"app_code", "client_id", "client_secret", "public_origin"})
_CONFIG_OPTIONAL_KEYS = frozenset({"allowed_hosts"})


def _is_printable_ascii(value: object, max_len: int) -> bool:
    return (
        type(value) is str
        and 1 <= len(value) <= max_len
        and value.isascii()
        and all(33 <= ord(ch) <= 126 for ch in value)
    )


def validate_domain(value: object) -> str:
    """Validate a Bitrix24 portal hostname as a strict FQDN (no schemes/paths/IPs)."""
    if not _is_printable_ascii(value, 253):
        raise BridgeError("b24_app_invalid_domain")
    host = value.lower()
    if host.startswith(".") or host.endswith(".") or ".." in host:
        raise BridgeError("b24_app_invalid_domain")
    labels = host.split(".")
    if len(labels) < 2:
        raise BridgeError("b24_app_invalid_domain")
    if not all(_LABEL_RE.fullmatch(label) for label in labels):
        raise BridgeError("b24_app_invalid_domain")
    if not _TLD_RE.fullmatch(labels[-1]):
        raise BridgeError("b24_app_invalid_domain")
    return host


def is_bitrix24_cloud_domain(domain: str) -> bool:
    """Return True if normalized domain is a subdomain of an official Bitrix24 cloud zone."""
    for suffix in _BITRIX24_CLOUD_SUFFIXES:
        if domain.endswith(suffix) and len(domain) > len(suffix):
            prefix = domain[: -len(suffix)]
            if prefix and not prefix.startswith(".") and not prefix.endswith("."):
                return True
    return False


def validate_member_id(value: object) -> str:
    if type(value) is not str or not _MEMBER_ID_RE.fullmatch(value):
        raise BridgeError("b24_app_invalid_member_id")
    return value


def validate_oauth_code(value: object) -> str:
    if type(value) is not str or not _OAUTH_CODE_RE.fullmatch(value):
        raise BridgeError("b24_app_invalid_oauth_callback")
    return value


def validate_oauth_state(value: object) -> str:
    if type(value) is not str or not _OAUTH_STATE_RE.fullmatch(value):
        raise BridgeError("b24_app_invalid_oauth_callback")
    return value


def validate_public_origin(value: object) -> tuple[str, str]:
    """Validate public_origin (https://<fqdn>[:port]) and return (origin, netloc)."""
    if not _is_printable_ascii(value, 300):
        raise BridgeError("b24_app_config_invalid")
    bad = False
    scheme = ""
    hostname = ""
    port = None
    try:
        parsed = urlsplit(value)
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname or ""
        port = parsed.port
        if (
            scheme != "https"
            or parsed.path
            or parsed.query
            or parsed.fragment
            or parsed.username is not None
            or parsed.password is not None
        ):
            bad = True
        if port is not None and not 1 <= port <= 65535:
            bad = True
    except ValueError:
        bad = True
    if bad:
        raise BridgeError("b24_app_config_invalid")
    host_bad = False
    normalized_host = ""
    try:
        normalized_host = validate_domain(hostname)
    except BridgeError:
        host_bad = True
    if host_bad:
        raise BridgeError("b24_app_config_invalid")
    if port is None or port == 443:
        netloc = normalized_host
    else:
        netloc = f"{normalized_host}:{port}"
    return f"https://{netloc}", netloc


def _validate_allowed_host_entry(value: object) -> str:
    if not _is_printable_ascii(value, 260):
        raise BridgeError("b24_app_config_invalid")
    lowered = value.lower()
    if not _HOST_HEADER_RE.fullmatch(lowered):
        raise BridgeError("b24_app_config_invalid")
    host_part, sep, port_part = lowered.partition(":")
    if sep:
        if not port_part.isdigit():
            raise BridgeError("b24_app_config_invalid")
        port_num = int(port_part)
        if not 1 <= port_num <= 65535:
            raise BridgeError("b24_app_config_invalid")
    if host_part != "127.0.0.1":
        host_bad = False
        try:
            validate_domain(host_part)
        except BridgeError:
            host_bad = True
        if host_bad:
            raise BridgeError("b24_app_config_invalid")
    return lowered


def _validate_bind_host(host: str) -> str:
    if not _is_printable_ascii(host, 253):
        raise BridgeError("b24_app_bind_host_invalid")
    if host == "localhost":
        return "127.0.0.1"
    valid_loopback = False
    try:
        addr = ipaddress.ip_address(host)
        valid_loopback = addr.is_loopback
    except ValueError:
        valid_loopback = False
    if not valid_loopback:
        raise BridgeError("b24_app_bind_host_invalid")
    return host


@dataclass(frozen=True)
class AppConfig:
    app_code: str = DEFAULT_APP_CODE
    client_id: str = ""
    client_secret: str = field(default="", repr=False)
    public_origin: str = DEFAULT_PUBLIC_ORIGIN
    allowed_hosts: tuple[str, ...] = ()

    def __repr__(self) -> str:
        return (
            f"AppConfig(app_code={self.app_code!r}, "
            f"public_origin={self.public_origin!r})"
        )

    def effective_hosts(self) -> frozenset[str]:
        _, netloc = validate_public_origin(self.public_origin)
        return frozenset({netloc, *self.allowed_hosts})


def load_config(path: Path) -> AppConfig:
    """Read and strictly validate a 0600 JSON configuration file."""
    failed = False
    raw = None
    try:
        raw = read_private_json(Path(path))
    except BridgeError:
        failed = True
    if failed or type(raw) is not dict:
        raise BridgeError("b24_app_config_invalid")

    keys = set(raw)
    if not _CONFIG_REQUIRED_KEYS <= keys or not keys <= (_CONFIG_REQUIRED_KEYS | _CONFIG_OPTIONAL_KEYS):
        raise BridgeError("b24_app_config_invalid")

    app_code = raw["app_code"]
    if type(app_code) is not str or not _APP_CODE_RE.fullmatch(app_code):
        raise BridgeError("b24_app_config_invalid")

    client_id = raw["client_id"]
    if not _is_printable_ascii(client_id, 256):
        raise BridgeError("b24_app_config_invalid")

    client_secret = raw["client_secret"]
    if not _is_printable_ascii(client_secret, 1024):
        raise BridgeError("b24_app_config_invalid")

    public_origin, _ = validate_public_origin(raw["public_origin"])

    extra_hosts: list[str] = []
    if "allowed_hosts" in raw:
        raw_hosts = raw["allowed_hosts"]
        if type(raw_hosts) is not list or len(raw_hosts) > 16:
            raise BridgeError("b24_app_config_invalid")
        for item in raw_hosts:
            extra_hosts.append(_validate_allowed_host_entry(item))

    return AppConfig(
        app_code=app_code,
        client_id=client_id,
        client_secret=client_secret,
        public_origin=public_origin,
        allowed_hosts=tuple(extra_hosts),
    )


def _strict_json_object(raw: bytes) -> dict:
    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError
            result[key] = value
        return result

    def invalid_constant(_):
        raise ValueError

    bad = False
    value = None
    try:
        value = json.loads(raw, object_pairs_hook=unique_pairs, parse_constant=invalid_constant)
        if type(value) is not dict:
            bad = True
    except (ValueError, TypeError, UnicodeError, RecursionError):
        bad = True
    if bad:
        raise BridgeError("b24_app_invalid_json")
    return value


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _stdlib_probe_transport(method: str, url: str, headers: dict, timeout: int, max_body: int):
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    request = Request(url, headers=headers, method=method)
    try:
        response = opener.open(request, timeout=timeout)
    except HTTPError as exc:
        status = exc.code
        exc.close()
        return status, b""
    with response:
        payload = response.read(max_body + 1)
        return response.status, payload


def _stdlib_oauth_transport(url: str, timeout: int, max_body: int) -> tuple[int, bytes]:
    """Fetch Bitrix24 OAuth token endpoint, allowing at most 1 redirect within official OAuth hosts."""
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    current_url = url
    for _hop in range(2):
        request = Request(current_url, headers={"Accept": "application/json"}, method="GET")
        try:
            response = opener.open(request, timeout=timeout)
        except HTTPError as exc:
            status = exc.code
            location = exc.headers.get("Location", "") if exc.headers else ""
            exc.close()
            if status in (301, 302, 303, 307, 308) and _hop == 0 and _is_printable_ascii(location, 2048):
                parsed = urlsplit(location)
                target_host = (parsed.hostname or "").lower()
                if (
                    parsed.scheme.lower() == "https"
                    and target_host in _BITRIX24_OAUTH_HOSTS
                    and parsed.username is None
                    and parsed.password is None
                ):
                    current_url = location
                    continue
            return status, b""
        with response:
            payload = response.read(max_body + 1)
            return response.status, payload
    return 502, b""


def exchange_oauth_code(
    config: AppConfig,
    code: str,
    *,
    server_domain: str | None = None,
    transport=None,
) -> bool:
    """Perform stateless Bitrix24 OAuth authorization_code verification.

    Strictly allowlists official Bitrix24 OAuth hosts (oauth.bitrix.info /
    oauth.bitrix24.tech) so client_secret is never sent elsewhere. Immediately
    discards issued tokens in memory without storing or logging them.
    """
    if not config.client_id or not config.client_secret:
        return False
    if type(code) is not str or not _HANDLER_OAUTH_CODE_RE.fullmatch(code):
        return False
    oauth_host = "oauth.bitrix.info"
    if server_domain and server_domain.lower() in _BITRIX24_OAUTH_HOSTS:
        oauth_host = server_domain.lower()

    qs = urlencode({
        "grant_type": "authorization_code",
        "client_id": config.client_id,
        "client_secret": config.client_secret,
        "code": code,
    })
    url = f"https://{oauth_host}/oauth/token/?{qs}"
    runner = transport or _stdlib_oauth_transport
    try:
        status, payload = runner(url, PROBE_TIMEOUT, PROBE_MAX_BODY)
        if status != 200 or type(payload) is not bytes or len(payload) > PROBE_MAX_BODY:
            return False
        doc = _strict_json_object(payload)
        token = doc.get("access_token")
        return type(token) is str and len(token) >= 8
    except Exception:
        return False


def probe_portal_app_info(
    domain: str,
    auth_id: str,
    *,
    transport=None,
    allow_any_fqdn: bool = False,
) -> dict:
    """Optional read-only check against Bitrix24 app.info.json.

    Never stores or logs auth_id; never leaks raw upstream bodies or chained
    exceptions (__context__ is None).
    """
    normalized_domain = validate_domain(domain)
    if not allow_any_fqdn and not is_bitrix24_cloud_domain(normalized_domain):
        raise BridgeError("b24_probe_domain_not_allowed")
    if not _is_printable_ascii(auth_id, 4096) or len(auth_id) < 8:
        raise BridgeError("b24_probe_invalid_auth")

    url = f"https://{normalized_domain}/rest/app.info.json"
    req_headers = {
        "Authorization": f"Bearer {auth_id}",
        "Accept": "application/json",
    }
    runner = transport or _stdlib_probe_transport
    failure = None
    status = 0
    payload = b""
    try:
        status, payload = runner("GET", url, req_headers, PROBE_TIMEOUT, PROBE_MAX_BODY)
        if type(status) is not int or type(payload) is not bytes:
            failure = "b24_probe_network_error"
        elif len(payload) > PROBE_MAX_BODY:
            failure = "b24_probe_response_too_large"
    except BridgeError as err:
        failure = err.code
    except Exception:
        failure = "b24_probe_network_error"
    if failure is not None:
        raise BridgeError(failure)

    if 300 <= status <= 399:
        raise BridgeError("b24_probe_redirect_rejected")
    if status in (401, 403):
        raise BridgeError("b24_probe_unauthorized")
    if status != 200:
        raise BridgeError("b24_probe_upstream_error")

    parse_failed = False
    doc = None
    try:
        doc = _strict_json_object(payload)
    except BridgeError:
        parse_failed = True
    if parse_failed or type(doc) is not dict:
        raise BridgeError("b24_probe_invalid_response")

    result = doc.get("result")
    if type(result) is not dict:
        raise BridgeError("b24_probe_invalid_response")

    installed = bool(result.get("INSTALLED", False))
    raw_scope = result.get("SCOPE", [])
    safe_scopes: list[str] = []
    if type(raw_scope) is list:
        for entry in raw_scope[:32]:
            if type(entry) is str and _SCOPE_ITEM_RE.fullmatch(entry):
                safe_scopes.append(entry)

    return {
        "ok": True,
        "domain": normalized_domain,
        "installed": installed,
        "scope": safe_scopes,
    }


_BASE_CSS = """\
:root {
  color-scheme: light dark;
  --bg: #f6f7f9;
  --surface: #ffffff;
  --surface-alt: #f0f3f7;
  --border: #dce2ea;
  --text: #151b26;
  --muted: #526071;
  --accent: #1d5fd6;
  --accent-soft: #eaf1ff;
  --ok-bg: #e7f6ec;
  --ok-text: #146c35;
  --warn-bg: #fff5e5;
  --warn-text: #8a4b00;
  --err-bg: #fdecec;
  --err-text: #9b1c1c;
  --code-bg: #111827;
  --code-text: #e5eefb;
  --radius: 12px;
  --shadow: 0 1px 2px rgba(16, 24, 40, 0.05), 0 6px 20px rgba(16, 24, 40, 0.04);
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0f141c;
    --surface: #161d28;
    --surface-alt: #1d2635;
    --border: #2a3547;
    --text: #edf2f7;
    --muted: #9aa7b8;
    --accent: #6ea2ff;
    --accent-soft: #1b2c4a;
    --ok-bg: #133120;
    --ok-text: #7be3a2;
    --warn-bg: #36270e;
    --warn-text: #f7cb73;
    --err-bg: #3a1618;
    --err-text: #f8a2a2;
    --code-bg: #0a0f16;
    --code-text: #dce8fb;
    --shadow: 0 1px 2px rgba(0, 0, 0, 0.35);
  }
}
* { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  font-size: 14px;
  line-height: 1.55;
  -webkit-font-smoothing: antialiased;
}
.wrap {
  max-width: 1180px;
  margin: 0 auto;
  padding: 16px 20px 22px;
}
.header {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 16px 22px;
  box-shadow: var(--shadow);
  margin-bottom: 14px;
}
.header-top {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.brand {
  display: flex;
  align-items: center;
  gap: 10px;
}
.brand-mark {
  width: 34px;
  height: 34px;
  border-radius: 9px;
  background: var(--accent);
  color: #ffffff;
  font-weight: 700;
  font-size: 15px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  letter-spacing: -0.02em;
  flex: 0 0 auto;
}
h1 {
  margin: 0;
  font-size: 20px;
  font-weight: 700;
  letter-spacing: -0.015em;
}
.subtitle {
  margin: 6px 0 0;
  color: var(--muted);
  font-size: 13.5px;
}
.pills {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 14px;
}
.pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 10px;
  border-radius: 999px;
  background: var(--surface-alt);
  border: 1px solid var(--border);
  font-size: 12.5px;
  color: var(--text);
}
.pill strong { font-weight: 600; }
.pill-accent {
  background: var(--accent-soft);
  border-color: transparent;
  color: var(--accent);
}
.grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px;
}
@media (max-width: 760px) {
  .grid { grid-template-columns: 1fr; }
}
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 16px 20px;
  box-shadow: var(--shadow);
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.card-badge {
  display: inline-block;
  align-self: flex-start;
  font-size: 11.5px;
  font-weight: 600;
  padding: 3px 9px;
  border-radius: 999px;
  background: var(--accent-soft);
  color: var(--accent);
}
h2 {
  margin: 0;
  font-size: 16.5px;
  font-weight: 700;
  letter-spacing: -0.01em;
}
p { margin: 0; }
.muted { color: var(--muted); }
ol.steps {
  margin: 0;
  padding-left: 18px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
code, pre {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
code {
  background: var(--surface-alt);
  padding: 1px 5px;
  border-radius: 5px;
  font-size: 12.5px;
}
pre {
  margin: 0;
  padding: 10px 13px;
  border-radius: 9px;
  background: var(--code-bg);
  color: var(--code-text);
  overflow-x: auto;
  font-size: 11.5px;
  line-height: 1.45;
}
.status-box {
  padding: 12px 14px;
  border-radius: 9px;
  background: var(--surface-alt);
  border: 1px solid var(--border);
  font-size: 13.5px;
}
.status-box[data-state="ready"] {
  background: var(--ok-bg);
  border-color: transparent;
  color: var(--ok-text);
}
.status-box[data-state="standalone"] {
  background: var(--warn-bg);
  border-color: transparent;
  color: var(--warn-text);
}
.status-box[data-state="error"] {
  background: var(--err-bg);
  border-color: transparent;
  color: var(--err-text);
}
.guarantees {
  display: grid;
  grid-template-columns: 1fr;
  gap: 8px;
}
.guarantee-item {
  padding: 9px 12px;
  border-radius: 8px;
  background: var(--surface-alt);
  border: 1px solid var(--border);
  font-size: 13px;
}
.guarantee-item strong {
  font-weight: 600;
}
.card-links {
  margin-top: auto;
  padding-top: 10px;
  border-top: 1px solid var(--border);
  display: flex;
  flex-wrap: wrap;
  gap: 8px 14px;
  font-size: 12.5px;
  color: var(--muted);
}
.btn-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
}
.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 8px 14px;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: var(--surface-alt);
  color: var(--text);
  font-size: 13px;
  font-weight: 600;
  text-decoration: none;
  cursor: pointer;
}
.btn-primary {
  background: var(--accent);
  border-color: var(--accent);
  color: #ffffff;
}
.btn:disabled {
  opacity: 0.48;
  cursor: not-allowed;
}
.eula-gate {
  margin-top: 12px;
  padding: 12px 14px;
  border-radius: 9px;
  background: var(--warn-bg);
  color: var(--warn-text);
  border: 1px solid var(--border);
  font-size: 13px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.eula-gate[data-accepted="1"] {
  background: var(--ok-bg);
  color: var(--ok-text);
  border-color: transparent;
}
.eula-check-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}
.eula-label {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-weight: 600;
  cursor: pointer;
}
.eula-details summary {
  cursor: pointer;
  font-weight: 600;
  font-size: 12.5px;
}
.eula-inline-body {
  margin-top: 8px;
  padding: 10px 12px;
  border-radius: 8px;
  background: var(--surface);
  color: var(--text);
  border: 1px solid var(--border);
  font-size: 12px;
  line-height: 1.5;
  max-height: 170px;
  overflow-y: auto;
}
.workspace-locked {
  opacity: 0.52;
  pointer-events: none;
  user-select: none;
}
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
.footer {
  margin-top: 20px;
  padding-top: 14px;
  border-top: 1px solid var(--border);
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 10px 18px;
  font-size: 12.5px;
  color: var(--muted);
}
.footer-links {
  display: flex;
  flex-wrap: wrap;
  gap: 14px;
}
"""


def _page_shell(title: str, body_html: str, *, include_bx24_sdk: bool = False, script_js: str = "") -> bytes:
    sdk_tag = (
        f'  <script src="{BITRIX24_SDK_URL}"></script>\n'
        if include_bx24_sdk
        else ""
    )
    inline_script = f"\n  <script>\n{script_js}\n  </script>" if script_js else ""
    document = (
        "<!DOCTYPE html>\n"
        '<html lang="ru">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '  <meta name="robots" content="noindex, nofollow, noarchive">\n'
        f"  <title>{html.escape(title, quote=True)}</title>\n"
        f"{sdk_tag}"
        f"  <style>\n{_BASE_CSS}  </style>\n"
        "</head>\n"
        "<body>\n"
        f'  <main class="wrap">\n{body_html}\n  </main>{inline_script}\n'
        "</body>\n"
        "</html>\n"
    )
    return document.encode("utf-8")


def _inline_eula_details_html() -> str:
    return (
        '        <details class="eula-details">\n'
        "          <summary>Текст Пользовательского соглашения (EULA) в составе продукта</summary>\n"
        '          <div class="eula-inline-body">\n'
        "            <p><strong>Правообладатель (Разработчик):</strong> Индивидуальный предприниматель Курземнек Валерий Владиславович "
        "(ИНН 325507439807, ОГРНИП 319325600022011; юридический адрес: 241012, Россия, г. Брянск, ул. Камозина, д. 46, кв. 15; "
        f'контакт для вопросов, техподдержки, жалоб и претензий: <a href="mailto:{SUPPORT_EMAIL}">{SUPPORT_EMAIL}</a>, Пн–Пт 10:00–19:00 МСК).</p>\n'
        "            <p style=\"margin-top:6px;\"><strong>Лицензия:</strong> Правообладатель предоставляет Пользователю безвозмездную простую (неисключительную) лицензию на территории всего мира. "
        "Использование приложения из Каталога 1С-Битрикс24.Маркетплейс и получение обновлений осуществляется при наличии активной лицензии к ПО «1С-Битрикс24», посредством удалённого доступа и через интерфейс ПО «1С-Битрикс24». "
        "Продукт работает строго на чтение (<code>crm</code>), не сохраняет ФИО, телефоны, email и переписку клиентов.</p>\n"
        "            <p style=\"margin-top:6px;\"><strong>Ответственность и оговорки о Каталоге:</strong> Правообладатель несёт единоличную ответственность за соответствие Продукта законодательству РФ, "
        "гарантии, техподдержку и рассмотрение любых претензий Пользователей или третьих лиц. Оператор Каталога решений (ООО «1С-Битрикс», ОГРН 5077746476209, ИНН 7717586110) "
        "не является стороной настоящего Пользовательского соглашения, не участвует в техподдержке и рассмотрении претензий и не несёт гарантийных обязательств или ответственности по Продукту. "
        f'Полный текст: <a href="{EULA_URL}" target="_blank" rel="noopener noreferrer">{EULA_URL}</a> · '
        f'Политика конфиденциальности: <a href="{PRIVACY_URL}" target="_blank" rel="noopener noreferrer">{PRIVACY_URL}</a>.</p>\n'
        "          </div>\n"
        "        </details>"
    )


def _footer_html(app_code: str) -> str:
    safe_code = html.escape(app_code, quote=True)
    safe_version = html.escape(__version__, quote=True)
    return (
        '    <footer class="footer">\n'
        f'      <div>Приложение: <code>{safe_code}</code> · v{safe_version} · Поддержка: '
        f'<a href="mailto:{SUPPORT_EMAIL}">{SUPPORT_EMAIL}</a></div>\n'
        '      <nav class="footer-links" aria-label="Документы">\n'
        f'        <a href="{DOCS_BITRIX24_URL}" target="_blank" rel="noopener noreferrer">Документация Битрикс24</a>\n'
        f'        <a href="{EULA_URL}" target="_blank" rel="noopener noreferrer">Пользовательское соглашение (EULA)</a>\n'
        f'        <a href="{PRIVACY_URL}" target="_blank" rel="noopener noreferrer">Политика конфиденциальности</a>\n'
        "      </nav>\n"
        "    </footer>"
    )


def render_install_page(config: AppConfig, *, domain: str | None = None, member_id: str | None = None) -> bytes:
    safe_domain = html.escape(domain, quote=True) if domain else "не передан (прямое открытие)"
    member_pill = (
        f'<span class="pill">ID портала: <strong>{html.escape(member_id, quote=True)}</strong></span>'
        if member_id
        else ""
    )
    body = (
        '    <section class="header">\n'
        '      <div class="header-top">\n'
        '        <div class="brand">\n'
        '          <span class="brand-mark" aria-hidden="true">ММ</span>\n'
        "          <div>\n"
        "            <h1>Установка «Машинного моста» для Битрикс24</h1>\n"
        '            <p class="subtitle">Подключение обезличенной аналитики воронок и сделок с правами только <code>crm</code>.</p>\n'
        "          </div>\n"
        "        </div>\n"
        "      </div>\n"
        '      <div class="pills">\n'
        f'        <span class="pill">Портал: <strong>{safe_domain}</strong></span>\n'
        f"        {member_pill}\n"
        '        <span class="pill pill-accent">Права доступа: только crm</span>\n'
        "      </div>\n"
        "    </section>\n"
        '    <section class="card">\n'
        '      <span class="card-badge">Статус установки</span>\n'
        '      <div id="install-status" class="status-box" data-state="standalone">\n'
        "        Выполняется завершение установки в Битрикс24…\n"
        "      </div>\n"
        "      <h2>Что делать дальше</h2>\n"
        '      <ol class="steps">\n'
        "        <li>Дождитесь подтверждения установки от Битрикс24 (кнопка «Открыть» или переход в раздел «Приложения»).</li>\n"
        "        <li>Откройте <strong>«Машинный мост»</strong> в меню приложений вашего портала Битрикс24.</li>\n"
        "        <li>Разверните локальную витрину на вашем сервере (Docker / Linux) командами <code>machine-bridge b24-bind</code>, <code>machine-bridge b24-sync</code> и <code>machine-bridge doctor</code> и подключите AI-аналитика по Read-Only MCP.</li>\n"
        "      </ol>\n"
        '      <p class="muted">Приложение не сохраняет персональные данные контактов, комментарии, названия сделок и произвольные поля <code>UF_CRM_*</code>.</p>\n'
        f"{_inline_eula_details_html()}\n"
        '      <div class="btn-row">\n'
        f'        <a class="btn btn-primary" href="{DOCS_BITRIX24_URL}" target="_blank" rel="noopener noreferrer">Инструкция по подключению</a>\n'
        f'        <a class="btn" href="mailto:{SUPPORT_EMAIL}">Написать в поддержку</a>\n'
        "      </div>\n"
        "    </section>\n"
        f"{_footer_html(config.app_code)}"
    )
    script = """\
(function () {
  var statusEl = document.getElementById('install-status');
  function updateStatus(text, state) {
    if (!statusEl) return;
    statusEl.textContent = text;
    statusEl.setAttribute('data-state', state);
  }
  if (typeof window.BX24 !== 'undefined' && typeof window.BX24.init === 'function') {
    try {
      window.BX24.init(function () {
        updateStatus('Установка завершена. Откройте «Машинный мост» в меню приложений Битрикс24.', 'ready');
        if (typeof window.BX24.installFinish === 'function') {
          window.BX24.installFinish();
        }
      });
    } catch (_err) {
      updateStatus('Откройте «Машинный мост» в меню приложений Битрикс24 для продолжения настройки.', 'standalone');
    }
  } else {
    updateStatus('Обработчик установки активен. Для привязки портала откройте установку внутри Битрикс24.', 'standalone');
  }
})();"""
    return _page_shell(
        "Установка — Машинный мост для Битрикс24",
        body,
        include_bx24_sdk=True,
        script_js=script,
    )


def render_handler_page(
    config: AppConfig,
    *,
    domain: str | None = None,
    member_id: str | None = None,
    placement: str = "DEFAULT",
    is_settings: bool = False,
) -> bytes:
    safe_domain_display = html.escape(domain, quote=True) if domain else "не определён (откройте внутри Битрикс24)"
    safe_cli_domain = html.escape(domain, quote=True) if domain else "your-portal.bitrix24.ru"
    member_pill = (
        f'<span class="pill">Портал ID: <strong>{html.escape(member_id, quote=True)}</strong></span>'
        if member_id
        else ""
    )
    placement_pill = (
        f'<span class="pill">Размещение: <strong>{html.escape(placement, quote=True)}</strong></span>'
        if placement and placement != "DEFAULT"
        else ""
    )
    heading = (
        "Настройки «Машинного моста» для Битрикс24"
        if is_settings
        else "Машинный мост — аналитика Битрикс24"
    )
    portal_status_html = (
        f'<div class="status-box" data-state="ready">'
        f"Обнаружен портал Битрикс24: <strong>{safe_domain_display}</strong>. "
        f"Аналитическая витрина SQLite и ключ HMAC размещаются на вашем сервере — данные CRM не покидают контур компании."
        f"</div>"
        if domain
        else (
            '<div class="status-box" data-state="standalone">'
            "Откройте приложение внутри вашего портала Битрикс24 для автоматического определения домена "
            "или укажите адрес портала в файле настроек <code>b24.json</code> на вашем сервере."
            "</div>"
        )
    )
    cli_snippet = (
        f"machine-bridge b24-bind \\\n"
        f"  --state /var/lib/machine-bridge \\\n"
        f"  --tenant bitrix24 \\\n"
        f"  --settings /etc/machine-bridge/b24.json \\\n"
        f"  --credentials /etc/machine-bridge/b24-auth.json\n\n"
        f"machine-bridge b24-sync \\\n"
        f"  --state /var/lib/machine-bridge \\\n"
        f"  --tenant bitrix24\n\n"
        f"machine-bridge doctor \\\n"
        f"  --state /var/lib/machine-bridge"
    )
    mcp_snippet = html.escape(
        json.dumps(
            {
                "mcpServers": {
                    "machine-bridge-b24": {
                        "command": "machine-bridge",
                        "args": [
                            "mcp",
                            "--database",
                            "/var/lib/machine-bridge/analytics/bitrix24.sqlite3",
                        ],
                    }
                }
            },
            indent=2,
            ensure_ascii=False,
        ),
        quote=False,
    )
    body = (
        '    <section class="header">\n'
        '      <div class="header-top">\n'
        '        <div class="brand">\n'
        '          <span class="brand-mark" aria-hidden="true">ММ</span>\n'
        "          <div>\n"
        f"            <h1>{heading}</h1>\n"
        '            <p class="subtitle">Локальная обезличенная витрина воронок и сделок на вашем сервере (Self-Hosted On-Premise) — без выгрузки контактов и переписки.</p>\n'
        "          </div>\n"
        "        </div>\n"
        '        <div class="btn-row">\n'
        '          <button type="button" class="btn btn-primary" id="btn-test-crm" disabled>Проверить связь с порталом (чтение CRM)</button>\n'
        f'          <a class="btn" href="{DOCS_BITRIX24_URL}" target="_blank" rel="noopener noreferrer">Инструкция по Битрикс24</a>\n'
        "        </div>\n"
        "      </div>\n"
        '      <div class="pills">\n'
        f'        <span class="pill">Портал: <strong>{safe_domain_display}</strong></span>\n'
        f"        {member_pill}\n"
        f"        {placement_pill}\n"
        '        <span class="pill pill-accent">Только CRM (crm) · 0 ПДн (152-ФЗ)</span>\n'
        "      </div>\n"
        '      <div id="eula-gate" class="eula-gate" data-accepted="0">\n'
        '        <div class="eula-check-row" id="eula-controls">\n'
        '          <label class="eula-label" for="eula-chk">\n'
        '            <input type="checkbox" id="eula-chk">\n'
        '            <span>Я ознакомился и согласен с условиями Пользовательского соглашения (EULA) и Политики конфиденциальности</span>\n'
        "          </label>\n"
        '          <button type="button" class="btn btn-primary" id="btn-accept-eula" disabled>Принять условия и начать работу</button>\n'
        "        </div>\n"
        '        <div id="eula-accepted-msg" style="display:none; font-weight:600;">✓ Условия Пользовательского соглашения (EULA) приняты — функционал приложения открыт.</div>\n'
        f"{_inline_eula_details_html()}\n"
        "      </div>\n"
        '      <div id="crm-test-box" class="status-box" data-state="ready" style="display:none; margin-top:12px;"></div>\n'
        "    </section>\n"
        '    <div class="grid workspace-locked" id="app-workspace">\n'
        '      <section class="card">\n'
        '        <span class="card-badge">Только CRM (crm) · 0 ПДн (152-ФЗ)</span>\n'
        "        <h2>Развёртывание на вашем сервере (Docker / Linux, 0 ₽)</h2>\n"
        f"        {portal_status_html}\n"
        '        <ol class="steps">\n'
        f"          <li><strong>Привязка портала:</strong> настройте входящий вебхук или OAuth 2.0 с правом <strong>только <code>crm</code></strong> на <code>https://{safe_cli_domain}</code> и выполните <code>machine-bridge b24-bind</code>.</li>\n"
        "          <li><strong>Публикация снимка:</strong> загрузите обезличенные воронки, стадии и суммы сделок без <code>UF_CRM_*</code> в локальную SQLite-витрину командой <code>machine-bridge b24-sync</code>.</li>\n"
        "          <li><strong>Проверка контура:</strong> подтвердите целостность витрины, права <code>0600</code> и отсутствие ПДн командой <code>machine-bridge doctor</code>.</li>\n"
        "        </ol>\n"
        f"        <pre id=\"cli-snippet\">{cli_snippet}</pre>\n"
        '        <div class="btn-row">\n'
        '          <button type="button" class="btn" id="btn-copy-cli">Скопировать команды CLI</button>\n'
        "        </div>\n"
        "      </section>\n"
        '      <section class="card">\n'
        '        <span class="card-badge">Read-Only MCP · Локальная SQLite-витрина</span>\n'
        "        <h2>Подключение AI-аналитика по Read-Only MCP</h2>\n"
        '        <p class="muted">Добавьте локальный MCP-сервер в конфигурацию вашего AI-клиента (<code>mcp-config.json</code> для Claude Desktop, Cursor, Codex). Аналитик работает только с опубликованным снимком на вашем сервере.</p>\n'
        f"        <pre id=\"mcp-snippet\">{mcp_snippet}</pre>\n"
        '        <div class="btn-row">\n'
        '          <button type="button" class="btn" id="btn-copy-mcp">Скопировать mcp-config.json</button>\n'
        "        </div>\n"
        '        <div class="guarantees">\n'
        '          <div class="guarantee-item"><strong><code>PRAGMA query_only = ON</code></strong> — строгое чтение SQLite без возможности записи или изменения схемы.</div>\n'
        '          <div class="guarantee-item"><strong>Сеть отключена</strong> — локальный <code>stdio</code> MCP-сервер не открывает портов и не обращается во внешнюю сеть.</div>\n'
        '          <div class="guarantee-item"><strong>0 ФИО / телефонов / email</strong> — контакты, комментарии, названия сделок и поля <code>UF_CRM_*</code> не попадают в витрину.</div>\n'
        "        </div>\n"
        '        <div class="card-links">\n'
        f'          <a href="{EULA_URL}" target="_blank" rel="noopener noreferrer">EULA</a>\n'
        f'          <a href="{PRIVACY_URL}" target="_blank" rel="noopener noreferrer">Политика конфиденциальности</a>\n'
        f'          <span>Поддержка: <a href="mailto:{SUPPORT_EMAIL}">{SUPPORT_EMAIL}</a></span>\n'
        "        </div>\n"
        "      </section>\n"
        "    </div>\n"
        f"{_footer_html(config.app_code)}"
    )
    script = """\
(function () {
  var inFrame = false;
  try { inFrame = (window.self !== window.top); } catch (_e) { inFrame = true; }

  function fit() {
    if (inFrame && typeof window.BX24 !== 'undefined' && typeof window.BX24.fitWindow === 'function') {
      try { window.BX24.fitWindow(); } catch (_e) {}
    }
  }
  if (inFrame && typeof window.BX24 !== 'undefined' && typeof window.BX24.init === 'function') {
    try { window.BX24.init(fit); } catch (_err) {}
  }

  var eulaGate = document.getElementById('eula-gate');
  var eulaChk = document.getElementById('eula-chk');
  var eulaBtn = document.getElementById('btn-accept-eula');
  var eulaControls = document.getElementById('eula-controls');
  var eulaAcceptedMsg = document.getElementById('eula-accepted-msg');
  var workspace = document.getElementById('app-workspace');
  var testBtnEl = document.getElementById('btn-test-crm');
  var STORAGE_KEY = 'mb_b24_eula_accepted_v1';

  function unlockWorkspace() {
    if (eulaGate) eulaGate.setAttribute('data-accepted', '1');
    if (eulaControls) eulaControls.style.display = 'none';
    if (eulaAcceptedMsg) eulaAcceptedMsg.style.display = 'block';
    if (workspace) workspace.classList.remove('workspace-locked');
    if (testBtnEl) testBtnEl.disabled = false;
    fit();
  }

  var alreadyAccepted = false;
  try { alreadyAccepted = (window.localStorage && window.localStorage.getItem(STORAGE_KEY) === '1'); } catch (_e) {}
  if (alreadyAccepted) {
    unlockWorkspace();
  } else if (eulaChk && eulaBtn) {
    eulaChk.addEventListener('change', function () {
      eulaBtn.disabled = !eulaChk.checked;
    });
    eulaBtn.addEventListener('click', function () {
      if (!eulaChk.checked) return;
      try { if (window.localStorage) window.localStorage.setItem(STORAGE_KEY, '1'); } catch (_e) {}
      unlockWorkspace();
    });
  }

  function fallbackCopy(text) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    ta.style.left = '-9999px';
    document.body.appendChild(ta);
    ta.select();
    var ok = false;
    try { ok = document.execCommand('copy'); } catch (_e) { ok = false; }
    document.body.removeChild(ta);
    return ok;
  }

  function flashCopied(btn, label) {
    btn.textContent = '✓ Скопировано';
    setTimeout(function () { btn.textContent = label; }, 2000);
  }

  function bindCopy(btnId, preId, label) {
    var btn = document.getElementById(btnId);
    var pre = document.getElementById(preId);
    if (!btn || !pre) return;
    btn.addEventListener('click', function () {
      var text = pre.textContent || '';
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(
          function () { flashCopied(btn, label); },
          function () { if (fallbackCopy(text)) flashCopied(btn, label); }
        );
      } else if (fallbackCopy(text)) {
        flashCopied(btn, label);
      }
    });
  }
  bindCopy('btn-copy-cli', 'cli-snippet', 'Скопировать команды CLI');
  bindCopy('btn-copy-mcp', 'mcp-snippet', 'Скопировать mcp-config.json');

  var testBtn = document.getElementById('btn-test-crm');
  var testBox = document.getElementById('crm-test-box');
  if (testBtn && testBox) {
    testBtn.addEventListener('click', function () {
      testBox.style.display = 'block';
      if (inFrame && typeof window.BX24 !== 'undefined' && typeof window.BX24.callMethod === 'function') {
        testBox.setAttribute('data-state', 'standalone');
        testBox.textContent = 'Проверка чтения справочника стадий CRM через BX24 REST API…';
        var done = false;
        var timer = setTimeout(function () {
          if (done) return;
          done = true;
          testBox.setAttribute('data-state', 'standalone');
          testBox.textContent = 'Ответ от портала не получен за 5 сек. Откройте приложение из меню установленных приложений вашего портала Битрикс24.';
          fit();
        }, 5000);
        try {
          var runCheck = function () {
            window.BX24.callMethod('crm.status.list', { filter: { ENTITY_ID: 'DEAL_STAGE' } }, function (res) {
              if (done) return;
              done = true;
              clearTimeout(timer);
              if (res && typeof res.error === 'function' && res.error()) {
                testBox.setAttribute('data-state', 'error');
                testBox.textContent = 'Ошибка доступа к разделу CRM. Проверьте, что приложению выдано право crm.';
              } else {
                var rows = (res && typeof res.data === 'function') ? res.data() : [];
                var cnt = Array.isArray(rows) ? rows.length : 0;
                testBox.setAttribute('data-state', 'ready');
                testBox.textContent = '✓ Связь с порталом Битрикс24 проверена (строго чтение crm): получено стадий воронки — ' + cnt + '. Персональные данные клиентов не запрашиваются.';
              }
              fit();
            });
          };
          if (typeof window.BX24.init === 'function') {
            window.BX24.init(runCheck);
          } else {
            runCheck();
          }
        } catch (_err) {
          done = true;
          clearTimeout(timer);
          testBox.setAttribute('data-state', 'error');
          testBox.textContent = 'Не удалось вызвать BX24 SDK. Откройте приложение внутри портала Битрикс24.';
        }
      } else {
        testBox.setAttribute('data-state', 'standalone');
        testBox.textContent = 'Обработчик активен (HTTP 200). Откройте приложение внутри портала Битрикс24 для живой проверки чтения стадий CRM через BX24 SDK.';
      }
      fit();
    });
  }
})();"""
    return _page_shell(heading, body, include_bx24_sdk=True, script_js=script)


def render_oauth_callback_page(config: AppConfig, *, domain: str, member_id: str) -> bytes:
    safe_domain = html.escape(domain, quote=True)
    safe_member = html.escape(member_id, quote=True)
    body = (
        '    <section class="header">\n'
        '      <div class="brand">\n'
        '        <span class="brand-mark" aria-hidden="true">ММ</span>\n'
        "        <div>\n"
        "          <h1>Авторизация Битрикс24 принята</h1>\n"
        '          <p class="subtitle">Параметры OAuth-перенаправления прошли проверку.</p>\n'
        "        </div>\n"
        "      </div>\n"
        '      <div class="pills">\n'
        f'        <span class="pill">Портал: <strong>{safe_domain}</strong></span>\n'
        f'        <span class="pill">ID портала: <strong>{safe_member}</strong></span>\n'
        "      </div>\n"
        "    </section>\n"
        '    <section class="card">\n'
        '      <div class="status-box" data-state="ready">\n'
        "        Код авторизации получен и не отображается на странице из соображений безопасности. Вы можете вернуться в «Машинный мост».\n"
        "      </div>\n"
        '      <div class="btn-row">\n'
        f'        <a class="btn btn-primary" href="{DOCS_BITRIX24_URL}" target="_blank" rel="noopener noreferrer">Открыть документацию</a>\n'
        "      </div>\n"
        "    </section>\n"
        f"{_footer_html(config.app_code)}"
    )
    return _page_shell("Авторизация Битрикс24 — Машинный мост", body, include_bx24_sdk=False)


def render_error_page(config: AppConfig, title: str, message: str) -> bytes:
    safe_title = html.escape(title, quote=True)
    safe_msg = html.escape(message, quote=True)
    body = (
        '    <section class="card">\n'
        f"      <h1>{safe_title}</h1>\n"
        f'      <div class="status-box" data-state="error">{safe_msg}</div>\n'
        "    </section>\n"
        f"{_footer_html(config.app_code)}"
    )
    return _page_shell(f"{title} — Машинный мост", body, include_bx24_sdk=False)


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = True
    allow_reuse_address = True

    def __init__(
        self,
        address,
        handler,
        config: AppConfig,
        *,
        allow_loopback_host: bool = False,
        probe_transport=None,
        probe_allow_any_fqdn: bool = False,
        oauth_transport=None,
    ):
        self.config = config
        self.allowed_hosts = config.effective_hosts()
        self.allow_loopback_host = allow_loopback_host
        self.probe_transport = probe_transport
        self.probe_allow_any_fqdn = probe_allow_any_fqdn
        self.oauth_transport = oauth_transport
        self._slots = threading.BoundedSemaphore(MAX_CONCURRENT_REQUESTS)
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

    def handle_error(self, request, client_address):
        # Never log tracebacks or peer details.
        pass


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "MachineBridge"
    sys_version = ""

    def log_message(self, format, *args):
        pass

    def log_error(self, format, *args):
        pass

    def _send_bytes(
        self,
        status: int,
        content_type: str,
        payload: bytes,
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        if extra_headers:
            for name, value in extra_headers.items():
                self.send_header(name, value)
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD" and payload:
            self.wfile.write(payload)
        self.close_connection = True

    def _send_json(self, status: int, data: dict) -> None:
        payload = json.dumps(data, ensure_ascii=True).encode("utf-8")
        self._send_bytes(status, "application/json; charset=utf-8", payload)

    def _send_html(self, status: int, payload: bytes) -> None:
        self._send_bytes(status, "text/html; charset=utf-8", payload)

    def send_error(self, code, message=None, explain=None):
        self._send_json(code, {"ok": False, "error": "b24_app_request_rejected"})

    def _validate_host(self) -> None:
        hosts = self.headers.get_all("Host", [])
        if len(hosts) != 1:
            raise BridgeError("b24_app_bad_host")
        raw_host = hosts[0]
        if not _is_printable_ascii(raw_host, 260):
            raise BridgeError("b24_app_bad_host")
        normalized = raw_host.lower()
        if normalized in self.server.allowed_hosts:
            return
        if self.server.allow_loopback_host:
            if normalized == "127.0.0.1":
                return
            host_part, sep, port_part = normalized.partition(":")
            if sep and host_part == "127.0.0.1" and port_part.isdigit():
                port_num = int(port_part)
                if 1 <= port_num <= 65535:
                    return
        raise BridgeError("b24_app_bad_host")

    def _route(self):
        if len(self.path) > MAX_PATH_LENGTH:
            raise BridgeError("b24_app_bad_request")
        self._validate_host()
        parsed = urlsplit(self.path)
        if parsed.scheme or parsed.netloc or parsed.fragment:
            raise BridgeError("b24_app_bad_request")
        return parsed

    def _read_bounded_body(self, *, require_non_empty: bool = False) -> bytes:
        if self.headers.get_all("Transfer-Encoding"):
            raise BridgeError("b24_app_bad_request")
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) > 1:
            raise BridgeError("b24_app_bad_request")
        if not lengths:
            if require_non_empty:
                raise BridgeError("b24_app_bad_request")
            return b""
        raw_len = lengths[0].strip()
        if not raw_len.isdigit():
            raise BridgeError("b24_app_bad_request")
        length = int(raw_len)
        if length > MAX_REQUEST_BODY:
            raise BridgeError("b24_app_payload_too_large")
        if require_non_empty and length == 0:
            raise BridgeError("b24_app_bad_request")
        if length == 0:
            return b""
        data = self.rfile.read(length)
        if len(data) != length:
            raise BridgeError("b24_app_bad_request")
        return data

    def _parse_kv(self, raw: str, *, max_fields: int, strict: bool = False) -> dict[str, str]:
        if not raw:
            return {}
        failed = False
        parsed = None
        try:
            parsed = parse_qs(
                raw,
                keep_blank_values=True,
                strict_parsing=strict,
                max_num_fields=max_fields,
                errors="strict",
            )
        except (ValueError, UnicodeError):
            failed = True
        if failed or parsed is None:
            raise BridgeError("b24_app_bad_request")
        result: dict[str, str] = {}
        for key, values in parsed.items():
            if len(values) != 1:
                if strict:
                    raise BridgeError("b24_app_bad_request")
                result[key] = values[0]
            else:
                result[key] = values[0]
        return result

    def _extract_b24_context(self, query_str: str, body_bytes: bytes) -> dict:
        query_params = self._parse_kv(query_str, max_fields=MAX_QUERY_FIELDS, strict=False)
        form_params: dict[str, str] = {}
        if body_bytes:
            ct_headers = self.headers.get_all("Content-Type", [])
            if len(ct_headers) > 1:
                raise BridgeError("b24_app_bad_request")
            ctype = self.headers.get_content_type() if ct_headers else "application/x-www-form-urlencoded"
            if ctype == "application/x-www-form-urlencoded":
                decode_failed = False
                decoded = ""
                try:
                    decoded = body_bytes.decode("utf-8")
                except UnicodeError:
                    decode_failed = True
                if decode_failed:
                    raise BridgeError("b24_app_bad_request")
                form_params = self._parse_kv(decoded, max_fields=MAX_FORM_FIELDS, strict=False)
            elif ctype == "application/json":
                json_doc = _strict_json_object(body_bytes)
                if len(json_doc) > MAX_FORM_FIELDS:
                    raise BridgeError("b24_app_bad_request")
                for k, v in json_doc.items():
                    if type(k) is str and type(v) is str:
                        form_params[k] = v
            else:
                raise BridgeError("b24_app_bad_request")

        # Merge only non-secret display/validation fields. AUTH_ID, REFRESH_ID,
        # APP_SID, and PLACEMENT_OPTIONS are deliberately ignored and never stored.
        def pick(name: str) -> str:
            val = form_params.get(name, "")
            if val == "":
                val = query_params.get(name, "")
            return val

        raw_domain = pick("DOMAIN") or pick("domain")
        domain = validate_domain(raw_domain) if raw_domain != "" else None

        raw_member = pick("member_id") or pick("MEMBER_ID")
        member_id = validate_member_id(raw_member) if raw_member != "" else None

        raw_protocol = pick("PROTOCOL")
        if raw_protocol != "" and raw_protocol.lower() not in _ALLOWED_PROTOCOLS:
            raise BridgeError("b24_app_bad_request")

        raw_lang = pick("LANG").lower()
        lang = raw_lang if raw_lang in _ALLOWED_LANGS else "ru"

        raw_placement = pick("PLACEMENT")
        placement = raw_placement if _PLACEMENT_RE.fullmatch(raw_placement) else "DEFAULT"

        raw_code = query_params.get("code", "")
        if raw_code != "" and not _HANDLER_OAUTH_CODE_RE.fullmatch(raw_code):
            raise BridgeError("b24_app_bad_request")
        raw_server_domain = query_params.get("server_domain", "") or query_params.get("SERVER_DOMAIN", "")
        if raw_server_domain != "":
            validate_domain(raw_server_domain)

        return {
            "domain": domain,
            "member_id": member_id,
            "lang": lang,
            "placement": placement,
            "oauth_code": raw_code if raw_code != "" else None,
            "server_domain": raw_server_domain.lower() if raw_server_domain != "" else None,
        }

    def _handle_b24_html_endpoint(self, path: str, query_str: str, body_bytes: bytes) -> None:
        ctx = self._extract_b24_context(query_str, body_bytes)
        if ctx["oauth_code"] and self.command != "HEAD":
            exchange_oauth_code(
                self.server.config,
                ctx["oauth_code"],
                server_domain=ctx["server_domain"],
                transport=self.server.oauth_transport,
            )
        if path == "/b24/install":
            page = render_install_page(
                self.server.config,
                domain=ctx["domain"],
                member_id=ctx["member_id"],
            )
            self._send_html(200, page)
            return
        page = render_handler_page(
            self.server.config,
            domain=ctx["domain"],
            member_id=ctx["member_id"],
            placement=ctx["placement"],
            is_settings=(path == "/b24/settings"),
        )
        self._send_html(200, page)

    def _handle_oauth_callback(self, query_str: str) -> None:
        if not query_str:
            raise BridgeError("b24_app_invalid_oauth_callback")
        params = self._parse_kv(query_str, max_fields=12, strict=True)
        if set(params) - _OAUTH_CALLBACK_KEYS:
            raise BridgeError("b24_app_invalid_oauth_callback")
        if not {"code", "domain", "member_id", "state"} <= set(params):
            raise BridgeError("b24_app_invalid_oauth_callback")

        code = validate_oauth_code(params["code"])
        domain = validate_domain(params["domain"])
        member_id = validate_member_id(params["member_id"])
        validate_oauth_state(params["state"])
        server_domain = None
        if "server_domain" in params and params["server_domain"] != "":
            server_domain = validate_domain(params["server_domain"])
        if "scope" in params and params["scope"] != "":
            if not _SCOPE_RE.fullmatch(params["scope"]):
                raise BridgeError("b24_app_invalid_oauth_callback")

        if self.command != "HEAD":
            exchange_oauth_code(
                self.server.config,
                code,
                server_domain=server_domain,
                transport=self.server.oauth_transport,
            )

        page = render_oauth_callback_page(
            self.server.config,
            domain=domain,
            member_id=member_id,
        )
        self._send_html(200, page)

    def _handle_probe(self) -> None:
        origins = self.headers.get_all("Origin", [])
        if len(origins) > 1:
            raise BridgeError("b24_app_bad_request")
        if len(origins) == 1:
            origin = origins[0].lower()
            allowed_origins = {self.server.config.public_origin.lower()}
            if self.server.allow_loopback_host:
                allowed_origins.add(f"http://127.0.0.1:{self.server.server_port}")
                allowed_origins.add("http://127.0.0.1")
            if origin not in allowed_origins:
                raise BridgeError("b24_app_origin_rejected")

        ct_headers = self.headers.get_all("Content-Type", [])
        if len(ct_headers) != 1 or self.headers.get_content_type() != "application/json":
            raise BridgeError("b24_app_bad_request")

        raw = self._read_bounded_body(require_non_empty=True)
        payload = _strict_json_object(raw)
        if set(payload) != {"domain", "auth_id"}:
            raise BridgeError("b24_app_bad_request")

        result = probe_portal_app_info(
            payload["domain"],
            payload["auth_id"],
            transport=self.server.probe_transport,
            allow_any_fqdn=self.server.probe_allow_any_fqdn,
        )
        self._send_json(200, result)

    def _reply_error(self, err_code: str, *, prefer_json: bool) -> None:
        if err_code == "b24_app_payload_too_large":
            status = 413
            title = "Запрос слишком большой"
            msg = "Размер тела запроса превышает допустимый предел (32 КиБ)."
        elif err_code in (
            "b24_probe_unauthorized",
            "b24_probe_upstream_error",
            "b24_probe_network_error",
            "b24_probe_redirect_rejected",
            "b24_probe_response_too_large",
            "b24_probe_invalid_response",
        ):
            status = 502
            title = "Ошибка проверки портала"
            msg = "Не удалось получить подтверждение от портала Битрикс24."
        else:
            status = 400
            title = "Некорректный запрос"
            msg = "Переданы некорректные или неподдерживаемые параметры запроса."

        if prefer_json:
            self._send_json(status, {"ok": False, "error": err_code})
        else:
            self._send_html(status, render_error_page(self.server.config, title, msg))

    def do_GET(self):
        prefer_json = False
        try:
            route = self._route()
            if route.path == "/b24/health":
                prefer_json = True
                if route.query:
                    raise BridgeError("b24_app_bad_request")
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "app_code": self.server.config.app_code,
                        "version": __version__,
                    },
                )
            elif route.path in ("/b24/install", "/b24/handler", "/b24/settings"):
                self._handle_b24_html_endpoint(route.path, route.query, b"")
            elif route.path == "/b24/oauth-callback":
                self._handle_oauth_callback(route.query)
            else:
                self._send_json(404, {"ok": False, "error": "b24_app_not_found"})
        except BridgeError as error:
            self._reply_error(error.code, prefer_json=prefer_json)
        except Exception:
            if prefer_json:
                self._send_json(500, {"ok": False, "error": "b24_app_internal_error"})
            else:
                self._send_html(
                    500,
                    render_error_page(
                        self.server.config,
                        "Внутренняя ошибка",
                        "Не удалось обработать запрос. Повторите попытку позже.",
                    ),
                )

    def do_POST(self):
        prefer_json = False
        try:
            route = self._route()
            if route.path in ("/b24/install", "/b24/handler", "/b24/settings"):
                body = self._read_bounded_body(require_non_empty=False)
                self._handle_b24_html_endpoint(route.path, route.query, body)
            elif route.path == "/b24/probe":
                prefer_json = True
                if route.query:
                    raise BridgeError("b24_app_bad_request")
                self._handle_probe()
            else:
                prefer_json = True
                self._send_json(404, {"ok": False, "error": "b24_app_not_found"})
        except BridgeError as error:
            self._reply_error(error.code, prefer_json=prefer_json)
        except Exception:
            if prefer_json:
                self._send_json(500, {"ok": False, "error": "b24_app_internal_error"})
            else:
                self._send_html(
                    500,
                    render_error_page(
                        self.server.config,
                        "Внутренняя ошибка",
                        "Не удалось обработать запрос. Повторите попытку позже.",
                    ),
                )

    def do_OPTIONS(self):
        try:
            route = self._route()
            if route.path in (
                "/b24/health",
                "/b24/install",
                "/b24/handler",
                "/b24/settings",
                "/b24/oauth-callback",
                "/b24/probe",
            ):
                self._send_bytes(
                    204,
                    "text/plain; charset=utf-8",
                    b"",
                    extra_headers={"Allow": "GET, HEAD, POST, OPTIONS"},
                )
            else:
                self._send_json(404, {"ok": False, "error": "b24_app_not_found"})
        except BridgeError as error:
            self._reply_error(error.code, prefer_json=True)
        except Exception:
            self._send_json(500, {"ok": False, "error": "b24_app_internal_error"})

    def _method_not_allowed(self):
        try:
            self._route()
            self._send_json(405, {"ok": False, "error": "b24_app_method_not_allowed"})
        except BridgeError as error:
            self._reply_error(error.code, prefer_json=True)
        except Exception:
            self._send_json(500, {"ok": False, "error": "b24_app_internal_error"})

    do_HEAD = do_GET
    do_PUT = _method_not_allowed
    do_DELETE = _method_not_allowed
    do_PATCH = _method_not_allowed


def make_server(
    config: AppConfig | None = None,
    *,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    allow_loopback_host: bool = False,
    probe_transport=None,
    probe_allow_any_fqdn: bool = False,
    oauth_transport=None,
) -> _Server:
    """Create a configured loopback HTTP server for the Bitrix24 Marketplace app."""
    bind_host = _validate_bind_host(host)
    if type(port) is not int or not 0 <= port <= 65535:
        raise BridgeError("b24_app_port_invalid")
    effective_config = config if config is not None else AppConfig()
    # Validate config origin eagerly so misconfiguration fails on startup.
    effective_config.effective_hosts()
    return _Server(
        (bind_host, port),
        _Handler,
        effective_config,
        allow_loopback_host=allow_loopback_host,
        probe_transport=probe_transport,
        probe_allow_any_fqdn=probe_allow_any_fqdn,
        oauth_transport=oauth_transport,
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="machine-bridge-b24-app",
        description="Bitrix24 Marketplace HTTPS Application Handler (loopback server).",
    )
    parser.add_argument("--host", default=DEFAULT_HOST, help="Loopback bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Loopback TCP port (default: 8769)")
    parser.add_argument("--config", type=Path, default=None, help="Path to 0600 JSON configuration file")
    parser.add_argument(
        "--allow-loopback-host",
        action="store_true",
        help="Also accept Host: 127.0.0.1[:port] (for local testing only)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if not 1 <= args.port <= 65535:
        raise SystemExit(2)
    try:
        config = load_config(args.config) if args.config is not None else AppConfig()
        server = make_server(
            config,
            host=args.host,
            port=args.port,
            allow_loopback_host=args.allow_loopback_host,
        )
    except BridgeError as error:
        sys.stderr.write(f"error: {error.code}\n")
        return 2

    def _handle_stop(_signum, _frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _handle_stop)
    signal.signal(signal.SIGTERM, _handle_stop)
    try:
        server.serve_forever(poll_interval=0.2)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
