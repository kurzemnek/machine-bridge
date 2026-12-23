"""MoySklad Store Stateless Vendor API 1.0 & Iframe Handler (machine-bridge.machinebridge).

Pure Python stdlib loopback HTTP server designed to run behind a TLS reverse
proxy (nginx on amo.kurzemnek.ru). Implements MoySklad Vendor API 1.0:
  - PUT    /moysklad/api/moysklad/vendor/1.0/apps/{appId}/{accountId}
  - DELETE /moysklad/api/moysklad/vendor/1.0/apps/{appId}/{accountId}
  - GET    /moysklad/api/moysklad/vendor/1.0/apps/{appId}/{accountId}/status
  - GET    /moysklad/iframe
  - GET    /moysklad/health

100% stateless (152-FZ clean): verifies HS256 JWT with anti-replay JTI window,
immediately discards any incoming `access_token` in RAM without writing to disk
or logs, and verifies iframe `contextKey` via apps-api.moysklad.ru (`Accept-Encoding: gzip`)
including `permissions.admin.view` check without storing employee PII.
"""

from __future__ import annotations

import argparse
import base64
from collections import OrderedDict
from dataclasses import dataclass, field
import gzip
import hashlib
import hmac
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import signal
import sys
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
import uuid

from . import __version__
from .errors import BridgeError
from .private_files import read_private_json

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8770
DEFAULT_APP_ID = "313e0785-b690-4e6e-a5c4-8137856aae56"
DEFAULT_APP_UID = "machine-bridge.machinebridge"
DEFAULT_PUBLIC_ORIGIN = "https://amo.kurzemnek.ru"
DEFAULT_CONTEXT_API_BASE = "https://apps-api.moysklad.ru/api/vendor/1.0/context"

MAX_REQUEST_BODY = 32768
MAX_PATH_LENGTH = 4096
MAX_QUERY_FIELDS = 24
CONTEXT_TIMEOUT = 5
CONTEXT_MAX_BODY = 65536
MAX_CONCURRENT_REQUESTS = 16
MAX_JTI_CACHE = 4096
JWT_CLOCK_SKEW_SEC = 90
JWT_MAX_LIFETIME_SEC = 900

DOCS_MOYSKLAD_URL = "https://kurzemnek.ru/tools/bridge/moysklad"
GITHUB_URL = "https://github.com/kurzemnek/machine-bridge"
EULA_URL = "https://kurzemnek.ru/tools/bridge/eula"
PRIVACY_URL = "https://kurzemnek.ru/tools/bridge/privacy"
SUPPORT_EMAIL = "v@kurzemnek.ru"

CSP_HEADER = (
    "default-src 'self' 'unsafe-inline'; "
    "script-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "style-src 'self' 'unsafe-inline'; "
    "frame-ancestors https://online.moysklad.ru https://*.moysklad.ru https://*.moy-sklad.ru"
)

SECURITY_HEADERS = {
    "X-Robots-Tag": "noindex, nofollow, noarchive",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": CSP_HEADER,
}

_UUID_OR_ID_RE = re.compile(r"[0-9A-Za-z_-]{8,64}\Z")
_APP_UID_RE = re.compile(r"[A-Za-z0-9._-]{3,128}\Z")
_CONTEXT_KEY_RE = re.compile(r"[A-Za-z0-9._~-]{8,256}\Z")
_HOST_HEADER_RE = re.compile(r"[a-z0-9.-]{1,253}(?::[0-9]{1,5})?\Z")
_VENDOR_APP_ROUTE_RE = re.compile(
    r"/moysklad/api/moysklad/vendor/1\.0/apps/([0-9A-Za-z_-]{8,64})/([0-9A-Za-z_-]{8,64})(?:/(status))?\Z"
)

_CONFIG_REQUIRED_KEYS = frozenset({"app_id", "app_uid", "secret_key", "public_origin"})
_CONFIG_OPTIONAL_KEYS = frozenset({"allowed_hosts", "context_api_base"})


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    if not segment or not segment.isascii():
        raise BridgeError("moysklad_jwt_invalid_encoding")
    pad = (-len(segment)) % 4
    try:
        return base64.urlsafe_b64decode(segment + ("=" * pad))
    except (ValueError, TypeError):
        raise BridgeError("moysklad_jwt_invalid_encoding") from None


@dataclass(frozen=True)
class MoySkladAppConfig:
    app_id: str
    app_uid: str
    secret_key: str
    public_origin: str = DEFAULT_PUBLIC_ORIGIN
    allowed_hosts: frozenset[str] = field(default_factory=frozenset)
    context_api_base: str = DEFAULT_CONTEXT_API_BASE

    def effective_hosts(self) -> frozenset[str]:
        parsed = urlsplit(self.public_origin)
        primary = parsed.netloc.lower()
        if primary:
            return self.allowed_hosts | {primary}
        return self.allowed_hosts


def load_config(path: Path) -> MoySkladAppConfig:
    raw = read_private_json(path)
    unknown = set(raw.keys()) - (_CONFIG_REQUIRED_KEYS | _CONFIG_OPTIONAL_KEYS)
    missing = _CONFIG_REQUIRED_KEYS - set(raw.keys())
    if unknown or missing:
        raise BridgeError("moysklad_config_invalid_keys")

    app_id = raw.get("app_id")
    app_uid = raw.get("app_uid")
    secret_key = raw.get("secret_key")
    public_origin = raw.get("public_origin")

    if type(app_id) is not str or not _UUID_OR_ID_RE.fullmatch(app_id):
        raise BridgeError("moysklad_config_invalid_app_id")
    if type(app_uid) is not str or not _APP_UID_RE.fullmatch(app_uid):
        raise BridgeError("moysklad_config_invalid_app_uid")
    if type(secret_key) is not str or not (16 <= len(secret_key) <= 512) or not secret_key.isascii():
        raise BridgeError("moysklad_config_invalid_secret")
    if type(public_origin) is not str or not public_origin.startswith("https://"):
        raise BridgeError("moysklad_config_invalid_origin")
    parsed_origin = urlsplit(public_origin)
    if not parsed_origin.netloc or parsed_origin.path not in ("", "/"):
        raise BridgeError("moysklad_config_invalid_origin")

    raw_hosts = raw.get("allowed_hosts", [])
    if not isinstance(raw_hosts, list) or not all(
        type(h) is str and _HOST_HEADER_RE.fullmatch(h.lower()) for h in raw_hosts
    ):
        raise BridgeError("moysklad_config_invalid_hosts")

    context_api_base = raw.get("context_api_base", DEFAULT_CONTEXT_API_BASE)
    if type(context_api_base) is not str or not context_api_base.startswith(("https://", "http://127.0.0.1:")):
        raise BridgeError("moysklad_config_invalid_context_api")

    return MoySkladAppConfig(
        app_id=app_id,
        app_uid=app_uid,
        secret_key=secret_key,
        public_origin=public_origin.rstrip("/"),
        allowed_hosts=frozenset(h.lower() for h in raw_hosts),
        context_api_base=context_api_base.rstrip("/"),
    )


class JtiReplayGuard:
    """Thread-safe bounded in-memory JTI replay guard."""

    def __init__(self, max_entries: int = MAX_JTI_CACHE) -> None:
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._seen: OrderedDict[str, float] = OrderedDict()

    def check_and_mark(self, jti: str, now: float, ttl: float = JWT_MAX_LIFETIME_SEC) -> bool:
        with self._lock:
            expired_keys = [k for k, exp_ts in self._seen.items() if exp_ts < now]
            for k in expired_keys:
                del self._seen[k]
            if jti in self._seen:
                return False
            self._seen[jti] = now + ttl
            while len(self._seen) > self._max_entries:
                self._seen.popitem(last=False)
            return True


def build_vendor_jwt(app_uid: str, secret_key: str, *, now: int | None = None, lifetime_sec: int = 120) -> str:
    """Build an outbound HS256 JWT per MoySklad Vendor API 1.0 specification."""
    ts = int(time.time()) if now is None else int(now)
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": app_uid,
        "iat": ts,
        "exp": ts + lifetime_sec,
        "jti": uuid.uuid4().hex,
    }
    h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"


def verify_incoming_jwt(
    auth_header: str | None,
    config: MoySkladAppConfig,
    replay_guard: JtiReplayGuard,
    *,
    now: float | None = None,
) -> dict:
    """Verify MoySklad inbound Bearer HS256 JWT and enforce JTI uniqueness."""
    if not auth_header or not isinstance(auth_header, str):
        raise BridgeError("moysklad_jwt_missing")
    parts = auth_header.strip().split(" ")
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1] or len(parts[1]) > 4096:
        raise BridgeError("moysklad_jwt_malformed")

    segments = parts[1].split(".")
    if len(segments) != 3:
        raise BridgeError("moysklad_jwt_malformed")

    h_raw = _b64url_decode(segments[0])
    p_raw = _b64url_decode(segments[1])
    sig_raw = _b64url_decode(segments[2])

    try:
        header = json.loads(h_raw.decode("utf-8"))
        payload = json.loads(p_raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise BridgeError("moysklad_jwt_invalid_json") from None

    if not isinstance(header, dict) or header.get("alg") != "HS256":
        raise BridgeError("moysklad_jwt_invalid_alg")
    if not isinstance(payload, dict):
        raise BridgeError("moysklad_jwt_invalid_payload")

    signing_input = f"{segments[0]}.{segments[1]}".encode("ascii")
    expected_sig = hmac.new(config.secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
    if not hmac.compare_digest(sig_raw, expected_sig):
        raise BridgeError("moysklad_jwt_bad_signature")

    current_ts = time.time() if now is None else float(now)

    sub = payload.get("sub")
    if sub is not None:
        if type(sub) is not str or sub.lower() != config.app_uid.lower():
            raise BridgeError("moysklad_jwt_wrong_sub")

    iat = payload.get("iat")
    if iat is not None:
        if not isinstance(iat, (int, float)) or isinstance(iat, bool):
            raise BridgeError("moysklad_jwt_invalid_iat")
        if iat > current_ts + JWT_CLOCK_SKEW_SEC:
            raise BridgeError("moysklad_jwt_future_iat")

    exp = payload.get("exp")
    if exp is not None:
        if not isinstance(exp, (int, float)) or isinstance(exp, bool):
            raise BridgeError("moysklad_jwt_invalid_exp")
        if current_ts > exp + JWT_CLOCK_SKEW_SEC:
            raise BridgeError("moysklad_jwt_expired")

    jti = payload.get("jti")
    if type(jti) is not str or not (1 <= len(jti) <= 256):
        raise BridgeError("moysklad_jwt_missing_jti")

    if not replay_guard.check_and_mark(jti, current_ts):
        raise BridgeError("moysklad_jwt_replayed_jti")

    return payload


@dataclass(frozen=True)
class ContextCheckResult:
    verified: bool
    is_admin: bool
    mode: str  # "admin_verified" | "non_admin" | "standalone" | "context_error"


def resolve_iframe_context(config: MoySkladAppConfig, context_key: str | None) -> ContextCheckResult:
    """Statelessly resolve employee permissions via MoySklad Vendor API 1.0 context endpoint."""
    if not context_key:
        return ContextCheckResult(verified=False, is_admin=True, mode="standalone")
    if not _CONTEXT_KEY_RE.fullmatch(context_key):
        return ContextCheckResult(verified=False, is_admin=False, mode="context_error")

    token = build_vendor_jwt(config.app_uid, config.secret_key)
    url = f"{config.context_api_base}/{context_key}"
    opener = build_opener(ProxyHandler({}), _NoRedirectHandler)
    req = Request(
        url,
        data=b"",
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json;charset=utf-8",
            "Accept-Encoding": "gzip",
            "Content-Length": "0",
            "User-Agent": f"MachineBridge-MoySklad/{__version__}",
        },
    )
    try:
        with opener.open(req, timeout=CONTEXT_TIMEOUT) as resp:
            if resp.status != 200:
                return ContextCheckResult(verified=False, is_admin=False, mode="context_error")
            raw_bytes = resp.read(CONTEXT_MAX_BODY + 1)
            if len(raw_bytes) > CONTEXT_MAX_BODY:
                return ContextCheckResult(verified=False, is_admin=False, mode="context_error")
            if (resp.headers.get("Content-Encoding") or "").lower() == "gzip":
                raw_bytes = gzip.decompress(raw_bytes)
            data = json.loads(raw_bytes.decode("utf-8"))
    except (HTTPError, URLError, OSError, ValueError, EOFError):
        return ContextCheckResult(verified=False, is_admin=False, mode="context_error")

    if not isinstance(data, dict):
        return ContextCheckResult(verified=False, is_admin=False, mode="context_error")

    # Check permissions.admin.view per MoySklad Vendor API 1.0 employee context model
    # (MoySklad returns {"admin": {"view": "ALL"}} for admins and {"view": "NO"} / null for non-admins).
    # Never persist or return fullName, email, uid, or accountId.
    perms = data.get("permissions")
    admin_view = False
    if isinstance(perms, dict):
        admin_block = perms.get("admin")
        if isinstance(admin_block, dict) and admin_block.get("view") in (True, "ALL"):
            admin_view = True
    if admin_view:
        return ContextCheckResult(verified=True, is_admin=True, mode="admin_verified")
    return ContextCheckResult(verified=True, is_admin=False, mode="non_admin")


_BASE_CSS = """\
:root {
  color-scheme: light;
  --bg: #f4f6f9;
  --surface: #ffffff;
  --surface-alt: #f8fafc;
  --border: #dfe4ec;
  --text: #152033;
  --muted: #5a677d;
  --accent: #1a56db;
  --accent-soft: #e8effd;
  --ok-bg: #ecfdf3;
  --ok-text: #065f46;
  --warn-bg: #fffbeb;
  --warn-text: #92400e;
  --err-bg: #fef2f2;
  --err-text: #991b1b;
  --code-bg: #0f172a;
  --code-text: #e2e8f0;
  --radius: 12px;
  --shadow: 0 1px 3px rgba(15, 23, 42, 0.06);
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  font-size: 14px;
  line-height: 1.55;
  -webkit-font-smoothing: antialiased;
}
.wrap {
  max-width: 1120px;
  margin: 0 auto;
  padding: 16px 20px 24px;
}
.header {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 16px 22px;
  box-shadow: var(--shadow);
  margin-bottom: 14px;
}
.brand {
  display: flex;
  align-items: center;
  gap: 12px;
}
.brand-mark {
  width: 36px;
  height: 36px;
  border-radius: 9px;
  background: var(--accent);
  color: #ffffff;
  font-weight: 700;
  font-size: 15px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex: 0 0 auto;
}
h1 {
  margin: 0;
  font-size: 19px;
  font-weight: 700;
  letter-spacing: -0.015em;
}
.subtitle {
  margin: 4px 0 0;
  color: var(--muted);
  font-size: 13.5px;
}
.pills {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 12px;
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
}
.pill-accent {
  background: var(--accent-soft);
  border-color: transparent;
  color: var(--accent);
  font-weight: 600;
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
  font-size: 16px;
  font-weight: 700;
}
p { margin: 0; }
.muted { color: var(--muted); font-size: 13px; }
ol.steps {
  margin: 0;
  padding-left: 18px;
  display: flex;
  flex-direction: column;
  gap: 7px;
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
  font-size: 12px;
  line-height: 1.45;
}
.status-box {
  padding: 11px 14px;
  border-radius: 9px;
  font-size: 13px;
  border: 1px solid var(--border);
  background: var(--surface-alt);
}
.status-box[data-state="ready"] {
  background: var(--ok-bg);
  color: var(--ok-text);
  border-color: transparent;
}
.status-box[data-state="standalone"] {
  background: var(--warn-bg);
  color: var(--warn-text);
  border-color: transparent;
}
.status-box[data-state="error"] {
  background: var(--err-bg);
  color: var(--err-text);
  border-color: transparent;
}
.guarantees {
  display: grid;
  gap: 8px;
}
.guarantee-item {
  padding: 9px 12px;
  border-radius: 8px;
  background: var(--surface-alt);
  border: 1px solid var(--border);
  font-size: 13px;
}
.btn-row {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  margin-top: 4px;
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
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
.footer {
  margin-top: 18px;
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


def render_iframe_page(config: MoySkladAppConfig, ctx: ContextCheckResult) -> bytes:
    safe_uid = html.escape(config.app_uid, quote=True)
    safe_ver = html.escape(__version__, quote=True)

    if ctx.mode == "non_admin":
        body = (
            '    <section class="header">\n'
            '      <div class="brand">\n'
            '        <span class="brand-mark" aria-hidden="true">ММ</span>\n'
            "        <div>\n"
            "          <h1>Машинный мост для МоегоСклада</h1>\n"
            '          <p class="subtitle">Аналитика заказов и оплат в ИИ без передачи базы контрагентов (152-ФЗ).</p>\n'
            "        </div>\n"
            "      </div>\n"
            "    </section>\n"
            '    <section class="card">\n'
            '      <span class="card-badge">Права доступа</span>\n'
            '      <div class="status-box" data-state="error">\n'
            "        Доступ к настройке коннектора «Машинный мост» разрешён только администратору аккаунта МойСклад.\n"
            "      </div>\n"
            '      <p class="muted">Обратитесь к администратору вашего аккаунта МойСклад или откройте публичную документацию Self-Hosted развёртывания.</p>\n'
            '      <div class="btn-row">\n'
            f'        <a class="btn btn-primary" href="{DOCS_MOYSKLAD_URL}" target="_blank" rel="noopener noreferrer">Документация подключения</a>\n'
            "      </div>\n"
            "    </section>\n"
        )
    else:
        if ctx.mode == "admin_verified":
            status_state = "ready"
            status_text = (
                "Решение активно · Контекст администратора МойСклад подтверждён по Vendor API 1.0. "
                "Сервер разработчика работает в режиме Stateless (0 байт токенов и ПДн сохранено во внешнем облаке)."
            )
        elif ctx.mode == "context_error":
            status_state = "standalone"
            status_text = (
                "Одноразовый contextKey уже использован или истёк. Обновите вкладку внутри МоегоСклада "
                "либо продолжайте развёртывание локального Self-Hosted коннектора по инструкции ниже."
            )
        else:
            status_state = "standalone"
            status_text = (
                "Панель быстрого старта Self-Hosted коннектора «Машинный мост» для МоегоСклада "
                "(JSON API remap/1.2 → локальный read-only SQLite MCP)."
            )

        docker_snippet = (
            "docker run -d --name machine-bridge \\\n"
            "  -v $(pwd)/bridge-data:/data \\\n"
            "  -e MOYSKLAD_TOKEN=\"ваш_локальный_токен_remap_1_2\" \\\n"
            "  -e BRIDGE_SALT=\"$(openssl rand -hex 32)\" \\\n"
            "  kurzemnek/machine-bridge:0.8.0 moysklad-sync"
        )

        body = (
            '    <section class="header">\n'
            '      <div class="brand">\n'
            '        <span class="brand-mark" aria-hidden="true">ММ</span>\n'
            "        <div>\n"
            "          <h1>Машинный мост для МоегоСклада · Self-Hosted MCP</h1>\n"
            '          <p class="subtitle">Сверка заказов покупателей и реальных оплат в целых копейках без передачи базы контрагентов в ИИ.</p>\n'
            "        </div>\n"
            "      </div>\n"
            '      <div class="pills">\n'
            f'        <span class="pill">Решение: <strong>{safe_uid}</strong></span>\n'
            '        <span class="pill pill-accent">152-ФЗ · Zero-PII Stateless</span>\n'
            '        <span class="pill">Тариф: <strong>Бесплатно (0 ₽ · MIT)</strong></span>\n'
            "      </div>\n"
            "    </section>\n"
            '    <div class="grid">\n'
            '      <section class="card">\n'
            '        <span class="card-badge">Быстрый старт на вашем сервере (5 минут)</span>\n'
            f'        <div class="status-box" data-state="{status_state}">{html.escape(status_text)}</div>\n'
            "        <h2>Развёртывание в контуре вашей компании</h2>\n"
            '        <ol class="steps">\n'
            "          <li>Выпустите токен доступа в вашем аккаунте МойСклад (<em>Настройки → Токены</em>) только для вашего внутреннего сервера.</li>\n"
            "          <li>Запустите открытый Self-Hosted контейнер или Python-пакет <code>pip install machine-bridge</code> на вашей Linux-машине:</li>\n"
            "        </ol>\n"
            f"        <pre id=\"cmd-box\">{html.escape(docker_snippet)}</pre>\n"
            '        <div class="btn-row">\n'
            '          <button type="button" class="btn btn-primary" id="copy-btn">Скопировать Docker-команду</button>\n'
            f'          <a class="btn" href="{DOCS_MOYSKLAD_URL}" target="_blank" rel="noopener noreferrer">Полная инструкция</a>\n'
            f'          <a class="btn" href="{GITHUB_URL}" target="_blank" rel="noopener noreferrer">Исходный код (MIT)</a>\n'
            "        </div>\n"
            "      </section>\n"
            '      <section class="card">\n'
            '        <span class="card-badge">Архитектура безопасности и Money Spine v1.1</span>\n'
            "        <h2>Почему данные не покидают ваш контур</h2>\n"
            '        <div class="guarantees">\n'
            '          <div class="guarantee-item"><strong>Нулевое хранение у вендора:</strong> этот облачный обработчик <code>amo.kurzemnek.ru/moysklad</code> не сохраняет токены МоегоСклада, заказы или базу контрагентов.</div>\n'
            '          <div class="guarantee-item"><strong>Отсечение ПДн до записи (152-ФЗ):</strong> локальный демон отбрасывает ФИО, телефоны, email, ИНН и адреса в оперативной памяти и хэширует ID через <code>HMAC-SHA256</code>.</div>\n'
            '          <div class="guarantee-item"><strong>Точность до копейки:</strong> сводит <code>customerorder</code> с реальными деньгами <code>paymentin</code> и <code>cashin</code> в <code>INT64</code> копейках в read-only SQLite (<code>PRAGMA query_only = ON</code>).</div>\n'
            "        </div>\n"
            "      </section>\n"
            "    </div>\n"
        )

    footer = (
        '    <footer class="footer">\n'
        f'      <div>Приложение: <code>{safe_uid}</code> · v{safe_ver} · ИП Курземнек В.В. · Поддержка: '
        f'<a href="mailto:{SUPPORT_EMAIL}">{SUPPORT_EMAIL}</a></div>\n'
        '      <nav class="footer-links" aria-label="Документы">\n'
        f'        <a href="{DOCS_MOYSKLAD_URL}" target="_blank" rel="noopener noreferrer">Документация</a>\n'
        f'        <a href="{EULA_URL}" target="_blank" rel="noopener noreferrer">EULA</a>\n'
        f'        <a href="{PRIVACY_URL}" target="_blank" rel="noopener noreferrer">Политика конфиденциальности</a>\n'
        "      </nav>\n"
        "    </footer>"
    )

    script = """\
(function () {
  var btn = document.getElementById('copy-btn');
  var box = document.getElementById('cmd-box');
  if (btn && box && navigator.clipboard) {
    btn.addEventListener('click', function () {
      navigator.clipboard.writeText(box.textContent || '').then(function () {
        btn.textContent = 'Скопировано ✓';
        setTimeout(function () { btn.textContent = 'Скопировать Docker-команду'; }, 2000);
      });
    });
  }
})();"""

    doc = (
        "<!DOCTYPE html>\n"
        '<html lang="ru">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '  <meta name="robots" content="noindex, nofollow, noarchive">\n'
        "  <title>Машинный мост — МойСклад</title>\n"
        f"  <style>\n{_BASE_CSS}  </style>\n"
        "</head>\n"
        "<body>\n"
        f'  <main class="wrap">\n{body}\n{footer}\n  </main>\n'
        f"  <script>\n{script}\n  </script>\n"
        "</body>\n"
        "</html>\n"
    )
    return doc.encode("utf-8")


class MoySkladHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        config: MoySkladAppConfig,
        *,
        allow_loopback_host: bool = False,
    ) -> None:
        super().__init__(server_address, MoySkladRequestHandler)
        self.app_config = config
        self.allow_loopback_host = allow_loopback_host
        self.replay_guard = JtiReplayGuard()
        self._sem = threading.BoundedSemaphore(MAX_CONCURRENT_REQUESTS)

    def process_request(self, request, client_address) -> None:
        if not self._sem.acquire(blocking=False):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: application/json; charset=utf-8\r\n"
                    b"Cache-Control: no-store\r\n"
                    b"Content-Length: 28\r\n"
                    b"Connection: close\r\n\r\n"
                    b'{"error":"server_overloaded"}'
                )
            except OSError:
                pass
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._sem.release()


class MoySkladRequestHandler(BaseHTTPRequestHandler):
    server_version = "MachineBridgeMoySklad"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        # Strictly silent: never log query strings, contextKeys, JWTs, or tokens.
        return

    def _send_bytes(
        self,
        status: int,
        payload: bytes,
        content_type: str = "application/json; charset=utf-8",
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        if content_type:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if payload and self.command != "HEAD":
            self.wfile.write(payload)

    def _send_json(self, status: int, obj: dict, extra_headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self._send_bytes(status, raw, "application/json; charset=utf-8", extra_headers=extra_headers)

    def _validate_host(self) -> bool:
        host_headers = self.headers.get_all("Host") or []
        if len(host_headers) != 1:
            return False
        host = host_headers[0].strip().lower()
        if not _HOST_HEADER_RE.fullmatch(host):
            return False
        srv: MoySkladHTTPServer = self.server  # type: ignore[assignment]
        allowed = set(srv.app_config.effective_hosts())
        if srv.allow_loopback_host:
            port = srv.server_port
            allowed.update({"127.0.0.1", f"127.0.0.1:{port}", "localhost", f"localhost:{port}"})
        return host in allowed

    def _read_bounded_json(self) -> dict | None:
        if self.headers.get("Transfer-Encoding") is not None:
            raise BridgeError("moysklad_chunked_unsupported")
        raw_len = self.headers.get("Content-Length")
        if raw_len is None or raw_len.strip() == "0":
            return None
        if not raw_len.strip().isdigit():
            raise BridgeError("moysklad_invalid_length")
        length = int(raw_len.strip())
        if length > MAX_REQUEST_BODY:
            raise BridgeError("moysklad_body_too_large")
        body = self.rfile.read(length)
        if len(body) != length:
            raise BridgeError("moysklad_truncated_body")
        try:
            parsed = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise BridgeError("moysklad_invalid_json") from None
        if not isinstance(parsed, dict):
            raise BridgeError("moysklad_invalid_json")
        return parsed

    def _dispatch(self) -> None:
        self.close_connection = True
        if len(self.path) > MAX_PATH_LENGTH:
            self._send_json(414, {"error": "uri_too_long"})
            return
        if not self._validate_host():
            self._send_json(400, {"error": "invalid_host"})
            return

        srv: MoySkladHTTPServer = self.server  # type: ignore[assignment]
        cfg = srv.app_config
        split = urlsplit(self.path)
        path = split.path.rstrip("/") or "/"

        if path == "/moysklad/health":
            if self.command not in ("GET", "HEAD"):
                self._send_json(405, {"error": "method_not_allowed"})
                return
            self._send_json(
                200,
                {
                    "ok": True,
                    "app_id": cfg.app_id,
                    "app_uid": cfg.app_uid,
                    "stateless": True,
                    "version": __version__,
                },
            )
            return

        if path == "/moysklad":
            if self.command not in ("GET", "HEAD"):
                self._send_json(405, {"error": "method_not_allowed"})
                return
            self._send_json(
                200,
                {
                    "ok": True,
                    "service": "machine-bridge-moysklad-vendor-api",
                    "app_uid": cfg.app_uid,
                    "docs": DOCS_MOYSKLAD_URL,
                },
            )
            return

        if path == "/moysklad/iframe":
            if self.command not in ("GET", "HEAD"):
                self._send_json(405, {"error": "method_not_allowed"})
                return
            qs = parse_qs(split.query, keep_blank_values=False, max_num_fields=MAX_QUERY_FIELDS)
            ctx_vals = qs.get("contextKey") or []
            context_key = ctx_vals[0] if len(ctx_vals) == 1 else None
            ctx_result = resolve_iframe_context(cfg, context_key)
            html_bytes = render_iframe_page(cfg, ctx_result)
            self._send_bytes(200, html_bytes, "text/html; charset=utf-8")
            return

        m = _VENDOR_APP_ROUTE_RE.fullmatch(path)
        if m:
            app_id, _account_id, subroute = m.group(1), m.group(2), m.group(3)
            if app_id != cfg.app_id:
                self._send_json(404, {"error": "unknown_app_id"})
                return

            try:
                verify_incoming_jwt(self.headers.get("Authorization"), cfg, srv.replay_guard)
            except BridgeError:
                self._send_json(
                    401,
                    {"errors": [{"error": "Unauthorized", "code": 1056}]},
                    extra_headers={"WWW-Authenticate": 'Bearer realm="moysklad-vendor-api"'},
                )
                return

            if subroute == "status":
                if self.command != "GET":
                    self._send_json(405, {"error": "method_not_allowed"})
                    return
                self._send_json(200, {"status": "Activated"})
                return

            if self.command == "GET":
                self._send_json(200, {"status": "Activated"})
                return

            if self.command == "PUT":
                try:
                    payload = self._read_bounded_json()
                except BridgeError as exc:
                    code = 413 if exc.args and exc.args[0] == "moysklad_body_too_large" else 400
                    self._send_json(code, {"error": "invalid_request_body"})
                    return
                if payload is not None:
                    body_uid = payload.get("appUid")
                    if body_uid is not None and (
                        type(body_uid) is not str or body_uid.lower() != cfg.app_uid.lower()
                    ):
                        self._send_json(400, {"error": "app_uid_mismatch"})
                        return
                    # Deliberately drop access_token & account details in RAM (152-FZ Zero-PII).
                    payload.clear()
                self._send_json(200, {"status": "Activated"})
                return

            if self.command == "DELETE":
                try:
                    payload = self._read_bounded_json()
                    if payload is not None:
                        payload.clear()
                except BridgeError:
                    self._send_json(400, {"error": "invalid_request_body"})
                    return
                self._send_bytes(200, b"", content_type="")
                return

            self._send_json(405, {"error": "method_not_allowed"})
            return

        self._send_json(404, {"error": "not_found"})

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch()

    def do_HEAD(self) -> None:  # noqa: N802
        self._dispatch()

    def do_PUT(self) -> None:  # noqa: N802
        self._dispatch()

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch()

    def do_POST(self) -> None:  # noqa: N802
        self._send_json(405, {"error": "method_not_allowed"})


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="MoySklad Vendor API 1.0 Stateless Handler")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--allow-loopback-host", action="store_true")
    args = parser.parse_args(argv)

    cfg = load_config(args.config)
    server = MoySkladHTTPServer(
        (args.host, args.port),
        cfg,
        allow_loopback_host=args.allow_loopback_host,
    )

    def _shutdown(_signum, _frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
