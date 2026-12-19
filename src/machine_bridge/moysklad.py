"""Bounded МойСклад JSON API remap/1.2 adapter & Money Spine payment extractor.

Enforces gzip request/response support with chunked zip-bomb protection
(aborting immediately at MAX_BODY = 8 MiB decompressed), proxy-free non-redirect
HTTPS transport, meta.size & strictly-ascending UUID pagination checks, exact
kopek minor-unit money handling, and split-operation paymentin/cashin/paymentout/
cashout extraction for Money Spine v1.1.
"""
from __future__ import annotations

import base64
import contextlib
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import json
from pathlib import Path
import re
import sqlite3
import time
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
import zlib
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .core import (
    MAX_INTEGER, MAX_LEADS, MAX_PIPELINES, MAX_STAGES_PER_PIPELINE,
    MAX_TIMESTAMP, MIN_TIMESTAMP, _TIMEZONES, _UTC_TIME, _publish_validated,
    _tenant, analytics_path, foreign_private_files, private_directory,
)
from .errors import BridgeError
from .private_files import read_private_json, write_private_json

SOURCE = "moysklad"
BINDING_FILE = "moysklad.json"
CREDENTIALS_FILE = "moysklad-auth.json"
DEFAULT_API_BASE = "https://api.moysklad.ru/api/remap/1.2"
PAGE_LIMIT = 1000

TIMEOUT = 20
MAX_BODY = 8 * 1024 * 1024
MAX_TOTAL_BODY = 64 * 1024 * 1024
MAX_PAGES = 1000
MAX_GET_RETRIES = 2
MAX_CURRENCIES = 10_000
MAX_RAW_PAYMENTS = 200_000
PIPELINE_ID = "customerorder"
CURRENCIES = frozenset({"RUB", "USD", "EUR"})
STATE_OUTCOMES = {
    "Regular": "open",
    "Successful": "won",
    "Unsuccessful": "lost",
}
PAYMENT_ENTITIES = (
    ("paymentin", "payment"),
    ("cashin", "payment"),
    ("paymentout", "refund"),
    ("cashout", "refund"),
)
_ENTITY_KIND_MAP = dict(PAYMENT_ENTITIES)

_OKV_CODES = {
    "643": "RUB",
    "810": "RUB",
    "RUB": "RUB",
    "RUR": "RUB",
    "840": "USD",
    "USD": "USD",
    "978": "EUR",
    "EUR": "EUR",
}
_ISO_CODE = re.compile(r"[A-Z]{3}\Z")
_NUMERIC_CODE = re.compile(r"[0-9]{3}\Z")
_UUID = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z"
)
_ACCOUNT_PIN = re.compile(r"[A-Za-z0-9._-]{1,128}\Z")
_OPAQUE_ID = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_IPV4 = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}\Z")
_API_PATH = re.compile(r"(?:/[A-Za-z0-9._~-]+)*/api/remap/1\.2\Z")
_MS_LOCAL_TIME = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})[ T]([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]{1,6})?\Z"
)
_MS_OFFSET_TIME = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})[ T]([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.[0-9]{1,6})?(Z|[+-][0-9]{2}:[0-9]{2})\Z"
)
_CUSTOMERORDER_HREF = re.compile(
    r"/entity/customerorder/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12})(?:[/?#]|\Z)"
)
_CURRENCY_HREF = re.compile(
    r"/entity/currency/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12})(?:[/?#]|\Z)"
)
_STATE_HREF = re.compile(
    r"/entity/customerorder/metadata/states/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})(?:[/?#]|\Z)"
)

_SETTINGS_REQUIRED = frozenset({"version", "account_pin", "currency", "source_timezone"})
_SETTINGS_OPTIONAL = frozenset({"api_base", "scope"})
_IDENTITY_FIELDS = ("api_base", "account_pin", "scope", "currency", "source_timezone")
_SNAPSHOT_REQUIRED = frozenset({
    "source", "complete", "snapshot_at", "currency", "pipelines", "deals",
})
_SNAPSHOT_OPTIONAL = frozenset({"account_pin", "scope", "timezone", "source_timezone"})
_FOREIGN_FILES = foreign_private_files(SOURCE)


def _fail(code: str):
    raise BridgeError(code)


def _printable_ascii(value, limit: int) -> bool:
    return (type(value) is str and 1 <= len(value) <= limit and value.isascii()
            and all(33 <= ord(ch) <= 126 for ch in value))


def _utf8_text(value, limit: int, *, allow_colon: bool = True, nonblank: bool = False) -> bool:
    if type(value) is not str or not 1 <= len(value) <= limit:
        return False
    if nonblank and value.strip() == "":
        return False
    if not allow_colon and ":" in value:
        return False
    if any(ord(ch) < 32 or 0x7f <= ord(ch) <= 0x9f or 0xd800 <= ord(ch) <= 0xdfff
           or not ch.isprintable() for ch in value):
        return False
    ok = True
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        ok = False
    return ok


def _guid(value, code: str = "ms_invalid_response") -> str:
    if type(value) is not str or not _UUID.fullmatch(value):
        _fail(code)
    return value.lower()


def _normalize_account_pin(value, code: str = "ms_settings_invalid") -> str:
    if type(value) is not str:
        _fail(code)
    if _UUID.fullmatch(value):
        return value.lower()
    if _ACCOUNT_PIN.fullmatch(value):
        return value
    _fail(code)


def _host(value, code: str = "ms_invalid_base_url") -> str:
    if not _printable_ascii(value, 253):
        _fail(code)
    host = value.lower()
    if host.endswith("."):
        host = host[:-1]
    if _IPV4.fullmatch(host):
        if any(int(part) > 255 for part in host.split(".")):
            _fail(code)
        return host
    labels = host.split(".")
    if len(labels) < 2 or not all(_LABEL.fullmatch(label) for label in labels):
        _fail(code)
    return host


def _api_base(value, *, loopback_http: bool = False, code: str = "ms_invalid_base_url") -> str:
    if not _printable_ascii(value, 2048) or "%" in value or "?" in value or "#" in value:
        _fail(code)
    failure = None
    scheme = ""
    raw_host = None
    port = None
    path = ""
    try:
        if "://" not in value:
            raise ValueError
        parsed = urlsplit(value)
        scheme = parsed.scheme.lower()
        raw_host = parsed.hostname
        port = parsed.port
        path = parsed.path.rstrip("/")
        if (parsed.query or parsed.fragment or parsed.username is not None
                or parsed.password is not None or raw_host is None):
            raise ValueError
        if scheme not in ("https", "http"):
            raise ValueError
        if port is not None and not 1 <= port <= 65535:
            raise ValueError
    except (ValueError, UnicodeError):
        failure = code
    if failure is not None:
        _fail(failure)
    host = _host(raw_host, code)
    if not _API_PATH.fullmatch(path):
        _fail(code)
    if scheme == "http" and not (loopback_http and host == "127.0.0.1"):
        _fail(code)
    if port is None or (scheme, port) in (("https", 443), ("http", 80)):
        origin = f"{scheme}://{host}"
    else:
        origin = f"{scheme}://{host}:{port}"
    return origin + path


def _validate_timezone(value, code: str = "ms_invalid_timezone") -> ZoneInfo:
    if type(value) is not str or value not in _TIMEZONES:
        _fail(code)
    zone = None
    failure = None
    try:
        zone = ZoneInfo(value)
    except (ValueError, UnicodeError, OSError, ZoneInfoNotFoundError):
        failure = code
    if failure is not None:
        _fail(failure)
    return zone


def load_moysklad_settings(value: dict, *, loopback_http: bool = False) -> dict:
    """Validate and normalize a МойСклад binding configuration (`moysklad.json`)."""
    if type(loopback_http) is not bool or type(value) is not dict:
        _fail("ms_settings_invalid")
    keys = set(value)
    if not (_SETTINGS_REQUIRED <= keys <= (_SETTINGS_REQUIRED | _SETTINGS_OPTIONAL)):
        _fail("ms_settings_invalid")
    if type(value["version"]) is not int or value["version"] != 1:
        _fail("ms_settings_invalid")
    api_base = _api_base(value.get("api_base", DEFAULT_API_BASE), loopback_http=loopback_http)
    account_pin = _normalize_account_pin(value["account_pin"], code="ms_settings_invalid")
    if "scope" in value:
        if type(value["scope"]) is not str:
            _fail("ms_settings_invalid")
        norm_scope = _normalize_account_pin(value["scope"], code="ms_settings_invalid")
        if norm_scope != account_pin:
            _fail("ms_settings_invalid")
    currency = value["currency"]
    if type(currency) is not str or currency not in CURRENCIES:
        _fail("ms_unsupported_currency")
    _validate_timezone(value["source_timezone"])
    return {
        "version": 1,
        "api_base": api_base,
        "account_pin": account_pin,
        "scope": account_pin,
        "currency": currency,
        "source_timezone": value["source_timezone"],
    }


def _credential_document(value, api_base: str, *, loopback_http: bool = False) -> dict:
    code = "ms_credentials_invalid"
    if type(value) is not dict:
        _fail(code)
    if not ({"version", "auth"} <= set(value) <= {"version", "api_base", "auth"}):
        _fail(code)
    if type(value["version"]) is not int or value["version"] != 1:
        _fail(code)
    auth = value["auth"]
    if type(auth) is not dict:
        _fail(code)
    auth_type = auth.get("type")
    if auth_type == "bearer":
        if set(auth) != {"type", "token"} or not _printable_ascii(auth["token"], 4096):
            _fail(code)
        clean_auth = {"type": "bearer", "token": auth["token"]}
    elif auth_type == "basic":
        if (set(auth) != {"type", "username", "password"}
                or not _utf8_text(auth["username"], 256, allow_colon=False, nonblank=True)
                or not _utf8_text(auth["password"], 1024, allow_colon=True)):
            _fail(code)
        clean_auth = {
            "type": "basic",
            "username": auth["username"],
            "password": auth["password"],
        }
    else:
        _fail(code)
    if "api_base" in value:
        raw_base = value["api_base"]
        if type(raw_base) is not str:
            _fail(code)
        if raw_base != api_base:
            failure = None
            norm_base = ""
            try:
                norm_base = _api_base(raw_base, loopback_http=loopback_http, code=code)
            except BridgeError as error:
                failure = error.code
            if failure is not None:
                _fail(failure)
            if norm_base != api_base:
                _fail("ms_credentials_mismatch")
    return {"version": 1, "auth": clean_auth}


def _authorization_header(cred_doc: dict) -> str:
    auth = cred_doc["auth"]
    if auth["type"] == "bearer":
        return "Bearer " + auth["token"]
    pair = (auth["username"] + ":" + auth["password"]).encode("utf-8")
    return "Basic " + base64.b64encode(pair).decode("ascii")


def _read_json(path: Path) -> dict:
    failure = None
    result = None
    try:
        result = read_private_json(path)
    except BridgeError as error:
        failure = error.code
    if failure is not None:
        _fail(failure)
    return result


def _write_json(path: Path, value: dict, *, replace: bool = True) -> None:
    failure = None
    try:
        write_private_json(path, value, replace=replace)
    except BridgeError as error:
        failure = error.code
    if failure is not None:
        _fail(failure)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _stdlib_transport(method: str, url: str, headers: dict, body: bytes | None,
                      timeout: int, max_body: int):
    parsed = urlsplit(url)
    if parsed.scheme != "https" and not (parsed.scheme == "http" and parsed.hostname == "127.0.0.1"):
        _fail("ms_invalid_base_url")
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    request = Request(url, data=body, headers=headers, method=method)
    status = 0
    response_headers = {}
    is_http_error = False
    try:
        response = opener.open(request, timeout=timeout)
    except HTTPError as exc:
        status = exc.code
        response_headers = dict(exc.headers)
        exc.close()
        is_http_error = True
    if is_http_error:
        return status, response_headers, b""
    with response:
        payload = response.read(max_body + 1)
        return response.status, dict(response.headers), payload


def _content_encoding(headers: dict) -> str:
    for key, value in headers.items():
        if isinstance(key, str) and key.lower() == "content-encoding":
            return value.strip().lower() if isinstance(value, str) else "invalid"
    return ""


def _gunzip_bounded(payload: bytes, max_body: int = MAX_BODY) -> bytes:
    """Decompress a gzip HTTP payload in bounded chunks; immune to zip bombs."""
    if not payload:
        _fail("ms_invalid_response")
    decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    chunks: list[bytes] = []
    total = 0
    limit = max_body + 1
    step = 65536
    max_members = 64
    members = 1
    failure = None
    try:
        current_buf = memoryview(payload)
        offset = 0
        while offset < len(current_buf) and failure is None:
            piece = current_buf[offset:offset + step]
            offset += step
            out = decompressor.decompress(piece, limit - total)
            if out:
                chunks.append(out)
                total += len(out)
                if total > max_body:
                    failure = "ms_response_too_large"
                    break
            while decompressor.unconsumed_tail and failure is None:
                out = decompressor.decompress(decompressor.unconsumed_tail, limit - total)
                if out:
                    chunks.append(out)
                    total += len(out)
                    if total > max_body:
                        failure = "ms_response_too_large"
                        break
                else:
                    break
            if failure is None and decompressor.eof and decompressor.unused_data:
                members += 1
                if members > max_members:
                    failure = "ms_invalid_response"
                    break
                unused = decompressor.unused_data
                if offset < len(current_buf):
                    current_buf = memoryview(unused + bytes(current_buf[offset:]))
                else:
                    current_buf = memoryview(unused)
                offset = 0
                decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        if failure is None:
            if decompressor.unconsumed_tail:
                failure = "ms_response_too_large"
            elif not decompressor.eof:
                failure = "ms_invalid_response"
            else:
                tail = decompressor.flush(1024)
                if tail:
                    chunks.append(tail)
                    total += len(tail)
                if total > max_body:
                    failure = "ms_response_too_large"
    except zlib.error:
        failure = "ms_invalid_response"
    if failure is not None:
        _fail(failure)
    return b"".join(chunks)


def _request(transport, method: str, url: str, headers: dict, body: bytes | None = None):
    failure = None
    status = 0
    response_headers = {}
    payload = b""
    try:
        status, response_headers, payload = transport(method, url, headers, body, TIMEOUT, MAX_BODY)
        if (type(status) is not int or not isinstance(response_headers, dict)
                or not isinstance(payload, bytes)):
            raise ValueError
        if len(payload) > MAX_BODY:
            failure = "ms_response_too_large"
    except BridgeError as error:
        failure = error.code
    except Exception:
        failure = "ms_network_error"
    if failure is not None:
        _fail(failure)
    return status, response_headers, payload


def _unique_pairs(items):
    result = {}
    for key, item in items:
        if key in result:
            raise ValueError
        result[key] = item
    return result


def _reject_constant(_):
    raise ValueError


def _parse_json(payload: bytes) -> dict:
    failure = None
    value = None
    try:
        value = json.loads(
            payload,
            parse_float=Decimal,
            object_pairs_hook=_unique_pairs,
            parse_constant=_reject_constant,
        )
        if type(value) is not dict:
            raise ValueError
    except (ValueError, UnicodeError, RecursionError):
        failure = "ms_invalid_response"
    if failure is not None:
        _fail(failure)
    return value


def _minor_units(value, code: str = "ms_invalid_money") -> int:
    """Convert МойСклад integer kopeks/cents (or exact `.0` Decimal) without * 100."""
    if type(value) is bool:
        _fail(code)
    if type(value) is int:
        if not 0 <= value <= MAX_INTEGER:
            _fail(code)
        return value
    if type(value) is Decimal and value.is_finite():
        if value < 0 or value != value.to_integral_value():
            _fail(code)
        result = int(value)
        if not 0 <= result <= MAX_INTEGER:
            _fail(code)
        return result
    _fail(code)


def _parse_ms_timestamp(value, zone: ZoneInfo, code: str = "ms_invalid_dates") -> int:
    if type(value) is not str:
        _fail(code)
    cleaned = value.strip()
    local_match = _MS_LOCAL_TIME.fullmatch(cleaned)
    if local_match is not None:
        year, month, day, hour, minute, second = (int(part) for part in local_match.groups())
        failure = None
        possible: set[int] = set()
        try:
            naive = datetime(year, month, day, hour, minute, second)
            for fold in (0, 1):
                utc = naive.replace(tzinfo=zone, fold=fold).astimezone(timezone.utc)
                if utc.astimezone(zone).replace(tzinfo=None) == naive:
                    possible.add(int(utc.timestamp()))
        except (ValueError, OverflowError, OSError):
            failure = code
        if failure is not None or len(possible) != 1:
            _fail(code)
        epoch = possible.pop()
        if not MIN_TIMESTAMP <= epoch < MAX_TIMESTAMP:
            _fail(code)
        return epoch

    offset_match = _MS_OFFSET_TIME.fullmatch(cleaned)
    if offset_match is not None:
        year, month, day, hour, minute, second, offset = offset_match.groups()
        failure = None
        epoch = 0
        try:
            if offset != "Z" and (int(offset[1:3]) > 23 or int(offset[4:6]) > 59):
                raise ValueError
            naive = datetime(year, month, day, hour, minute, second)
            shift = 0 if offset == "Z" else (1 if offset[0] == "+" else -1) * (
                int(offset[1:3]) * 60 + int(offset[4:6])
            )
            epoch = int(naive.replace(tzinfo=timezone(timedelta(minutes=shift))).timestamp())
        except (ValueError, OverflowError, OSError):
            failure = code
        if failure is not None or not MIN_TIMESTAMP <= epoch < MAX_TIMESTAMP:
            _fail(code)
        return epoch

    _fail(code)


def _iso_to_epoch(value, code: str = "ms_invalid_dates") -> int:
    if type(value) is not str or not _UTC_TIME.fullmatch(value):
        _fail(code)
    failure = None
    epoch = 0
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        epoch = int(parsed.timestamp())
    except (ValueError, OverflowError, OSError):
        failure = code
    if failure is not None or not MIN_TIMESTAMP <= epoch < MAX_TIMESTAMP:
        _fail(code)
    return epoch


def _check_account_id(row: dict, pinned_uuid: str | None) -> None:
    if "accountId" not in row or row["accountId"] is None:
        return
    acc_id = _guid(row["accountId"], code="ms_invalid_response")
    if pinned_uuid is not None and acc_id != pinned_uuid:
        _fail("ms_account_mismatch")


def _normalize_currency_entry(row: dict, pinned_uuid: str | None) -> tuple[str | None, str | None, str]:
    if type(row) is not dict:
        _fail("ms_invalid_response")
    _check_account_id(row, pinned_uuid)
    cid = _guid(row["id"]) if "id" in row and row["id"] is not None else None
    href = None
    meta = row.get("meta")
    if meta is not None:
        if type(meta) is not dict:
            _fail("ms_invalid_response")
        raw_href = meta.get("href")
        if raw_href is not None:
            if type(raw_href) is not str or not _printable_ascii(raw_href, 2048):
                _fail("ms_invalid_response")
            href = raw_href
            if cid is None:
                m_cur = _CURRENCY_HREF.search(href)
                if m_cur is not None:
                    cid = m_cur.group(1).lower()
    if cid is None and href is None:
        _fail("ms_invalid_response")

    iso_raw = row.get("isoCode")
    code_raw = row.get("code")
    resolved = None
    for candidate in (iso_raw, code_raw):
        if type(candidate) is str and candidate.strip():
            norm = candidate.strip().upper()
            if norm in _OKV_CODES:
                resolved = _OKV_CODES[norm]
                break
            if _ISO_CODE.fullmatch(norm) or _NUMERIC_CODE.fullmatch(norm):
                resolved = norm
    if resolved is None:
        _fail("ms_invalid_response")
    return cid, href, resolved


def _resolve_row_currency(row: dict, currency_map: dict[str, str], expected_currency: str) -> None:
    rate = row.get("rate")
    if rate is None:
        return
    if type(rate) is not dict:
        _fail("ms_invalid_response")
    cur_obj = rate.get("currency")
    if cur_obj is None:
        return
    if type(cur_obj) is not dict:
        _fail("ms_invalid_response")
    resolved = None
    if "id" in cur_obj and cur_obj["id"] is not None:
        cid = _guid(cur_obj["id"])
        resolved = currency_map.get(cid)
    if resolved is None:
        meta = cur_obj.get("meta")
        if type(meta) is not dict or type(meta.get("href")) is not str:
            _fail("ms_invalid_response")
        href = meta["href"]
        resolved = currency_map.get(href)
        if resolved is None:
            m_cur = _CURRENCY_HREF.search(href)
            if m_cur is not None:
                resolved = currency_map.get(m_cur.group(1).lower())
    if resolved != expected_currency:
        _fail("ms_currency_mismatch")


def _resolve_order_state(row: dict, state_by_id: dict[str, str], state_by_href: dict[str, str]) -> tuple[str, str]:
    state_obj = row.get("state")
    if type(state_obj) is not dict:
        _fail("ms_broken_reference")
    sid = None
    if "id" in state_obj and state_obj["id"] is not None:
        sid = _guid(state_obj["id"])
    else:
        meta = state_obj.get("meta")
        if type(meta) is dict and type(meta.get("href")) is str:
            href = meta["href"]
            sid = state_by_href.get(href)
            if sid is None:
                match = _STATE_HREF.search(href)
                if match is not None:
                    sid = match.group(1).lower()
    if sid is None or sid not in state_by_id:
        _fail("ms_broken_reference")
    return sid, state_by_id[sid]


class MoySkladClient:
    """Bounded МойСклад JSON API remap/1.2 client with gzip zip-bomb immunity."""

    def __init__(
        self,
        settings: dict,
        credentials: dict,
        *,
        transport=None,
        loopback_http: bool = False,
        page_limit: int | None = None,
        sleep=None,
    ):
        if type(loopback_http) is not bool:
            _fail("ms_settings_invalid")
        if page_limit is not None and (
            type(page_limit) is not int or type(page_limit) is bool or not 1 <= page_limit <= 1000
        ):
            _fail("ms_settings_invalid")
        plain = loopback_http or (transport is not None)
        normalized = load_moysklad_settings(settings, loopback_http=plain)
        cred_doc = _credential_document(credentials, normalized["api_base"], loopback_http=plain)
        self._settings = normalized
        self._base = normalized["api_base"]
        self._scope = normalized["scope"]
        self._pinned_uuid = (
            normalized["account_pin"].lower()
            if _UUID.fullmatch(normalized["account_pin"])
            else None
        )
        self._zone = _validate_timezone(normalized["source_timezone"])
        self._authorization = _authorization_header(cred_doc)
        self._transport = transport or _stdlib_transport
        self._page_limit = page_limit
        self._sleep = sleep
        self._received = 0

    def __repr__(self) -> str:
        return f"<MoySkladClient scope={self._scope!r}>"

    def _effective_page_limit(self) -> int:
        if self._page_limit is not None:
            return self._page_limit
        if type(PAGE_LIMIT) is not int or type(PAGE_LIMIT) is bool or not 1 <= PAGE_LIMIT <= 1000:
            _fail("ms_settings_invalid")
        return PAGE_LIMIT

    def _pause(self, retries: int) -> None:
        fn = self._sleep or time.sleep
        fn(0.25 * (2 ** retries))

    def _get(self, target: str) -> dict:
        retries = 0
        headers = {
            "Accept": "application/json;charset=utf-8",
            "Accept-Encoding": "gzip",
            "Authorization": self._authorization,
        }
        while True:
            failure = None
            transient = False
            status = 0
            response_headers: dict = {}
            raw_payload = b""
            try:
                status, response_headers, raw_payload = _request(
                    self._transport, "GET", self._base + target, headers
                )
            except BridgeError as error:
                if error.code == "ms_network_error" and retries < MAX_GET_RETRIES:
                    transient = True
                else:
                    failure = error.code
            if failure is not None:
                _fail(failure)
            if not transient:
                if 300 <= status <= 399:
                    _fail("ms_redirect_rejected")
                if status == 401:
                    _fail("ms_authorization_failed")
                if status == 403:
                    _fail("ms_access_denied")
                if status == 429 or 500 <= status <= 599:
                    if retries >= MAX_GET_RETRIES:
                        _fail("ms_temporarily_unavailable")
                elif status != 200:
                    _fail("ms_http_error")
                else:
                    encoding = _content_encoding(response_headers)
                    if encoding in ("gzip", "x-gzip"):
                        body = _gunzip_bounded(raw_payload, MAX_BODY)
                    elif encoding in ("", "identity"):
                        body = raw_payload
                    else:
                        _fail("ms_invalid_response")
                    self._received += max(len(raw_payload), len(body))
                    if self._received > MAX_TOTAL_BODY:
                        _fail("ms_snapshot_too_large")
                    return _parse_json(body)
            self._pause(retries)
            retries += 1

    def _fetch_currencies(self) -> dict[str, str]:
        doc = self._get("/entity/currency")
        rows = doc.get("rows")
        if type(rows) is not list or not rows:
            _fail("ms_invalid_response")
        if len(rows) > MAX_CURRENCIES:
            _fail("ms_snapshot_too_large")
        mapping: dict[str, str] = {}
        for row in rows:
            cid, href, code = _normalize_currency_entry(row, self._pinned_uuid)
            if cid is not None:
                if cid in mapping and mapping[cid] != code:
                    _fail("ms_invalid_response")
                mapping[cid] = code
            if href is not None:
                if href in mapping and mapping[href] != code:
                    _fail("ms_invalid_response")
                mapping[href] = code
        return mapping

    def _fetch_order_states(self) -> tuple[list[dict], dict[str, str], dict[str, str]]:
        doc = self._get("/entity/customerorder/metadata")
        _check_account_id(doc, self._pinned_uuid)
        raw_states = doc.get("states")
        if type(raw_states) is not list or not 1 <= len(raw_states) <= MAX_STAGES_PER_PIPELINE:
            _fail("ms_invalid_response")
        stages: list[dict] = []
        state_by_id: dict[str, str] = {}
        state_by_href: dict[str, str] = {}
        for idx, item in enumerate(raw_states):
            if type(item) is not dict:
                _fail("ms_invalid_response")
            _check_account_id(item, self._pinned_uuid)
            sid = _guid(item.get("id"))
            if sid in state_by_id:
                _fail("ms_duplicate_id")
            state_type = item.get("stateType")
            outcome = STATE_OUTCOMES.get(state_type) if type(state_type) is str else None
            if outcome is None:
                _fail("ms_invalid_response")
            meta = item.get("meta")
            if meta is not None:
                if type(meta) is not dict:
                    _fail("ms_invalid_response")
                href = meta.get("href")
                if href is not None:
                    if type(href) is not str or not _printable_ascii(href, 2048):
                        _fail("ms_invalid_response")
                    state_by_href[href] = sid
            state_by_id[sid] = outcome
            stages.append({
                "id": sid,
                "sort_order": idx * 10,
                "outcome": outcome,
            })
        return stages, state_by_id, state_by_href

    def _paginate_entity(self, entity: str, *, max_active: int) -> list[dict]:
        limit = self._effective_page_limit()
        offset = 0
        declared_size: int | None = None
        seen_raw = 0
        last_id: str | None = None
        kept: list[dict] = []

        for _ in range(MAX_PAGES):
            doc = self._get(f"/entity/{entity}?limit={limit}&offset={offset}&order=id,asc")
            meta = doc.get("meta")
            rows = doc.get("rows")
            if type(meta) is not dict or type(rows) is not list or len(rows) > limit:
                _fail("ms_invalid_response")
            size = meta.get("size")
            if type(size) is not int or type(size) is bool or size < 0:
                _fail("ms_invalid_response")
            if size > MAX_PAGES * limit:
                _fail("ms_snapshot_too_large")
            if declared_size is not None and size != declared_size:
                _fail("ms_incomplete_snapshot")
            declared_size = size

            if not rows:
                if seen_raw != declared_size:
                    _fail("ms_incomplete_snapshot")
                return kept

            for row in rows:
                if type(row) is not dict:
                    _fail("ms_invalid_response")
                _check_account_id(row, self._pinned_uuid)
                row_id = _guid(row.get("id"))
                if last_id is not None and not (last_id < row_id):
                    _fail("ms_invalid_pagination")
                last_id = row_id
                seen_raw += 1

                if "applicable" in row and type(row["applicable"]) is not bool:
                    _fail("ms_invalid_response")
                if row.get("applicable") is False:
                    continue
                if row.get("deleted") not in (None, False):
                    continue

                row_copy = dict(row)
                row_copy["id"] = row_id
                kept.append(row_copy)
                if len(kept) > max_active:
                    _fail("ms_snapshot_too_large")

            offset += len(rows)
            if seen_raw > declared_size:
                _fail("ms_incomplete_snapshot")
            if len(rows) < limit:
                if seen_raw != declared_size:
                    _fail("ms_incomplete_snapshot")
                return kept
            if seen_raw == declared_size:
                return kept

        _fail("ms_page_limit")

    def fetch_snapshot(self) -> dict:
        """Traverse currencies, customerorder metadata, and customerorders into a clean snapshot."""
        self._received = 0
        expected_currency = self._settings["currency"]
        currency_map = self._fetch_currencies()
        stages, state_by_id, state_by_href = self._fetch_order_states()
        order_rows = self._paginate_entity("customerorder", max_active=MAX_LEADS)

        deals: list[dict] = []
        total_minor = 0
        for row in order_rows:
            order_id = row["id"]
            _resolve_row_currency(row, currency_map, expected_currency)
            stage_id, outcome = _resolve_order_state(row, state_by_id, state_by_href)

            raw_created = row.get("created") if row.get("created") is not None else row.get("moment")
            raw_updated = row.get("updated")
            if raw_created is None or raw_updated is None:
                _fail("ms_invalid_dates")
            created_ts = _parse_ms_timestamp(raw_created, self._zone)
            updated_ts = _parse_ms_timestamp(raw_updated, self._zone)
            if updated_ts < created_ts:
                _fail("ms_invalid_dates")

            closed_ts = None
            if outcome in ("won", "lost"):
                explicit_close = row.get("closed_at", row.get("closeDate"))
                if explicit_close is not None:
                    closed_ts = _parse_ms_timestamp(explicit_close, self._zone)
                    if not created_ts <= closed_ts <= updated_ts:
                        _fail("ms_invalid_dates")
                else:
                    closed_ts = updated_ts

            minor = _minor_units(row.get("sum"))
            total_minor += minor
            if total_minor > MAX_INTEGER:
                _fail("ms_invalid_money")

            deals.append({
                "id": order_id,
                "pipeline_id": PIPELINE_ID,
                "stage_id": stage_id,
                "created_at": created_ts,
                "updated_at": updated_ts,
                "closed_at": closed_ts,
                "budget_minor": minor,
            })

        return {
            "source": SOURCE,
            "complete": True,
            "snapshot_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "account_pin": self._settings["account_pin"],
            "scope": self._scope,
            "currency": expected_currency,
            "timezone": self._settings["source_timezone"],
            "pipelines": [{"id": PIPELINE_ID, "stages": stages}],
            "deals": deals,
        }

    def fetch_spine(self, *, snapshot_at: str | None = None) -> dict:
        """Traverse paymentin, cashin, paymentout, and cashout into a Money Spine v1 dict."""
        self._received = 0
        currency_map = self._fetch_currencies()
        raw_documents: dict[str, list[dict]] = {}
        for entity, _ in PAYMENT_ENTITIES:
            raw_documents[entity] = self._paginate_entity(entity, max_active=MAX_RAW_PAYMENTS)
        effective_snapshot_at = (
            datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            if snapshot_at is None
            else snapshot_at
        )
        return normalize_moysklad_payments(
            raw_documents,
            self._settings,
            currencies=currency_map,
            snapshot_at=effective_snapshot_at,
        )


def _extract_vat_mode(doc: dict) -> str:
    vat_sum = doc.get("vatSum")
    if vat_sum is None:
        return "none"
    vat_minor = _minor_units(vat_sum, code="ms_invalid_money")
    return "incl" if vat_minor > 0 else "none"


def normalize_moysklad_payments(
    raw_documents: dict | list[dict],
    settings: dict,
    *,
    currencies: dict[str, str] | list[dict] | None = None,
    snapshot_at: str | None = None,
) -> dict:
    """Normalize МойСклад incoming payments & outgoing customer refunds into Money Spine v1."""
    normalized_settings = load_moysklad_settings(settings, loopback_http=True)
    zone = _validate_timezone(normalized_settings["source_timezone"])
    expected_currency = normalized_settings["currency"]
    pinned_uuid = (
        normalized_settings["account_pin"].lower()
        if _UUID.fullmatch(normalized_settings["account_pin"])
        else None
    )
    effective_snapshot_at = (
        datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if snapshot_at is None
        else snapshot_at
    )
    snapshot_ts = _iso_to_epoch(effective_snapshot_at)

    currency_map: dict[str, str] | None = None
    if currencies is not None:
        if type(currencies) is dict:
            currency_map = {}
            for key, code_val in currencies.items():
                if type(key) is not str or type(code_val) is not str:
                    _fail("ms_settings_invalid")
                norm_code = code_val.strip().upper()
                resolved = _OKV_CODES.get(norm_code, norm_code)
                k = key.lower() if _UUID.fullmatch(key) else key
                currency_map[k] = resolved
        elif type(currencies) is list:
            currency_map = {}
            for entry in currencies:
                cid, href, resolved = _normalize_currency_entry(entry, pinned_uuid)
                if cid is not None:
                    currency_map[cid] = resolved
                if href is not None:
                    currency_map[href] = resolved
        else:
            _fail("ms_settings_invalid")

    typed_docs: list[tuple[str, str, dict]] = []
    if type(raw_documents) is dict:
        if not set(raw_documents) <= set(_ENTITY_KIND_MAP):
            _fail("ms_invalid_response")
        for entity, kind in PAYMENT_ENTITIES:
            items = raw_documents.get(entity, [])
            if type(items) is not list:
                _fail("ms_invalid_response")
            for doc in items:
                if type(doc) is not dict:
                    _fail("ms_invalid_response")
                typed_docs.append((entity, kind, doc))
    elif type(raw_documents) is list:
        for doc in raw_documents:
            if type(doc) is not dict:
                _fail("ms_invalid_response")
            meta = doc.get("meta")
            entity = doc.get("entity")
            if entity is None and type(meta) is dict:
                entity = meta.get("type")
            if type(entity) is str and entity in _ENTITY_KIND_MAP:
                typed_docs.append((entity, _ENTITY_KIND_MAP[entity], doc))
            elif doc.get("kind") in ("payment", "refund"):
                k = doc["kind"]
                synthetic_entity = "paymentin" if k == "payment" else "paymentout"
                typed_docs.append((synthetic_entity, k, doc))
            else:
                _fail("ms_invalid_response")
    else:
        _fail("ms_invalid_response")

    if len(typed_docs) > MAX_RAW_PAYMENTS:
        _fail("ms_snapshot_too_large")

    seen_doc_ids: set[tuple[str, str]] = set()
    payments: list[dict] = []
    total_minor = 0

    for entity, kind, doc in typed_docs:
        _check_account_id(doc, pinned_uuid)
        doc_id = _guid(doc.get("id"))
        if (entity, doc_id) in seen_doc_ids:
            _fail("ms_duplicate_id")
        seen_doc_ids.add((entity, doc_id))

        if "applicable" in doc and type(doc["applicable"]) is not bool:
            _fail("ms_invalid_response")
        if doc.get("applicable") is False:
            continue
        if doc.get("deleted") not in (None, False):
            continue

        operations = doc.get("operations")
        if operations is None or operations == []:
            continue
        if type(operations) is not list or len(operations) > 10_000:
            _fail("ms_invalid_response")

        order_allocations: list[tuple[str, int]] = []
        seen_orders_in_doc: set[str] = set()
        for op in operations:
            if type(op) is not dict:
                _fail("ms_invalid_response")
            meta = op.get("meta")
            if type(meta) is not dict:
                _fail("ms_invalid_response")
            href = meta.get("href")
            if type(href) is not str:
                _fail("ms_invalid_response")
            match = _CUSTOMERORDER_HREF.search(href)
            if match is None:
                continue
            order_uuid = match.group(1).lower()
            if order_uuid in seen_orders_in_doc:
                _fail("ms_invalid_response")
            seen_orders_in_doc.add(order_uuid)

            if "linkedSum" in op and op["linkedSum"] is not None:
                alloc_minor = _minor_units(op["linkedSum"])
            elif "sum" in op and op["sum"] is not None:
                alloc_minor = _minor_units(op["sum"])
            elif len(operations) == 1 and doc.get("sum") is not None:
                alloc_minor = _minor_units(doc["sum"])
            else:
                _fail("ms_invalid_money")

            if alloc_minor > 0:
                order_allocations.append((order_uuid, alloc_minor))

        if not order_allocations:
            continue

        if currency_map is not None:
            _resolve_row_currency(doc, currency_map, expected_currency)
        elif doc.get("rate") is not None:
            _fail("ms_currency_mismatch")

        raw_moment = doc.get("moment") if doc.get("moment") is not None else doc.get("created")
        if raw_moment is None:
            _fail("ms_invalid_dates")
        paid_at = _parse_ms_timestamp(raw_moment, zone)
        if paid_at > snapshot_ts:
            _fail("ms_invalid_dates")

        vat_mode = _extract_vat_mode(doc)
        for order_uuid, alloc_minor in order_allocations:
            total_minor += alloc_minor
            if total_minor > MAX_INTEGER:
                _fail("ms_invalid_money")
            payments.append({
                "id": f"{entity}:{doc_id}:{order_uuid}",
                "deal": order_uuid,
                "kind": kind,
                "amount": f"{alloc_minor // 100}.{alloc_minor % 100:02d}",
                "vat_mode": vat_mode,
                "paid_at": paid_at,
            })

    return {
        "format": "machine-bridge.money-spine",
        "version": 1,
        "source": SOURCE,
        "scope": normalized_settings["scope"],
        "complete": True,
        "snapshot_at": effective_snapshot_at,
        "currency": expected_currency,
        "payments": payments,
        "transitions": [],
    }


def fetch_moysklad_spine(
    root_or_client: Path | str | MoySkladClient,
    tenant: str | None = None,
    *,
    transport=None,
    loopback_http: bool = False,
    snapshot_at: str | None = None,
) -> dict:
    """Fetch real МойСклад incoming payments and refunds into a Money Spine v1 package."""
    if isinstance(root_or_client, MoySkladClient):
        if tenant is not None:
            _fail("ms_settings_invalid")
        return root_or_client.fetch_spine(snapshot_at=snapshot_at)

    if tenant is None or type(loopback_http) is not bool:
        _fail("ms_settings_invalid")
    _tenant(tenant)
    from .runtime import _existing_private

    failure = None
    result = None
    try:
        private = _existing_private(root_or_client, tenant)
        if (private is None
                or not (private / BINDING_FILE).exists()
                or not (private / CREDENTIALS_FILE).exists()):
            _fail("ms_not_bound")
        plain = loopback_http or (transport is not None)
        settings = load_moysklad_settings(_read_json(private / BINDING_FILE), loopback_http=plain)
        credentials = _credential_document(
            _read_json(private / CREDENTIALS_FILE),
            settings["api_base"],
            loopback_http=plain,
        )
        client = MoySkladClient(
            settings,
            credentials,
            transport=transport,
            loopback_http=loopback_http,
        )
        result = client.fetch_spine(snapshot_at=snapshot_at)
    except BridgeError as error:
        failure = error.code
    if failure is not None:
        _fail(failure)
    return result


def _validated_snapshot(snapshot: dict) -> dict:
    if type(snapshot) is not dict:
        _fail("ms_invalid_snapshot")
    keys = set(snapshot)
    if not (_SNAPSHOT_REQUIRED <= keys <= (_SNAPSHOT_REQUIRED | _SNAPSHOT_OPTIONAL)):
        _fail("ms_invalid_snapshot")
    if snapshot["source"] != SOURCE:
        _fail("ms_invalid_snapshot")
    if snapshot["complete"] is not True:
        _fail("ms_incomplete_snapshot")
    if "account_pin" not in snapshot and "scope" not in snapshot:
        _fail("ms_invalid_snapshot")
    scope = None
    if "account_pin" in snapshot:
        scope = _normalize_account_pin(snapshot["account_pin"], code="ms_invalid_snapshot")
    if "scope" in snapshot:
        norm_scope = _normalize_account_pin(snapshot["scope"], code="ms_invalid_snapshot")
        if scope is not None and norm_scope != scope:
            _fail("ms_invalid_snapshot")
        scope = norm_scope

    if "timezone" not in snapshot and "source_timezone" not in snapshot:
        _fail("ms_invalid_snapshot")
    if ("timezone" in snapshot and "source_timezone" in snapshot
            and snapshot["timezone"] != snapshot["source_timezone"]):
        _fail("ms_invalid_snapshot")
    source_timezone = snapshot.get("timezone", snapshot.get("source_timezone"))
    _validate_timezone(source_timezone)

    snapshot_at = snapshot["snapshot_at"]
    _iso_to_epoch(snapshot_at)
    currency = snapshot["currency"]
    if type(currency) is not str or currency not in CURRENCIES:
        _fail("ms_unsupported_currency")

    pipelines = snapshot["pipelines"]
    deals = snapshot["deals"]
    if type(pipelines) is not list or type(deals) is not list:
        _fail("ms_invalid_snapshot")
    if len(pipelines) > MAX_PIPELINES or len(deals) > MAX_LEADS:
        _fail("ms_snapshot_too_large")
    if not pipelines:
        _fail("ms_invalid_snapshot")

    safe_pipelines: list[str] = []
    safe_stages: list[tuple[str, str, int, str]] = []
    safe_deals: list[tuple[str, str, str, int, int, int | None, int]] = []
    seen_pipelines: set[str] = set()
    stage_outcomes: dict[tuple[str, str], str] = {}
    seen_deals: set[str] = set()

    for pipeline in pipelines:
        if type(pipeline) is not dict or set(pipeline) != {"id", "stages"}:
            _fail("ms_invalid_snapshot")
        pid = pipeline["id"]
        if type(pid) is not str or not _OPAQUE_ID.fullmatch(pid):
            _fail("ms_invalid_snapshot")
        if pid in seen_pipelines:
            _fail("ms_duplicate_id")
        seen_pipelines.add(pid)
        stages = pipeline["stages"]
        if type(stages) is not list or not 1 <= len(stages) <= MAX_STAGES_PER_PIPELINE:
            _fail("ms_invalid_snapshot")
        safe_pipelines.append(pid)
        for stage in stages:
            if type(stage) is not dict or set(stage) != {"id", "sort_order", "outcome"}:
                _fail("ms_invalid_snapshot")
            raw_sid = stage["id"]
            if type(raw_sid) is not str:
                _fail("ms_invalid_snapshot")
            if _UUID.fullmatch(raw_sid):
                sid = raw_sid.lower()
            elif _OPAQUE_ID.fullmatch(raw_sid):
                sid = raw_sid
            else:
                _fail("ms_invalid_snapshot")
            if (pid, sid) in stage_outcomes:
                _fail("ms_duplicate_id")
            order = stage["sort_order"]
            if type(order) is not int or type(order) is bool or not 0 <= order <= 1_000_000_000:
                _fail("ms_invalid_snapshot")
            outcome = stage["outcome"]
            if outcome not in ("open", "won", "lost"):
                _fail("ms_invalid_snapshot")
            stage_outcomes[(pid, sid)] = outcome
            safe_stages.append((pid, sid, order, outcome))

    total_minor = 0
    for deal in deals:
        if (type(deal) is not dict
                or set(deal) != {"id", "pipeline_id", "stage_id", "created_at",
                                 "updated_at", "closed_at", "budget_minor"}):
            _fail("ms_invalid_snapshot")
        did = _guid(deal["id"], code="ms_invalid_snapshot")
        if did in seen_deals:
            _fail("ms_duplicate_id")
        seen_deals.add(did)
        pid = deal["pipeline_id"]
        raw_sid = deal["stage_id"]
        if type(pid) is not str or type(raw_sid) is not str:
            _fail("ms_invalid_snapshot")
        sid = raw_sid.lower() if _UUID.fullmatch(raw_sid) else raw_sid
        outcome = stage_outcomes.get((pid, sid))
        if outcome is None:
            _fail("ms_broken_reference")
        created = deal["created_at"]
        updated = deal["updated_at"]
        closed = deal["closed_at"]
        if (type(created) is not int or type(created) is bool or not MIN_TIMESTAMP <= created < MAX_TIMESTAMP
                or type(updated) is not int or type(updated) is bool or not MIN_TIMESTAMP <= updated < MAX_TIMESTAMP):
            _fail("ms_invalid_dates")
        if updated < created:
            _fail("ms_invalid_dates")
        if closed is not None:
            if type(closed) is not int or type(closed) is bool or not MIN_TIMESTAMP <= closed < MAX_TIMESTAMP:
                _fail("ms_invalid_dates")
            if outcome == "open" or not created <= closed <= updated:
                _fail("ms_invalid_dates")
        minor = deal["budget_minor"]
        if type(minor) is not int or type(minor) is bool or not 0 <= minor <= MAX_INTEGER:
            _fail("ms_invalid_money")
        total_minor += minor
        if total_minor > MAX_INTEGER:
            _fail("ms_invalid_money")
        safe_deals.append((did, pid, sid, created, updated, closed, minor))

    return {
        "source": SOURCE,
        "scope": scope,
        "currency": currency,
        "source_timezone": source_timezone,
        "snapshot_at": snapshot_at,
        "pipelines": safe_pipelines,
        "stages": safe_stages,
        "deals": safe_deals,
    }


def _require_unused(root: Path, tenant: str, private: Path, *, bound: bool = False,
                    allow_same_source_db: bool = False) -> None:
    if any((private / name).exists() or (private / name).is_symlink() for name in _FOREIGN_FILES):
        _fail("ms_tenant_in_use")
    runtime_file = private / "runtime.json"
    if runtime_file.exists() or runtime_file.is_symlink():
        doc = _read_json(runtime_file)
        if doc.get("mode") != SOURCE:
            _fail("ms_tenant_in_use")
    existing_db = analytics_path(root, tenant)
    if existing_db.is_symlink():
        _fail("unsafe_state_path")
    if existing_db.is_file():
        row = None
        db_failed = False
        try:
            with contextlib.closing(
                sqlite3.connect(existing_db.absolute().as_uri() + "?mode=ro", uri=True, timeout=1)
            ) as con:
                con.execute("PRAGMA query_only=ON")
                row = con.execute("SELECT source FROM snapshot_info LIMIT 1").fetchone()
        except sqlite3.Error:
            db_failed = True
        if db_failed:
            _fail("ms_publication_failed")
        if row is None or row[0] != SOURCE:
            _fail("ms_tenant_in_use")
        if not bound and not allow_same_source_db:
            _fail("ms_tenant_in_use")
    if not bound and not allow_same_source_db:
        auth = private / CREDENTIALS_FILE
        if auth.exists() or auth.is_symlink():
            _fail("ms_tenant_in_use")


def _check_publication_target(root: Path, tenant: str, data: dict, *, loopback_http: bool = True) -> None:
    root = Path(root)
    private = root / "private" / tenant
    if private.exists() or private.is_symlink():
        if private.is_symlink() or not private.is_dir():
            _fail("ms_publication_failed")
        binding = private / BINDING_FILE
        has_binding = binding.exists() or binding.is_symlink()
        _require_unused(root, tenant, private, bound=has_binding, allow_same_source_db=True)
        if has_binding:
            cfg = load_moysklad_settings(_read_json(binding), loopback_http=loopback_http)
            if data["scope"] != cfg["scope"]:
                _fail("ms_account_mismatch")
            if data["currency"] != cfg["currency"]:
                _fail("ms_currency_mismatch")
            if data["source_timezone"] != cfg["source_timezone"]:
                _fail("ms_timezone_mismatch")
    else:
        existing_db = analytics_path(root, tenant)
        if existing_db.is_symlink():
            _fail("ms_publication_failed")
        if existing_db.is_file():
            row = None
            db_failed = False
            try:
                with contextlib.closing(
                    sqlite3.connect(existing_db.absolute().as_uri() + "?mode=ro", uri=True, timeout=1)
                ) as con:
                    con.execute("PRAGMA query_only=ON")
                    row = con.execute("SELECT source FROM snapshot_info LIMIT 1").fetchone()
            except sqlite3.Error:
                db_failed = True
            if db_failed:
                _fail("ms_publication_failed")
            if row is not None and row[0] != SOURCE:
                _fail("ms_tenant_in_use")


def publish_snapshot(root: Path, tenant: str, snapshot: dict) -> dict:
    """Validate and atomically publish a complete МойСклад snapshot via core."""
    _tenant(tenant)
    data = _validated_snapshot(snapshot)
    failure = None
    result = None
    try:
        _check_publication_target(root, tenant, data, loopback_http=True)
        result = _publish_validated(root, tenant, data)
    except BridgeError as error:
        failure = error.code if error.code.startswith("ms_") else "ms_publication_failed"
    except (OSError, sqlite3.Error):
        failure = "ms_publication_failed"
    if failure is not None:
        _fail(failure)
    return result


def bind_moysklad(
    root: Path,
    tenant: str,
    settings: dict,
    credentials: dict,
    *,
    update: bool = False,
    loopback_http: bool = False,
) -> dict:
    """Pin one МойСклад account and store private 0600 credentials (`bearer` or UTF-8 `basic`)."""
    if type(update) is not bool or type(loopback_http) is not bool:
        _fail("ms_settings_invalid")
    _tenant(tenant)
    desired = load_moysklad_settings(settings, loopback_http=loopback_http)
    cred_doc = _credential_document(credentials, desired["api_base"], loopback_http=loopback_http)
    from .runtime import _existing_private, _lock

    failure = None
    try:
        _existing_private(root, tenant)
        private = private_directory(root, tenant)
        with _lock(private):
            binding = private / BINDING_FILE
            auth = private / CREDENTIALS_FILE
            has_binding = binding.exists() or binding.is_symlink()
            _require_unused(root, tenant, private, bound=has_binding)
            if has_binding:
                current = load_moysklad_settings(_read_json(binding), loopback_http=loopback_http)
                if (any(current[key] != desired[key] for key in _IDENTITY_FIELDS)
                        or (not update and current != desired)):
                    _fail("ms_binding_mismatch")
            _write_json(auth, cred_doc)
            _write_json(binding, desired)
    except BridgeError as error:
        failure = error.code
    if failure is not None:
        _fail(failure)
    return {
        "ok": True,
        "bound": True,
        "tenant": tenant,
        "scope": desired["scope"],
        "auth_type": cred_doc["auth"]["type"],
    }


def sync_moysklad(
    root: Path,
    tenant: str,
    *,
    transport=None,
    loopback_http: bool = False,
    sync_spine: bool = False,
    _locked: bool = False,
) -> dict:
    """Execute one complete МойСклад remap/1.2 traversal and publish atomically."""
    if type(loopback_http) is not bool or type(sync_spine) is not bool or type(_locked) is not bool:
        _fail("ms_settings_invalid")
    _tenant(tenant)
    from .runtime import _existing_private, _lock

    failure = None
    result = None
    try:
        private = _existing_private(root, tenant)
        if (private is None
                or not (private / BINDING_FILE).exists()
                or not (private / CREDENTIALS_FILE).exists()):
            _fail("ms_not_bound")
        guard = contextlib.nullcontext() if _locked else _lock(private)
        with guard:
            plain = loopback_http or (transport is not None)
            settings = load_moysklad_settings(_read_json(private / BINDING_FILE), loopback_http=plain)
            credentials = _credential_document(
                _read_json(private / CREDENTIALS_FILE),
                settings["api_base"],
                loopback_http=plain,
            )
            client = MoySkladClient(
                settings,
                credentials,
                transport=transport,
                loopback_http=loopback_http,
            )
            snapshot = client.fetch_snapshot()
            result = publish_snapshot(root, tenant, snapshot)
            if sync_spine:
                from .money_spine import ingest_spine

                spine_payload = client.fetch_spine(snapshot_at=snapshot["snapshot_at"])
                spine_res = ingest_spine(root, tenant, spine_payload)
                result = {**result, "spine_payment_count": spine_res["payment_count"]}
    except BridgeError as error:
        failure = error.code
    if failure is not None:
        _fail(failure)
    return result
