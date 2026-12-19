"""Bounded GetCourse Export API & file/webhook adapter.

Supports GetCourse's 2-step Export API (/pl/api/account/deals ->
/pl/api/account/exports/<id>) with POST-body secret keys, a POSIX single-flight
export lock (.getcourse-export.lock), and a durable 2-hour sliding rate budget
(getcourse-budget.json, capped at 90 requests / 2h under GetCourse's hard
100 req / 2h account quota). Also supports offline file_export / Process
webhook batch imports and Money Spine v1.1 extraction of actually paid orders.
"""
from __future__ import annotations

import contextlib
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import stat
import time
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .core import (
    MAX_INTEGER, MAX_LEADS, MAX_PIPELINES, MAX_STAGES_PER_PIPELINE,
    MAX_TIMESTAMP, MIN_TIMESTAMP, _TIMEZONES, _UTC_TIME, _budget_minor,
    _publish_validated, _tenant, analytics_path, foreign_private_files,
    private_directory,
)
from .errors import BridgeError
from .private_files import read_private_json, write_private_json

SOURCE = "getcourse"
BINDING_FILE = "getcourse.json"
CREDENTIALS_FILE = "getcourse-auth.json"
BUDGET_FILE = "getcourse-budget.json"
EXPORT_LOCK_FILE = ".getcourse-export.lock"
MAX_REQUESTS_PER_2H = 90
WINDOW_SECONDS = 7200

TIMEOUT = 20
MAX_BODY = 8 * 1024 * 1024
MAX_TOTAL_BODY = 64 * 1024 * 1024
DEFAULT_CREATED_FROM = "2020-01-01"
DEFAULT_PIPELINE_ID = "orders"
DEFAULT_MAX_POLLS = 30
CURRENCIES = frozenset({"RUB", "USD", "EUR"})
VAT_MODES = frozenset({"none", "incl", "excl"})

DEFAULT_OUTCOMES: dict[str, tuple[str, ...]] = {
    "won": ("Завершен", "payed"),
    "lost": ("Отменен", "Ложный", "cancelled", "false"),
    "open": (
        "Новый", "В работе", "Ожидаем оплаты", "Частично оплачен",
        "Не подтвержден", "Отложен",
        "new", "in_work", "payment_waiting", "part_payed",
        "not_confirmed", "pending",
    ),
}

_STANDARD_STATUS_SLUGS: dict[str, str] = {
    "новый": "new",
    "new": "new",
    "в работе": "in_work",
    "in_work": "in_work",
    "ожидаем оплаты": "payment_waiting",
    "payment_waiting": "payment_waiting",
    "частично оплачен": "part_payed",
    "part_payed": "part_payed",
    "не подтвержден": "not_confirmed",
    "not_confirmed": "not_confirmed",
    "отложен": "pending",
    "pending": "pending",
    "завершен": "payed",
    "payed": "payed",
    "отменен": "cancelled",
    "cancelled": "cancelled",
    "ложный": "false",
    "false": "false",
}

_PRIMARY_HEADER_ROLES: dict[str, str] = {
    "id заказа": "id",
    "id": "id",
    "order_id": "id",
    "deal_id": "id",
    "номер": "number",
    "номер заказа": "number",
    "number": "number",
    "order_number": "number",
    "статус": "status",
    "status": "status",
    "дата создания": "created_at",
    "created_at": "created_at",
    "дата оплаты": "payed_at",
    "payed_at": "payed_at",
    "paid_at": "payed_at",
    "дата завершения": "finished_at",
    "finished_at": "finished_at",
    "дата изменения статуса": "status_changed_at",
    "status_changed_at": "status_changed_at",
    "стоимость, руб.": "cost_money",
    "стоимость, руб": "cost_money",
    "стоимость, rub": "cost_money",
    "стоимость, usd": "cost_money",
    "стоимость, eur": "cost_money",
    "cost_money": "cost_money",
    "оплачено": "payed_money",
    "оплачено, руб.": "payed_money",
    "оплачено, руб": "payed_money",
    "оплачено, rub": "payed_money",
    "оплачено, usd": "payed_money",
    "оплачено, eur": "payed_money",
    "payed_money": "payed_money",
    "валюта": "currency",
    "currency": "currency",
}
_FALLBACK_HEADER_ROLES: dict[str, str] = {
    "статус заказа": "status",
    "дата заказа": "created_at",
    "date_created": "created_at",
    "date_paid": "payed_at",
    "closed_at": "finished_at",
    "дата обновления": "status_changed_at",
    "updated_at": "status_changed_at",
    "стоимость": "cost_money",
    "сумма": "cost_money",
    "cost": "cost_money",
    "price": "cost_money",
    "amount": "cost_money",
    "paid_money": "payed_money",
    "paid": "payed_money",
    "payed": "payed_money",
}
_HEADER_ROLES: dict[str, str] = {**_FALLBACK_HEADER_ROLES, **_PRIMARY_HEADER_ROLES}

_CURRENCY_ALIASES: dict[str, str] = {
    "RUB": "RUB",
    "RUR": "RUB",
    "643": "RUB",
    "810": "RUB",
    "РУБ": "RUB",
    "РУБ.": "RUB",
    "USD": "USD",
    "840": "USD",
    "EUR": "EUR",
    "978": "EUR",
}
_KNOWN_OTHER_CURRENCIES = frozenset({
    "KZT", "BYN", "UAH", "GBP", "CNY", "AED", "TRY", "CHF", "PLN", "CAD", "AUD", "JPY", "GEL", "AMD", "UZS", "KGS",
})

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_IPV4 = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}\Z")
_DATE_ONLY = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})\Z")
_LOCAL_DATETIME = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})[ T]([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]{1,6})?\Z"
)
_ISO_OFFSET_DATETIME = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})[ T]([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.[0-9]{1,6})?(Z|[+-][0-9]{2}:[0-9]{2})\Z"
)
_ASCII_SLUG = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
_OPAQUE_ID = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
_DIGITS = re.compile(r"[0-9]{1,19}\Z")
_EXPORT_ID = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
_COMMA_DECIMAL = re.compile(r"[0-9]+,[0-9]{1,2}\Z")
_DOT_DECIMAL = re.compile(r"[0-9]+(?:\.[0-9]+)?\Z")
_CURRENCY_SUFFIX_RE = re.compile(r"^(.*?)(?:[\s\u00a0\u202f]+)([A-Za-zА-Яа-яЁё.]{2,5})\Z")

_SETTINGS_REQUIRED = frozenset({"version", "account_url", "currency", "source_timezone"})
_SETTINGS_OPTIONAL = frozenset({"created_from", "outcomes", "scope"})
_IDENTITY_FIELDS = ("account_url", "scope", "currency", "source_timezone")
_IMPORT_ALLOWED_KEYS = frozenset({
    "source", "complete", "account_url", "scope", "snapshot_at", "fetched_at",
    "currency", "timezone", "source_timezone", "info", "fields", "items",
    "deals", "pipelines",
})
_SNAPSHOT_CANONICAL_KEYS = frozenset({
    "source", "complete", "snapshot_at", "account_url", "scope",
    "currency", "timezone", "pipelines", "deals",
})
_FOREIGN_FILES = foreign_private_files(SOURCE)


def _fail(code: str):
    raise BridgeError(code)


def _printable_ascii(value, limit: int) -> bool:
    return (type(value) is str and 1 <= len(value) <= limit and value.isascii()
            and all(33 <= ord(ch) <= 126 for ch in value))


def _printable_utf8(value, limit: int) -> bool:
    if type(value) is not str or not 1 <= len(value) <= limit:
        return False
    if value.strip() == "":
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


def _normalize_status_key(value: str) -> str:
    return " ".join(value.strip().split()).casefold().replace("ё", "е")


def _status_stage_id(status_text: str) -> str:
    norm = _normalize_status_key(status_text)
    if norm in _STANDARD_STATUS_SLUGS:
        return _STANDARD_STATUS_SLUGS[norm]
    raw_trimmed = status_text.strip()
    if _ASCII_SLUG.fullmatch(raw_trimmed):
        return "st_" + raw_trimmed.lower()
    digest = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]
    return "custom_" + digest


def _host(value, code: str = "gc_invalid_account_url") -> str:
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


def _account_url(value, *, loopback_http: bool = False, code: str = "gc_invalid_account_url") -> tuple[str, str]:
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
        path = parsed.path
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
    if path not in ("", "/"):
        _fail(code)
    if scheme == "http" and not (loopback_http and host == "127.0.0.1"):
        _fail(code)
    if port is None or (scheme, port) in (("https", 443), ("http", 80)):
        origin = f"{scheme}://{host}"
    else:
        origin = f"{scheme}://{host}:{port}"
    return origin, host


def _validate_created_from(value) -> str:
    if type(value) is not str:
        _fail("gc_settings_invalid")
    match = _DATE_ONLY.fullmatch(value)
    if match is None:
        _fail("gc_settings_invalid")
    year, month, day = (int(part) for part in match.groups())
    if not 2000 <= year <= 2100:
        _fail("gc_settings_invalid")
    bad = False
    try:
        datetime(year, month, day)
    except ValueError:
        bad = True
    if bad:
        _fail("gc_settings_invalid")
    return value


def _validate_timezone(value, code: str = "gc_invalid_timezone") -> ZoneInfo:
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


def _validate_outcomes(value) -> dict[str, list[str]]:
    if type(value) is not dict or set(value) != {"won", "lost", "open"}:
        _fail("gc_settings_invalid")
    normalized: dict[str, list[str]] = {}
    seen_keys: dict[str, str] = {}
    seen_stage_ids: dict[str, str] = {}
    total_statuses = 0
    for outcome in ("won", "lost", "open"):
        items = value[outcome]
        if type(items) not in (list, tuple) or len(items) > MAX_STAGES_PER_PIPELINE:
            _fail("gc_settings_invalid")
        bucket: list[str] = []
        for item in items:
            if not _printable_utf8(item, 64):
                _fail("gc_settings_invalid")
            cleaned = " ".join(item.strip().split())
            norm_key = _normalize_status_key(cleaned)
            if norm_key in seen_keys:
                _fail("gc_settings_invalid")
            seen_keys[norm_key] = outcome
            stage_id = _status_stage_id(cleaned)
            existing_outcome = seen_stage_ids.get(stage_id)
            if existing_outcome is not None and existing_outcome != outcome:
                _fail("gc_settings_invalid")
            seen_stage_ids[stage_id] = outcome
            bucket.append(cleaned)
            total_statuses += 1
        normalized[outcome] = bucket
    if total_statuses == 0 or len(seen_stage_ids) > MAX_STAGES_PER_PIPELINE:
        _fail("gc_settings_invalid")
    return normalized


def load_getcourse_settings(value: dict, *, loopback_http: bool = False) -> dict:
    """Validate and normalize a GetCourse tenant binding configuration (`getcourse.json`)."""
    if type(loopback_http) is not bool:
        _fail("gc_settings_invalid")
    if type(value) is not dict:
        _fail("gc_settings_invalid")
    keys = set(value)
    if not (_SETTINGS_REQUIRED <= keys <= (_SETTINGS_REQUIRED | _SETTINGS_OPTIONAL)):
        _fail("gc_settings_invalid")
    if type(value["version"]) is not int or value["version"] != 1:
        _fail("gc_settings_invalid")
    origin, host = _account_url(value["account_url"], loopback_http=loopback_http)
    if "scope" in value:
        if type(value["scope"]) is not str or value["scope"] != host:
            _fail("gc_settings_invalid")
    currency = value["currency"]
    if type(currency) is not str or currency not in CURRENCIES:
        _fail("gc_unsupported_currency")
    _validate_timezone(value["source_timezone"])
    created_from = _validate_created_from(value.get("created_from", DEFAULT_CREATED_FROM))
    raw_outcomes = value.get("outcomes")
    if raw_outcomes is None:
        raw_outcomes = {k: list(v) for k, v in DEFAULT_OUTCOMES.items()}
    outcomes = _validate_outcomes(raw_outcomes)
    return {
        "version": 1,
        "account_url": origin,
        "scope": host,
        "currency": currency,
        "source_timezone": value["source_timezone"],
        "created_from": created_from,
        "outcomes": outcomes,
    }


def _credential_document(value, account_url: str, *, loopback_http: bool = False) -> dict:
    code = "gc_credentials_invalid"
    if value is None:
        return {"version": 1, "account_url": account_url, "auth": {"type": "file_export"}}
    if type(value) is not dict:
        _fail(code)
    if not ({"version", "auth"} <= set(value) <= {"version", "account_url", "auth"}):
        _fail(code)
    if type(value["version"]) is not int or value["version"] != 1:
        _fail(code)
    auth = value["auth"]
    if type(auth) is not dict:
        _fail(code)
    auth_type = auth.get("type")
    if auth_type == "api_key":
        if set(auth) != {"type", "key"} or not _printable_ascii(auth["key"], 4096):
            _fail(code)
        clean_auth = {"type": "api_key", "key": auth["key"]}
    elif auth_type == "file_export":
        if set(auth) != {"type"}:
            _fail(code)
        clean_auth = {"type": "file_export"}
    else:
        _fail(code)
    if "account_url" in value:
        raw_url = value["account_url"]
        if type(raw_url) is not str:
            _fail(code)
        if raw_url != account_url:
            failure = None
            normalized_url = ""
            try:
                normalized_url, _ = _account_url(raw_url, loopback_http=loopback_http, code=code)
            except BridgeError as error:
                failure = error.code
            if failure is not None:
                _fail(failure)
            if normalized_url != account_url:
                _fail("gc_credentials_mismatch")
    return {"version": 1, "account_url": account_url, "auth": clean_auth}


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
        _fail("gc_invalid_account_url")
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    request = Request(url, data=body, headers=headers, method=method)
    status = 0
    response_headers = {}
    payload = b""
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
            failure = "gc_response_too_large"
    except BridgeError as error:
        failure = error.code
    except Exception:
        failure = "gc_network_error"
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
        failure = "gc_invalid_response"
    if failure is not None:
        _fail(failure)
    return value


@contextlib.contextmanager
def _export_lock(private_dir: Path | None):
    if private_dir is None:
        yield
        return
    lock_path = Path(private_dir) / EXPORT_LOCK_FILE
    descriptor = None
    failure = None
    try:
        descriptor = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            failure = "gc_storage_error"
        else:
            os.fchmod(descriptor, 0o600)
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                failure = "gc_export_busy"
    except OSError:
        failure = "gc_storage_error"
    if failure is not None:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
        _fail(failure)
    try:
        yield
    finally:
        try:
            os.close(descriptor)
        except OSError:
            pass


def _load_budget_calls(private_dir: Path | None, now_ts: int, memory_calls: list[int]) -> list[int]:
    cutoff = now_ts - WINDOW_SECONDS
    if private_dir is None:
        return [ts for ts in memory_calls if cutoff <= ts]
    budget_path = Path(private_dir) / BUDGET_FILE
    if not budget_path.exists() and not budget_path.is_symlink():
        return [ts for ts in memory_calls if cutoff <= ts]
    failure = None
    raw = None
    try:
        raw = read_private_json(budget_path)
    except BridgeError:
        failure = "gc_storage_error"
    if failure is not None:
        _fail(failure)
    if (type(raw) is not dict or set(raw) != {"version", "calls"}
            or type(raw["version"]) is not int or raw["version"] != 1
            or type(raw["calls"]) is not list or len(raw["calls"]) > 10_000):
        _fail("gc_storage_error")
    calls: list[int] = []
    for item in raw["calls"]:
        if type(item) is not int or not 0 <= item <= MAX_INTEGER:
            _fail("gc_storage_error")
        if item >= cutoff:
            calls.append(item)
    return calls


def _save_budget_calls(private_dir: Path | None, calls: list[int]) -> None:
    if private_dir is None:
        return
    failure = None
    try:
        write_private_json(Path(private_dir) / BUDGET_FILE, {"version": 1, "calls": calls})
    except BridgeError:
        failure = "gc_storage_error"
    if failure is not None:
        _fail(failure)


def _canonical_stages(settings: dict) -> tuple[list[dict], dict[str, tuple[str, str]]]:
    """Build deterministic ordered stages and status -> (stage_id, outcome) lookup."""
    outcomes_cfg = settings["outcomes"]
    stages: list[dict] = []
    seen_stage_ids: set[str] = set()
    status_lookup: dict[str, tuple[str, str]] = {}
    sort_order = 10
    for outcome in ("open", "won", "lost"):
        for status_label in outcomes_cfg[outcome]:
            stage_id = _status_stage_id(status_label)
            norm = _normalize_status_key(status_label)
            status_lookup[norm] = (stage_id, outcome)
            if stage_id not in seen_stage_ids:
                seen_stage_ids.add(stage_id)
                stages.append({
                    "id": stage_id,
                    "sort_order": sort_order,
                    "outcome": outcome,
                })
                sort_order += 10
    return stages, status_lookup


def _parse_deal_id(value, code: str = "gc_invalid_response") -> str:
    if type(value) is bool:
        _fail(code)
    if type(value) is int:
        if not 1 <= value <= MAX_INTEGER:
            _fail(code)
        return str(value)
    if type(value) is str:
        cleaned = value.strip()
        if _DIGITS.fullmatch(cleaned):
            number = int(cleaned)
            if not 1 <= number <= MAX_INTEGER:
                _fail(code)
            return str(number)
        if _OPAQUE_ID.fullmatch(cleaned):
            return cleaned
    _fail(code)


def _normalize_currency_token(raw: str) -> str | None:
    token = raw.strip().upper()
    if token in _CURRENCY_ALIASES:
        return _CURRENCY_ALIASES[token]
    if token in _KNOWN_OTHER_CURRENCIES:
        return token
    return None


def _parse_gc_money(value, expected_currency: str, *, allow_empty_zero: bool = False) -> int:
    """Parse GetCourse money formats into exact integer minor units without float."""
    if type(value) is bool or type(value) is float:
        _fail("gc_invalid_money")
    if value is None:
        if allow_empty_zero:
            return 0
        _fail("gc_invalid_money")
    if type(value) is int:
        if not 0 <= value <= MAX_INTEGER // 100:
            _fail("gc_invalid_money")
        return value * 100
    if type(value) is Decimal:
        if not value.is_finite():
            _fail("gc_invalid_money")
        minor = 0
        failure = None
        try:
            minor = _budget_minor(value)
        except BridgeError:
            failure = "gc_invalid_money"
        if failure is not None:
            _fail(failure)
        return minor
    if type(value) is not str:
        _fail("gc_invalid_money")
    trimmed = value.strip()
    if trimmed == "":
        if allow_empty_zero:
            return 0
        _fail("gc_invalid_money")
    if len(trimmed) > 64:
        _fail("gc_invalid_money")
    suffix_match = _CURRENCY_SUFFIX_RE.match(trimmed)
    if suffix_match is not None:
        prefix_part, suffix_part = suffix_match.groups()
        resolved = _normalize_currency_token(suffix_part)
        if resolved is None:
            _fail("gc_invalid_money")
        if resolved != expected_currency:
            _fail("gc_currency_mismatch")
        trimmed = prefix_part.strip()
    cleaned = trimmed.replace(" ", "").replace("\u00a0", "").replace("\u202f", "")
    if "," in cleaned:
        if "." in cleaned or not _COMMA_DECIMAL.fullmatch(cleaned):
            _fail("gc_invalid_money")
        cleaned = cleaned.replace(",", ".")
    if not _DOT_DECIMAL.fullmatch(cleaned):
        _fail("gc_invalid_money")
    minor = 0
    failure = None
    try:
        minor = _budget_minor(cleaned)
    except BridgeError:
        failure = "gc_invalid_money"
    if failure is not None:
        _fail(failure)
    return minor


def _parse_gc_timestamp(value, zone: ZoneInfo, *, optional: bool = False) -> tuple[int | None, bool]:
    """Return `(unix_ts, is_date_only)` in UTC from a GetCourse timestamp string."""
    if value is None:
        if optional:
            return None, False
        _fail("gc_invalid_dates")
    if type(value) is not str:
        _fail("gc_invalid_dates")
    cleaned = value.strip()
    if cleaned in ("", "-", "0000-00-00", "0000-00-00 00:00:00"):
        if optional:
            return None, False
        _fail("gc_invalid_dates")

    date_only_match = _DATE_ONLY.fullmatch(cleaned)
    if date_only_match is not None:
        year, month, day = (int(part) for part in date_only_match.groups())
        ts = _local_parts_to_utc(year, month, day, 0, 0, 0, zone)
        return ts, True

    local_match = _LOCAL_DATETIME.fullmatch(cleaned)
    if local_match is not None:
        year, month, day, hour, minute, second = (int(part) for part in local_match.groups())
        ts = _local_parts_to_utc(year, month, day, hour, minute, second, zone)
        return ts, False

    offset_match = _ISO_OFFSET_DATETIME.fullmatch(cleaned)
    if offset_match is not None:
        year, month, day, hour, minute, second, offset = offset_match.groups()
        failure = None
        epoch = 0
        try:
            if offset != "Z" and (int(offset[1:3]) > 23 or int(offset[4:6]) > 59):
                raise ValueError
            naive = datetime(int(year), int(month), int(day), int(hour), int(minute), int(second))
            shift = 0 if offset == "Z" else (1 if offset[0] == "+" else -1) * (
                int(offset[1:3]) * 60 + int(offset[4:6])
            )
            epoch = int(naive.replace(tzinfo=timezone(timedelta(minutes=shift))).timestamp())
        except (ValueError, OverflowError, OSError):
            failure = "gc_invalid_dates"
        if failure is not None or not MIN_TIMESTAMP <= epoch < MAX_TIMESTAMP:
            _fail("gc_invalid_dates")
        return epoch, False

    _fail("gc_invalid_dates")


def _local_parts_to_utc(year: int, month: int, day: int, hour: int, minute: int,
                        second: int, zone: ZoneInfo) -> int:
    failure = None
    possible: set[int] = set()
    try:
        naive = datetime(year, month, day, hour, minute, second)
        for fold in (0, 1):
            utc = naive.replace(tzinfo=zone, fold=fold).astimezone(timezone.utc)
            if utc.astimezone(zone).replace(tzinfo=None) == naive:
                possible.add(int(utc.timestamp()))
    except (ValueError, OverflowError, OSError):
        failure = "gc_invalid_dates"
    if failure is not None or len(possible) != 1:
        _fail("gc_invalid_dates")
    epoch = possible.pop()
    if not MIN_TIMESTAMP <= epoch < MAX_TIMESTAMP:
        _fail("gc_invalid_dates")
    return epoch


def _iso_to_epoch(value, code: str = "gc_invalid_dates") -> int:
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


def _extract_raw_rows(raw_export) -> list[dict[str, object]]:
    """Extract ONLY allowlisted technical fields from tabular or dict GetCourse payloads.

    All PII columns (Email, Phone, Name, Surname, User, Comment, Order items,
    UTM tags, Manager, custom fields) are dropped here in private memory.
    """
    if type(raw_export) is not dict:
        _fail("gc_invalid_response")

    container = raw_export
    if "info" in raw_export and type(raw_export["info"]) is dict:
        container = raw_export["info"]

    if "fields" in container:
        fields = container.get("fields")
        items = container.get("items")
        if (type(fields) is not list or not 1 <= len(fields) <= 512
                or not all(type(col) is str for col in fields)
                or type(items) is not list):
            _fail("gc_invalid_response")
        if len(items) > MAX_LEADS:
            _fail("gc_snapshot_too_large")
        role_indices: dict[str, int] = {}
        fallback_indices: dict[str, int] = {}
        for idx, col in enumerate(fields):
            norm_col = _normalize_status_key(col)
            primary_role = _PRIMARY_HEADER_ROLES.get(norm_col)
            if primary_role is not None:
                if primary_role in role_indices:
                    _fail("gc_invalid_response")
                role_indices[primary_role] = idx
            else:
                fb_role = _FALLBACK_HEADER_ROLES.get(norm_col)
                if fb_role is not None:
                    if fb_role in fallback_indices:
                        fallback_indices[fb_role] = -1
                    else:
                        fallback_indices[fb_role] = idx
        for fb_role, fb_idx in fallback_indices.items():
            if fb_role not in role_indices:
                if fb_idx < 0:
                    _fail("gc_invalid_response")
                role_indices[fb_role] = fb_idx
        if not {"id", "status", "created_at", "cost_money"} <= set(role_indices):
            _fail("gc_invalid_response")
        extracted: list[dict[str, object]] = []
        width = len(fields)
        for row in items:
            if type(row) is not list or len(row) != width:
                _fail("gc_invalid_response")
            extracted.append({role: row[idx] for role, idx in role_indices.items()})
        return extracted

    raw_rows = None
    if "deals" in container and "items" not in container:
        raw_rows = container.get("deals")
    elif "items" in container:
        raw_rows = container.get("items")
    if type(raw_rows) is not list:
        _fail("gc_invalid_response")
    if len(raw_rows) > MAX_LEADS:
        _fail("gc_snapshot_too_large")
    extracted = []
    for row in raw_rows:
        if type(row) is not dict:
            _fail("gc_invalid_response")
        mapped: dict[str, object] = {}
        for raw_key, raw_val in row.items():
            if type(raw_key) is not str:
                _fail("gc_invalid_response")
            role = _HEADER_ROLES.get(_normalize_status_key(raw_key))
            if role is not None:
                if role in mapped:
                    _fail("gc_invalid_response")
                mapped[role] = raw_val
        if not {"id", "status", "created_at", "cost_money"} <= set(mapped):
            _fail("gc_invalid_response")
        extracted.append(mapped)
    return extracted


def _normalize_export_rows(raw_export, settings: dict, *, snapshot_at: str) -> tuple[dict, list[dict]]:
    """Transform technical GetCourse rows into canonical snapshot + payment records."""
    _iso_to_epoch(snapshot_at)
    zone = _validate_timezone(settings["source_timezone"])
    expected_currency = settings["currency"]
    stages, status_lookup = _canonical_stages(settings)
    rows = _extract_raw_rows(raw_export)

    deals: list[dict] = []
    paid_orders: list[dict] = []
    seen_ids: set[str] = set()
    total_minor = 0

    for item in rows:
        deal_id = _parse_deal_id(item["id"])
        if deal_id in seen_ids:
            _fail("gc_duplicate_id")
        seen_ids.add(deal_id)

        raw_currency = item.get("currency")
        if raw_currency is not None and not (type(raw_currency) is str and raw_currency.strip() == ""):
            if type(raw_currency) is not str:
                _fail("gc_currency_mismatch")
            resolved_cur = _normalize_currency_token(raw_currency)
            if resolved_cur != expected_currency:
                _fail("gc_currency_mismatch")

        raw_status = item["status"]
        if type(raw_status) is not str or raw_status.strip() == "":
            _fail("gc_invalid_response")
        mapped_stage = status_lookup.get(_normalize_status_key(raw_status))
        if mapped_stage is None:
            _fail("gc_outcome_unmapped")
        stage_id, outcome = mapped_stage

        created_ts, _ = _parse_gc_timestamp(item["created_at"], zone, optional=False)
        payed_ts, payed_date_only = _parse_gc_timestamp(item.get("payed_at"), zone, optional=True)
        finished_ts, finished_date_only = _parse_gc_timestamp(item.get("finished_at"), zone, optional=True)
        changed_ts, changed_date_only = _parse_gc_timestamp(item.get("status_changed_at"), zone, optional=True)

        if payed_ts is not None and payed_ts < created_ts:
            if (payed_date_only
                    and datetime.fromtimestamp(payed_ts, zone).date()
                    == datetime.fromtimestamp(created_ts, zone).date()):
                payed_ts = created_ts
            else:
                _fail("gc_invalid_dates")

        if finished_ts is not None and finished_ts < created_ts:
            if (finished_date_only
                    and datetime.fromtimestamp(finished_ts, zone).date()
                    == datetime.fromtimestamp(created_ts, zone).date()):
                finished_ts = created_ts
            else:
                _fail("gc_invalid_dates")

        if changed_ts is not None and changed_ts < created_ts:
            if (changed_date_only
                    and datetime.fromtimestamp(changed_ts, zone).date()
                    == datetime.fromtimestamp(created_ts, zone).date()):
                changed_ts = created_ts
            else:
                _fail("gc_invalid_dates")

        updated_ts = max(
            created_ts,
            payed_ts if payed_ts is not None else created_ts,
            finished_ts if finished_ts is not None else created_ts,
            changed_ts if changed_ts is not None else created_ts,
        )

        closed_ts = None
        if outcome in ("won", "lost"):
            candidate = finished_ts
            if candidate is None and outcome == "won":
                candidate = payed_ts
            if candidate is None:
                candidate = changed_ts
            if candidate is not None:
                if not created_ts <= candidate <= updated_ts:
                    _fail("gc_invalid_dates")
                closed_ts = candidate

        budget_minor = _parse_gc_money(item["cost_money"], expected_currency, allow_empty_zero=False)
        total_minor += budget_minor
        if total_minor > MAX_INTEGER:
            _fail("gc_invalid_money")

        deals.append({
            "id": deal_id,
            "pipeline_id": DEFAULT_PIPELINE_ID,
            "stage_id": stage_id,
            "created_at": created_ts,
            "updated_at": updated_ts,
            "closed_at": closed_ts,
            "budget_minor": budget_minor,
        })

        if "payed_money" in item:
            payed_minor = _parse_gc_money(item["payed_money"], expected_currency, allow_empty_zero=True)
            if payed_minor > 0:
                effective_paid_at = payed_ts if payed_ts is not None else (
                    finished_ts if finished_ts is not None else created_ts
                )
                paid_orders.append({
                    "id": f"gc_pay_{deal_id}",
                    "deal": deal_id,
                    "kind": "payment",
                    "amount": f"{payed_minor // 100}.{payed_minor % 100:02d}",
                    "vat_mode": "none",
                    "paid_at": effective_paid_at,
                })

    deals.sort(key=lambda d: (0, int(d["id"])) if d["id"].isdigit() else (1, d["id"]))
    snapshot = {
        "source": SOURCE,
        "complete": True,
        "snapshot_at": snapshot_at,
        "account_url": settings["account_url"],
        "scope": settings["scope"],
        "currency": expected_currency,
        "timezone": settings["source_timezone"],
        "pipelines": [{"id": DEFAULT_PIPELINE_ID, "stages": stages}],
        "deals": deals,
    }
    return snapshot, paid_orders


def extract_getcourse_spine(raw_export: dict, settings: dict, *, snapshot_at: str,
                            vat_mode: str = "none") -> dict:
    """Convert paid GetCourse export orders into a Money Spine v1 package."""
    if type(vat_mode) is not str or vat_mode not in VAT_MODES:
        _fail("gc_settings_invalid")
    normalized_settings = load_getcourse_settings(settings, loopback_http=True)
    snapshot_ts = _iso_to_epoch(snapshot_at)
    _, paid_orders = _normalize_export_rows(raw_export, normalized_settings, snapshot_at=snapshot_at)
    payments: list[dict] = []
    total_minor = 0
    for record in paid_orders:
        if record["paid_at"] > snapshot_ts:
            _fail("gc_invalid_dates")
        minor = _budget_minor(record["amount"])
        total_minor += minor
        if total_minor > MAX_INTEGER:
            _fail("gc_invalid_money")
        payments.append({**record, "vat_mode": vat_mode})
    return {
        "format": "machine-bridge.money-spine",
        "version": 1,
        "source": SOURCE,
        "scope": normalized_settings["scope"],
        "complete": True,
        "snapshot_at": snapshot_at,
        "currency": normalized_settings["currency"],
        "payments": payments,
        "transitions": [],
    }


def _map_gc_api_error(doc: dict) -> str:
    error_code = doc.get("error_code")
    if type(error_code) is str and error_code.isdigit():
        error_code = int(error_code)
    if error_code in (901, 902, 401, 403):
        return "gc_authorization_failed"
    if error_code in (903, 904, 429):
        return "gc_rate_budget_exhausted"
    if error_code in (905, 907, 908):
        return "gc_export_busy"
    return "gc_api_error"


def _is_export_pending(doc: dict) -> bool:
    if doc.get("success") is False:
        error_code = doc.get("error_code")
        if type(error_code) is str and error_code.isdigit():
            error_code = int(error_code)
        return error_code == 909
    if doc.get("success") is True:
        info = doc.get("info")
        if info in (None, {}, []):
            return True
        if type(info) is dict and "fields" not in info and "items" not in info and "deals" not in info:
            status = info.get("status", doc.get("status"))
            if status in (None, "pending", "building", "processing", "waiting"):
                return True
    return False


class GetCourseClient:
    """Bounded 2-step GetCourse Export API client with single-flight lock & 2h budget."""

    def __init__(
        self,
        settings: dict,
        credentials: dict,
        *,
        private_dir: Path | None = None,
        transport=None,
        loopback_http: bool = False,
        poll_interval: float = 1.0,
        max_polls: int = DEFAULT_MAX_POLLS,
        clock=None,
        sleep=None,
    ):
        if type(loopback_http) is not bool:
            _fail("gc_settings_invalid")
        if (type(poll_interval) not in (int, float) or type(poll_interval) is bool
                or not math.isfinite(poll_interval) or poll_interval < 0 or poll_interval > 300):
            _fail("gc_settings_invalid")
        if type(max_polls) is not int or type(max_polls) is bool or not 1 <= max_polls <= MAX_REQUESTS_PER_2H:
            _fail("gc_settings_invalid")
        plain = loopback_http or (transport is not None)
        normalized = load_getcourse_settings(settings, loopback_http=plain)
        cred_doc = _credential_document(credentials, normalized["account_url"], loopback_http=plain)
        if cred_doc["auth"]["type"] == "file_export":
            _fail("gc_file_import_required")
        self._settings = normalized
        self._origin = normalized["account_url"]
        self._scope = normalized["scope"]
        self._api_key = cred_doc["auth"]["key"]
        self._private_dir = None if private_dir is None else Path(private_dir)
        self._transport = transport or _stdlib_transport
        self._poll_interval = float(poll_interval)
        self._max_polls = max_polls
        self._clock = clock
        self._sleep = sleep
        self._received = 0
        self._memory_calls: list[int] = []

    def __repr__(self) -> str:
        return f"<GetCourseClient scope={self._scope!r}>"

    def _now_ts(self) -> int:
        fn = self._clock or time.time
        raw = fn()
        if type(raw) not in (int, float) or not math.isfinite(raw) or raw < 0:
            _fail("gc_storage_error")
        return int(raw)

    def _pause(self) -> None:
        if self._poll_interval > 0:
            fn = self._sleep or time.sleep
            fn(self._poll_interval)

    def _post_form(self, path: str, form_params: dict[str, str], *, min_remaining_budget: int = 1) -> dict:
        now_ts = self._now_ts()
        calls = _load_budget_calls(self._private_dir, now_ts, self._memory_calls)
        if len(calls) + min_remaining_budget > MAX_REQUESTS_PER_2H:
            _fail("gc_rate_budget_exhausted")
        calls.append(now_ts)
        self._memory_calls = list(calls)
        _save_budget_calls(self._private_dir, calls)

        encoded_body = urlencode(form_params).encode("ascii")
        status, _, payload = _request(
            self._transport,
            "POST",
            self._origin + path,
            {
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            },
            encoded_body,
        )
        if 300 <= status <= 399:
            _fail("gc_redirect_rejected")
        if status in (401, 403):
            _fail("gc_authorization_failed")
        if status == 429:
            _fail("gc_rate_budget_exhausted")
        if 500 <= status <= 599:
            _fail("gc_temporarily_unavailable")
        if status != 200:
            _fail("gc_http_error")
        self._received += len(payload)
        if self._received > MAX_TOTAL_BODY:
            _fail("gc_snapshot_too_large")
        return _parse_json(payload)

    def _fetch_export_and_normalize(self) -> tuple[dict, list[dict]]:
        self._received = 0
        with _export_lock(self._private_dir):
            start_doc = self._post_form(
                "/pl/api/account/deals",
                {
                    "key": self._api_key,
                    "created_at[from]": self._settings["created_from"],
                },
                min_remaining_budget=2,
            )
            if start_doc.get("success") is not True:
                _fail(_map_gc_api_error(start_doc))
            info = start_doc.get("info")
            if type(info) is not dict:
                _fail("gc_invalid_response")
            raw_export_id = info.get("export_id")
            if type(raw_export_id) is bool:
                _fail("gc_invalid_response")
            if type(raw_export_id) is int:
                if raw_export_id < 1 or raw_export_id > MAX_INTEGER:
                    _fail("gc_invalid_response")
                export_id = str(raw_export_id)
            elif type(raw_export_id) is str and _EXPORT_ID.fullmatch(raw_export_id):
                export_id = raw_export_id
            else:
                _fail("gc_invalid_response")

            export_doc = None
            for attempt in range(self._max_polls):
                if attempt > 0:
                    self._pause()
                doc = self._post_form(
                    f"/pl/api/account/exports/{export_id}",
                    {"key": self._api_key},
                    min_remaining_budget=1,
                )
                if _is_export_pending(doc):
                    continue
                if doc.get("success") is not True:
                    _fail(_map_gc_api_error(doc))
                export_doc = doc
                break

            if export_doc is None:
                _fail("gc_export_timeout")

        snapshot_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return _normalize_export_rows(export_doc, self._settings, snapshot_at=snapshot_at)

    def fetch_snapshot(self) -> dict:
        """Execute 2-step export and return a PII-free canonical GetCourse snapshot."""
        snapshot, _ = self._fetch_export_and_normalize()
        return snapshot


def _validated_snapshot(snapshot: dict) -> dict:
    if type(snapshot) is not dict or set(snapshot) != _SNAPSHOT_CANONICAL_KEYS:
        _fail("gc_invalid_snapshot")
    if snapshot["source"] != SOURCE:
        _fail("gc_invalid_snapshot")
    if snapshot["complete"] is not True:
        _fail("gc_incomplete_snapshot")
    _, host = _account_url(snapshot["account_url"], loopback_http=True, code="gc_invalid_snapshot")
    if type(snapshot["scope"]) is not str or snapshot["scope"] != host:
        _fail("gc_invalid_snapshot")
    snapshot_at = snapshot["snapshot_at"]
    _iso_to_epoch(snapshot_at)
    currency = snapshot["currency"]
    if type(currency) is not str or currency not in CURRENCIES:
        _fail("gc_unsupported_currency")
    source_timezone = snapshot["timezone"]
    _validate_timezone(source_timezone)

    pipelines = snapshot["pipelines"]
    deals = snapshot["deals"]
    if type(pipelines) is not list or type(deals) is not list:
        _fail("gc_invalid_snapshot")
    if not 1 <= len(pipelines) <= MAX_PIPELINES or len(deals) > MAX_LEADS:
        _fail("gc_snapshot_too_large" if len(pipelines) > MAX_PIPELINES or len(deals) > MAX_LEADS else "gc_invalid_snapshot")

    safe_pipelines: list[str] = []
    safe_stages: list[tuple[str, str, int, str]] = []
    safe_deals: list[tuple[str, str, str, int, int, int | None, int]] = []
    seen_pipelines: set[str] = set()
    stage_outcomes: dict[tuple[str, str], str] = {}
    seen_deals: set[str] = set()

    for pipeline in pipelines:
        if type(pipeline) is not dict or set(pipeline) != {"id", "stages"}:
            _fail("gc_invalid_snapshot")
        pid = pipeline["id"]
        if type(pid) is not str or not _OPAQUE_ID.fullmatch(pid):
            _fail("gc_invalid_snapshot")
        if pid in seen_pipelines:
            _fail("gc_duplicate_id")
        seen_pipelines.add(pid)
        stages = pipeline["stages"]
        if type(stages) is not list or not 1 <= len(stages) <= MAX_STAGES_PER_PIPELINE:
            _fail("gc_invalid_snapshot")
        safe_pipelines.append(pid)
        for stage in stages:
            if type(stage) is not dict or set(stage) != {"id", "sort_order", "outcome"}:
                _fail("gc_invalid_snapshot")
            sid = stage["id"]
            if type(sid) is not str or not _OPAQUE_ID.fullmatch(sid):
                _fail("gc_invalid_snapshot")
            if (pid, sid) in stage_outcomes:
                _fail("gc_duplicate_id")
            order = stage["sort_order"]
            if type(order) is not int or type(order) is bool or not 0 <= order <= 1_000_000_000:
                _fail("gc_invalid_snapshot")
            outcome = stage["outcome"]
            if outcome not in ("open", "won", "lost"):
                _fail("gc_invalid_snapshot")
            stage_outcomes[(pid, sid)] = outcome
            safe_stages.append((pid, sid, order, outcome))

    total_minor = 0
    for deal in deals:
        if (type(deal) is not dict
                or set(deal) != {"id", "pipeline_id", "stage_id", "created_at",
                                 "updated_at", "closed_at", "budget_minor"}):
            _fail("gc_invalid_snapshot")
        did = _parse_deal_id(deal["id"], code="gc_invalid_snapshot")
        if did in seen_deals:
            _fail("gc_duplicate_id")
        seen_deals.add(did)
        pid = deal["pipeline_id"]
        sid = deal["stage_id"]
        if type(pid) is not str or type(sid) is not str:
            _fail("gc_invalid_snapshot")
        outcome = stage_outcomes.get((pid, sid))
        if outcome is None:
            _fail("gc_broken_reference")
        created = deal["created_at"]
        updated = deal["updated_at"]
        closed = deal["closed_at"]
        if (type(created) is not int or type(created) is bool or not MIN_TIMESTAMP <= created < MAX_TIMESTAMP
                or type(updated) is not int or type(updated) is bool or not MIN_TIMESTAMP <= updated < MAX_TIMESTAMP):
            _fail("gc_invalid_dates")
        if closed is not None:
            if type(closed) is not int or type(closed) is bool or not MIN_TIMESTAMP <= closed < MAX_TIMESTAMP:
                _fail("gc_invalid_dates")
            if outcome == "open" or not created <= closed <= updated:
                _fail("gc_invalid_dates")
        if updated < created:
            _fail("gc_invalid_dates")
        minor = deal["budget_minor"]
        if type(minor) is not int or type(minor) is bool or not 0 <= minor <= MAX_INTEGER:
            _fail("gc_invalid_money")
        total_minor += minor
        if total_minor > MAX_INTEGER:
            _fail("gc_invalid_money")
        safe_deals.append((did, pid, sid, created, updated, closed, minor))

    return {
        "source": SOURCE,
        "scope": host,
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
        _fail("gc_tenant_in_use")
    runtime_file = private / "runtime.json"
    if runtime_file.exists() or runtime_file.is_symlink():
        doc = _read_json(runtime_file)
        if doc.get("mode") != SOURCE:
            _fail("gc_tenant_in_use")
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
            _fail("gc_publication_failed")
        if row is None or row[0] != SOURCE:
            _fail("gc_tenant_in_use")
        if not bound and not allow_same_source_db:
            _fail("gc_tenant_in_use")
    if not bound and not allow_same_source_db:
        auth = private / CREDENTIALS_FILE
        budget = private / BUDGET_FILE
        if auth.exists() or auth.is_symlink() or budget.exists() or budget.is_symlink():
            _fail("gc_tenant_in_use")


def _check_publication_target(root: Path, tenant: str, data: dict, *, loopback_http: bool = True) -> None:
    root = Path(root)
    private = root / "private" / tenant
    has_binding = False
    if private.exists() or private.is_symlink():
        if private.is_symlink() or not private.is_dir():
            _fail("gc_publication_failed")
        binding = private / BINDING_FILE
        has_binding = binding.exists() or binding.is_symlink()
        _require_unused(root, tenant, private, bound=has_binding, allow_same_source_db=True)
        if has_binding:
            cfg = load_getcourse_settings(_read_json(binding), loopback_http=loopback_http)
            if data["scope"] != cfg["scope"]:
                _fail("gc_binding_mismatch")
            if data["currency"] != cfg["currency"]:
                _fail("gc_currency_mismatch")
            if data["source_timezone"] != cfg["source_timezone"]:
                _fail("gc_timezone_mismatch")
    else:
        existing_db = analytics_path(root, tenant)
        if existing_db.is_symlink():
            _fail("gc_publication_failed")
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
                _fail("gc_publication_failed")
            if row is not None and row[0] != SOURCE:
                _fail("gc_tenant_in_use")


def publish_snapshot(root: Path, tenant: str, snapshot: dict) -> dict:
    """Validate and atomically publish a canonical GetCourse snapshot via core."""
    _tenant(tenant)
    data = _validated_snapshot(snapshot)
    failure = None
    result = None
    try:
        _check_publication_target(root, tenant, data, loopback_http=True)
        result = _publish_validated(root, tenant, data)
    except BridgeError as error:
        failure = error.code if error.code.startswith("gc_") else "gc_publication_failed"
    except (OSError, sqlite3.Error):
        failure = "gc_publication_failed"
    if failure is not None:
        _fail(failure)
    return result


def bind_getcourse(
    root: Path,
    tenant: str,
    settings: dict,
    credentials: dict | None = None,
    *,
    update: bool = False,
    loopback_http: bool = False,
) -> dict:
    """Pin one GetCourse account and store private 0600 credentials (`api_key` or `file_export`)."""
    if type(update) is not bool or type(loopback_http) is not bool:
        _fail("gc_settings_invalid")
    _tenant(tenant)
    desired = load_getcourse_settings(settings, loopback_http=loopback_http)
    cred_doc = _credential_document(credentials, desired["account_url"], loopback_http=loopback_http)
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
                current = load_getcourse_settings(_read_json(binding), loopback_http=loopback_http)
                if (any(current[key] != desired[key] for key in _IDENTITY_FIELDS)
                        or (not update and current != desired)):
                    _fail("gc_binding_mismatch")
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


def _publish_spine_records(root: Path, tenant: str, settings: dict, snapshot_at: str,
                           paid_orders: list[dict]) -> dict:
    from .money_spine import ingest_spine

    snapshot_ts = _iso_to_epoch(snapshot_at)
    payments: list[dict] = []
    for record in paid_orders:
        if record["paid_at"] <= snapshot_ts:
            payments.append(record)
        else:
            _fail("gc_invalid_dates")
    spine_payload = {
        "format": "machine-bridge.money-spine",
        "version": 1,
        "source": SOURCE,
        "scope": settings["scope"],
        "complete": True,
        "snapshot_at": snapshot_at,
        "currency": settings["currency"],
        "payments": payments,
        "transitions": [],
    }
    return ingest_spine(root, tenant, spine_payload)


def sync_getcourse(
    root: Path,
    tenant: str,
    *,
    transport=None,
    loopback_http: bool = False,
    poll_interval: float = 1.0,
    max_polls: int = DEFAULT_MAX_POLLS,
    sync_spine: bool = False,
    _locked: bool = False,
) -> dict:
    """Execute one complete 2-step GetCourse export and publish atomically."""
    if type(loopback_http) is not bool or type(sync_spine) is not bool or type(_locked) is not bool:
        _fail("gc_settings_invalid")
    _tenant(tenant)
    from .runtime import _existing_private, _lock

    failure = None
    result = None
    try:
        private = _existing_private(root, tenant)
        if (private is None
                or not (private / BINDING_FILE).exists()
                or not (private / CREDENTIALS_FILE).exists()):
            _fail("gc_not_bound")
        guard = contextlib.nullcontext() if _locked else _lock(private)
        with guard:
            plain = loopback_http or (transport is not None)
            settings = load_getcourse_settings(_read_json(private / BINDING_FILE), loopback_http=plain)
            credentials = _credential_document(
                _read_json(private / CREDENTIALS_FILE),
                settings["account_url"],
                loopback_http=plain,
            )
            if credentials["auth"]["type"] == "file_export":
                _fail("gc_file_import_required")
            client = GetCourseClient(
                settings,
                credentials,
                private_dir=private,
                transport=transport,
                loopback_http=loopback_http,
                poll_interval=poll_interval,
                max_polls=max_polls,
            )
            snapshot, paid_orders = client._fetch_export_and_normalize()
            data = _validated_snapshot(snapshot)
            _check_publication_target(root, tenant, data, loopback_http=plain)
            result = _publish_validated(root, tenant, data)
            if sync_spine:
                spine_res = _publish_spine_records(
                    root, tenant, settings, snapshot["snapshot_at"], paid_orders
                )
                result = {**result, "spine_payment_count": spine_res["payment_count"]}
    except BridgeError as error:
        failure = error.code
    if failure is not None:
        _fail(failure)
    return result


def import_getcourse_snapshot(
    root: Path,
    tenant: str,
    payload: dict,
    *,
    loopback_http: bool = False,
    sync_spine: bool = False,
    _locked: bool = False,
) -> dict:
    """Validate and publish a GetCourse file_export or Process webhook batch JSON."""
    if type(loopback_http) is not bool or type(sync_spine) is not bool or type(_locked) is not bool:
        _fail("gc_settings_invalid")
    _tenant(tenant)
    from .runtime import _existing_private, _lock

    failure = None
    result = None
    try:
        private = _existing_private(root, tenant)
        if (private is None
                or not (private / BINDING_FILE).exists()
                or not (private / CREDENTIALS_FILE).exists()):
            _fail("gc_not_bound")
        guard = contextlib.nullcontext() if _locked else _lock(private)
        with guard:
            settings = load_getcourse_settings(_read_json(private / BINDING_FILE), loopback_http=loopback_http)
            _credential_document(
                _read_json(private / CREDENTIALS_FILE),
                settings["account_url"],
                loopback_http=loopback_http,
            )
            if type(payload) is not dict or not set(payload) <= _IMPORT_ALLOWED_KEYS:
                _fail("gc_snapshot_invalid")
            if payload.get("source") != SOURCE or payload.get("complete") is not True:
                _fail("gc_snapshot_invalid")
            if "account_url" not in payload and "scope" not in payload:
                _fail("gc_snapshot_invalid")
            if "account_url" in payload:
                if type(payload["account_url"]) is not str:
                    _fail("gc_snapshot_invalid")
                norm_url, norm_host = _account_url(
                    payload["account_url"], loopback_http=loopback_http, code="gc_snapshot_invalid"
                )
                if norm_url != settings["account_url"] or norm_host != settings["scope"]:
                    _fail("gc_binding_mismatch")
            if "scope" in payload:
                if type(payload["scope"]) is not str:
                    _fail("gc_snapshot_invalid")
                if payload["scope"] != settings["scope"]:
                    _fail("gc_binding_mismatch")
            if "currency" in payload and payload["currency"] != settings["currency"]:
                _fail("gc_currency_mismatch")
            for tz_key in ("timezone", "source_timezone"):
                if tz_key in payload and payload[tz_key] != settings["source_timezone"]:
                    _fail("gc_timezone_mismatch")

            fetched_at = payload.get("fetched_at")
            snapshot_at = payload.get("snapshot_at")
            if fetched_at is not None and snapshot_at is not None and fetched_at != snapshot_at:
                _fail("gc_snapshot_invalid")
            timestamp = snapshot_at if snapshot_at is not None else fetched_at
            if type(timestamp) is not str:
                _fail("gc_snapshot_invalid")
            _iso_to_epoch(timestamp)

            if "pipelines" in payload and "info" not in payload and "fields" not in payload:
                canonical = {
                    "source": SOURCE,
                    "complete": True,
                    "snapshot_at": timestamp,
                    "account_url": settings["account_url"],
                    "scope": settings["scope"],
                    "currency": settings["currency"],
                    "timezone": settings["source_timezone"],
                    "pipelines": payload["pipelines"],
                    "deals": payload.get("deals"),
                }
                data = _validated_snapshot(canonical)
                paid_orders: list[dict] = []
            else:
                snapshot, paid_orders = _normalize_export_rows(payload, settings, snapshot_at=timestamp)
                data = _validated_snapshot(snapshot)

            _check_publication_target(root, tenant, data, loopback_http=loopback_http)
            result = _publish_validated(root, tenant, data)
            if sync_spine:
                spine_res = _publish_spine_records(root, tenant, settings, timestamp, paid_orders)
                result = {**result, "spine_payment_count": spine_res["payment_count"]}
    except BridgeError as error:
        failure = error.code
    if failure is not None:
        _fail(failure)
    return result
