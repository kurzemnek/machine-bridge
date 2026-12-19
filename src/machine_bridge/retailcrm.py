"""Bounded RetailCRM REST API v5 adapter. Source PII and secrets never enter errors/logs.

The transport contract, storefront/status traversal, embedded order payment extraction
for Money Spine, and tenant binding rules are documented in docs/RETAILCRM.md.
API keys travel exclusively in the X-API-KEY header, never in URL query strings.
"""
from __future__ import annotations

from contextlib import closing, nullcontext
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import json
from pathlib import Path
import re
import sqlite3
import time
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .core import (
    MAX_INTEGER,
    MAX_LEADS,
    MAX_PIPELINES,
    MAX_STAGES_PER_PIPELINE,
    MAX_TIMESTAMP,
    MIN_TIMESTAMP,
    _TIMEZONES,
    _UTC_TIME,
    _budget_minor as _core_budget_minor,
    _publish_validated,
    _tenant,
    analytics_path,
    foreign_private_files,
    private_directory,
)
from .errors import BridgeError
from .private_files import read_private_json, write_private_json

SOURCE = "retailcrm"
BINDING_FILE = "retailcrm.json"
CREDENTIALS_FILE = "retailcrm-auth.json"
DEFAULT_PIPELINE_ID = "default"
DEFAULT_WON_GROUPS = ("complete",)
DEFAULT_LOST_GROUPS = ("cancel",)
PAGE_LIMIT = 100
TIMEOUT = 20
MAX_BODY = 8 * 1024 * 1024
MAX_TOTAL_BODY = 64 * 1024 * 1024
MAX_PAGES = 2002
MAX_GET_RETRIES = 2
MAX_PAYMENTS = 200_000
CURRENCIES = frozenset({"RUB", "USD", "EUR"})
_FOREIGN_FILES = foreign_private_files(SOURCE)

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_IPV4 = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}\Z")
_CODE = re.compile(r"[\x21-\x7e]{1,64}\Z")
_PRINTABLE_REF = re.compile(r"[\x21-\x7e]{1,128}\Z")
_ORDER_ID = re.compile(r"[1-9][0-9]{0,18}\Z")
_DATETIME = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})[ T]([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.([0-9]{1,6}))?(Z|[+-][0-9]{2}:?[0-9]{2})?\Z"
)

_SETTINGS_REQUIRED = frozenset({"version", "account_url", "currency", "source_timezone"})
_SETTINGS_OPTIONAL = frozenset({"won_groups", "lost_groups", "domain", "scope"})
_IDENTITY_FIELDS = ("account_url", "domain", "scope", "currency", "source_timezone")

_SNAPSHOT_REQUIRED = frozenset({
    "source", "complete", "snapshot_at", "domain", "currency", "timezone",
    "pipelines", "deals",
})
_SNAPSHOT_OPTIONAL = frozenset({"scope", "payments"})
_PIPELINE_FIELDS = frozenset({"id", "stages"})
_STAGE_FIELDS = frozenset({"id", "sort_order", "outcome"})
_DEAL_FIELDS = frozenset({
    "id", "pipeline_id", "stage_id", "created_at", "updated_at", "closed_at",
    "budget_minor",
})
_PAYMENT_FIELDS = frozenset({"id", "deal", "kind", "amount", "vat_mode", "paid_at"})

# Customer/order PII keys stripped defensively from raw order objects in memory.
_PII_ORDER_KEYS = (
    "firstName", "lastName", "patronymic", "phone", "additionalPhone", "email",
    "customer", "contact", "contragent", "customerComment", "managerComment",
    "customFields", "externalId", "number", "call", " shipmentStore",
)


def _fail(code: str):
    raise BridgeError(code)


def _valid_tenant(tenant: str) -> str:
    bad = False
    try:
        _tenant(tenant)
    except BridgeError:
        bad = True
    if bad:
        raise BridgeError("rcrm_invalid_tenant")
    return tenant


def _printable(value, limit: int) -> bool:
    return (
        type(value) is str
        and 1 <= len(value) <= limit
        and value.isascii()
        and all(33 <= ord(char) <= 126 for char in value)
    )


def _api_key(value, code: str = "rcrm_invalid_credentials") -> str:
    if not _printable(value, 4096):
        _fail(code)
    return value


def _code_id(value, code: str = "rcrm_invalid_response") -> str:
    if type(value) is not str or not _CODE.fullmatch(value):
        _fail(code)
    return value


def _ref_id(value, code: str = "rcrm_invalid_response") -> str:
    if type(value) is int:
        if not 1 <= value <= MAX_INTEGER:
            _fail(code)
        return str(value)
    if type(value) is str and _PRINTABLE_REF.fullmatch(value):
        return value
    _fail(code)


def _order_id_str(value, code: str = "rcrm_invalid_snapshot") -> str:
    if type(value) is not str or not _ORDER_ID.fullmatch(value):
        _fail(code)
    number = int(value)
    if not 1 <= number <= MAX_INTEGER:
        _fail(code)
    return value


def _host(value, code: str = "rcrm_invalid_account_url") -> str:
    """Normalize a DNS hostname or IPv4 literal; reject anything else."""
    if not _printable(value, 253):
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


def _url(value, code: str):
    if not _printable(value, 2048):
        _fail(code)
    bad = False
    scheme = ""
    host = None
    port = None
    path = ""
    query = ""
    try:
        if "://" in value:
            parsed = urlsplit(value)
            scheme, port = parsed.scheme.lower(), parsed.port
            host, path, query = parsed.hostname, parsed.path, parsed.query
            if parsed.fragment or parsed.username is not None or parsed.password is not None:
                raise ValueError
        else:
            if any(char in value for char in "/?#@:"):
                raise ValueError
            scheme, host, port, path, query = "https", value, None, "", ""
        if scheme not in ("https", "http") or (port is not None and not 1 <= port <= 65535):
            raise ValueError
    except ValueError:
        bad = True
    if bad:
        _fail(code)
    return scheme, _host(host, code), port, path, query


def _origin(scheme: str, host: str, port: int | None) -> str:
    if port is None or (scheme, port) in (("https", 443), ("http", 80)):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


def _plain(scheme: str, host: str, code: str, allowed: bool = False) -> None:
    if scheme == "http" and not (allowed and host == "127.0.0.1"):
        _fail(code)


def _account_url(value, *, plain_loopback: bool = False, code: str = "rcrm_invalid_account_url") -> tuple[str, str]:
    if type(value) is str and ("?" in value or "#" in value):
        _fail(code)
    scheme, host, port, path, query = _url(value, code)
    if path not in ("", "/") or query:
        _fail(code)
    _plain(scheme, host, code, plain_loopback)
    return _origin(scheme, host, port), host


def _timezone(value, code: str = "rcrm_invalid_timezone") -> ZoneInfo:
    if type(value) is not str or value not in _TIMEZONES:
        _fail(code)
    bad = False
    zone = None
    try:
        zone = ZoneInfo(value)
    except (ValueError, OSError, ZoneInfoNotFoundError):
        bad = True
    if bad or zone is None:
        _fail(code)
    return zone


def _group_list(value, code: str = "rcrm_settings_invalid") -> list[str]:
    if not isinstance(value, (list, tuple)) or type(value) not in (list, tuple):
        _fail(code)
    if not 1 <= len(value) <= 64:
        _fail(code)
    seen: set[str] = set()
    normalized: list[str] = []
    for item in value:
        grp = _code_id(item, code)
        if grp not in seen:
            seen.add(grp)
            normalized.append(grp)
    return normalized


def _money_minor(value, code: str = "rcrm_invalid_money") -> int:
    bad = False
    minor = 0
    try:
        minor = _core_budget_minor(value)
    except BridgeError:
        bad = True
    if bad:
        _fail(code)
    return minor


def _range(epoch, code: str = "rcrm_invalid_dates") -> int:
    if type(epoch) is not int or not MIN_TIMESTAMP <= epoch < MAX_TIMESTAMP:
        _fail(code)
    return epoch


def _iso_utc_epoch(value, code: str = "rcrm_invalid_dates") -> int:
    if type(value) is not str or not _UTC_TIME.fullmatch(value):
        _fail(code)
    bad = False
    epoch = 0
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        epoch = int(parsed.timestamp())
    except (ValueError, OverflowError, OSError):
        bad = True
    if bad:
        _fail(code)
    return _range(epoch, code)


def _parse_datetime(value, zone: ZoneInfo, code: str = "rcrm_invalid_dates") -> int:
    """Parse RetailCRM 'YYYY-MM-DD HH:MM:SS' (in source_timezone) or ISO-8601 to UTC seconds."""
    match = _DATETIME.fullmatch(value) if type(value) is str else None
    if match is None:
        _fail(code)
    year, month, day, hour, minute, second, _, offset = match.groups()
    bad = False
    epoch = 0
    try:
        naive = datetime(int(year), int(month), int(day), int(hour), int(minute), int(second))
        if offset is None:
            aware = naive.replace(tzinfo=zone)
        elif offset == "Z":
            aware = naive.replace(tzinfo=timezone.utc)
        else:
            raw_off = offset.replace(":", "")
            off_h, off_m = int(raw_off[1:3]), int(raw_off[3:5])
            if off_h > 23 or off_m > 59:
                raise ValueError
            sign = 1 if raw_off[0] == "+" else -1
            aware = naive.replace(tzinfo=timezone(timedelta(minutes=sign * (off_h * 60 + off_m))))
        epoch = int(aware.timestamp())
    except (ValueError, OverflowError, OSError):
        bad = True
    if bad:
        _fail(code)
    return _range(epoch, code)


def _integer(value, lower: int, upper: int, code: str) -> int:
    if type(value) is not int or not lower <= value <= upper:
        _fail(code)
    return value


def _strip_order_pii_copy(raw_order: dict) -> dict:
    """Return an in-memory technical projection of a RetailCRM order with all PII stripped."""
    # Explicitly drop customer/contact/delivery.address/comments/items[].offer.name by
    # reading only allowlisted technical scalar fields and sanitized payment facts.
    clean: dict = {
        "id": raw_order.get("id"),
        "site": raw_order.get("site"),
        "status": raw_order.get("status"),
        "currency": raw_order.get("currency"),
        "totalSumm": raw_order.get("totalSumm"),
        "createdAt": raw_order.get("createdAt"),
        "statusUpdatedAt": raw_order.get("statusUpdatedAt"),
    }
    raw_payments = raw_order.get("payments")
    if raw_payments is not None:
        if type(raw_payments) is dict:
            sanitized_payments = {}
            for key, pay in raw_payments.items():
                if type(pay) is dict:
                    sanitized_payments[key] = {
                        "id": pay.get("id"),
                        "status": pay.get("status"),
                        "amount": pay.get("amount"),
                        "paidAt": pay.get("paidAt"),
                    }
                else:
                    sanitized_payments[key] = pay
            clean["payments"] = sanitized_payments
        elif type(raw_payments) is list:
            sanitized_list = []
            for pay in raw_payments:
                if type(pay) is dict:
                    sanitized_list.append({
                        "id": pay.get("id"),
                        "status": pay.get("status"),
                        "amount": pay.get("amount"),
                        "paidAt": pay.get("paidAt"),
                    })
                else:
                    sanitized_list.append(pay)
            clean["payments"] = sanitized_list
        else:
            clean["payments"] = raw_payments
    # Defensive check that no PII keys exist in clean projection.
    for pii_key in _PII_ORDER_KEYS:
        clean.pop(pii_key, None)
    return clean


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _stdlib_transport(method, url, headers, body, timeout, max_body):
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    request = Request(url, data=body, headers=headers, method=method)
    try:
        response = opener.open(request, timeout=timeout)
    except HTTPError as exc:
        status = exc.code
        response_headers = dict(exc.headers)
        exc.close()
        return status, response_headers, b""
    with response:
        payload = response.read(max_body + 1)
        return response.status, dict(response.headers), payload


def _request(transport, method, url, headers, body=None):
    failure = None
    status = 0
    response_headers: dict = {}
    payload = b""
    try:
        result = transport(method, url, headers, body, TIMEOUT, MAX_BODY)
        status, response_headers, payload = result
        if (
            type(status) is not int
            or not isinstance(response_headers, dict)
            or not isinstance(payload, bytes)
        ):
            failure = "rcrm_network_error"
        elif len(payload) > MAX_BODY:
            failure = "rcrm_response_too_large"
    except BridgeError as error:
        failure = error.code
    except Exception:
        failure = "rcrm_network_error"
    if failure is not None:
        raise BridgeError(failure)
    return status, response_headers, payload


def _unique_pairs(pairs):
    result = {}
    for key, item in pairs:
        if key in result:
            raise ValueError
        result[key] = item
    return result


def _json(payload: bytes) -> dict:
    bad = False
    value = None
    try:
        value = json.loads(
            payload,
            parse_float=Decimal,
            object_pairs_hook=_unique_pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()),
        )
        if type(value) is not dict:
            raise ValueError
    except (ValueError, UnicodeError, RecursionError):
        bad = True
    if bad or value is None:
        raise BridgeError("rcrm_invalid_response")
    return value


def _extract_order_payments(
    clean_order: dict,
    *,
    order_id_str: str,
    zone: ZoneInfo,
    fallback_ts: int | None,
    snapshot_ts: int | None,
    seen_payment_ids: set[str],
    total_paid_minor: int,
) -> tuple[list[dict], int]:
    """Extract verified paid payments (> 0) from one sanitized RetailCRM order."""
    raw_payments = clean_order.get("payments")
    if raw_payments in (None, [], {}):
        return [], total_paid_minor
    entries: list[tuple[str | None, object]] = []
    if type(raw_payments) is dict:
        entries = [(str(k), v) for k, v in raw_payments.items()]
    elif type(raw_payments) is list:
        entries = [(None, v) for v in raw_payments]
    else:
        _fail("rcrm_invalid_response")

    extracted: list[dict] = []
    for dict_key, raw_pay in entries:
        if type(raw_pay) is not dict:
            _fail("rcrm_invalid_response")
        status = raw_pay.get("status")
        if status != "paid":
            continue
        raw_amount = raw_pay.get("amount")
        if raw_amount is None or raw_amount == "":
            continue
        minor = _money_minor(raw_amount)
        if minor == 0:
            continue
        raw_pid = raw_pay.get("id")
        if raw_pid is not None:
            pay_id = _ref_id(raw_pid, "rcrm_invalid_response")
        elif dict_key is not None:
            pay_id = _ref_id(dict_key, "rcrm_invalid_response")
        else:
            _fail("rcrm_invalid_response")
        if pay_id in seen_payment_ids:
            _fail("rcrm_duplicate_id")
        seen_payment_ids.add(pay_id)

        raw_paid_at = raw_pay.get("paidAt")
        if raw_paid_at not in (None, ""):
            paid_at = _parse_datetime(raw_paid_at, zone)
        elif fallback_ts is not None:
            paid_at = fallback_ts
        else:
            _fail("rcrm_invalid_dates")
        if snapshot_ts is not None and paid_at > snapshot_ts:
            _fail("rcrm_invalid_dates")

        total_paid_minor += minor
        if total_paid_minor > MAX_INTEGER:
            _fail("rcrm_invalid_money")
        if len(seen_payment_ids) > MAX_PAYMENTS:
            _fail("rcrm_snapshot_too_large")
        extracted.append({
            "id": pay_id,
            "deal": order_id_str,
            "kind": "payment",
            "amount": f"{minor // 100}.{minor % 100:02d}",
            "vat_mode": "none",
            "paid_at": paid_at,
        })
    return extracted, total_paid_minor


class RetailCRMClient:
    """Bounded RetailCRM REST API v5 reader; X-API-KEY is sent exclusively via header."""

    def __init__(
        self,
        account_url: str,
        api_key: str,
        *,
        currency: str,
        timezone: str | None = None,
        source_timezone: str | None = None,
        won_groups: list[str] | tuple[str, ...] = DEFAULT_WON_GROUPS,
        lost_groups: list[str] | tuple[str, ...] = DEFAULT_LOST_GROUPS,
        transport=None,
        loopback_http: bool = False,
    ):
        if type(loopback_http) is not bool:
            _fail("rcrm_settings_invalid")
        plain = loopback_http or (transport is not None)
        self.origin, self.domain = _account_url(account_url, plain_loopback=plain)
        self._api_key = _api_key(api_key)
        if type(currency) is not str or currency not in CURRENCIES:
            _fail("rcrm_unsupported_currency")
        self.currency = currency
        if timezone is not None and source_timezone is not None and timezone != source_timezone:
            _fail("rcrm_settings_invalid")
        tz_name = timezone if timezone is not None else source_timezone
        self.zone = _timezone(tz_name)
        won = _group_list(list(won_groups))
        lost = _group_list(list(lost_groups))
        if set(won) & set(lost):
            _fail("rcrm_settings_invalid")
        self.won_groups = frozenset(won)
        self.lost_groups = frozenset(lost)
        self.transport = transport or _stdlib_transport
        self._received = 0

    def __repr__(self) -> str:
        return f"<RetailCRMClient domain={self.domain!r}>"

    def _get(self, path: str, params: dict | None = None, *, allow_forbidden: bool = False) -> dict | None:
        url = f"{self.origin}{path}"
        if params:
            query = urlencode(params)
            if query:
                url = f"{url}?{query}"
        headers = {
            "X-API-KEY": self._api_key,
            "Accept": "application/json",
        }
        retries = 0
        while True:
            req_error = None
            status = 0
            payload = b""
            try:
                status, _, payload = _request(self.transport, "GET", url, headers)
            except BridgeError as error:
                req_error = error.code
            if req_error is not None:
                if req_error != "rcrm_network_error" or retries >= MAX_GET_RETRIES:
                    raise BridgeError(req_error)
                time.sleep(0.25 * 2 ** retries)
                retries += 1
                continue

            self._received += len(payload)
            if self._received > MAX_TOTAL_BODY:
                raise BridgeError("rcrm_snapshot_too_large")
            if 300 <= status <= 399:
                raise BridgeError("rcrm_redirect_rejected")
            if status == 429 or 500 <= status <= 599:
                if retries < MAX_GET_RETRIES:
                    time.sleep(0.25 * 2 ** retries)
                    retries += 1
                    continue
                raise BridgeError("rcrm_temporarily_unavailable")
            if status == 401:
                raise BridgeError("rcrm_authorization_failed")
            if status == 403:
                if allow_forbidden:
                    return None
                raise BridgeError("rcrm_access_denied")
            if status == 400:
                raise BridgeError("rcrm_api_error")
            if status != 200:
                raise BridgeError("rcrm_http_error")

            document = _json(payload)
            success = document.get("success")
            if success is False:
                raise BridgeError("rcrm_api_error")
            if success is not True:
                raise BridgeError("rcrm_invalid_response")
            return document

    def _sites(self) -> tuple[list[str], list[str], bool]:
        """Step 1: GET /api/v5/reference/sites; fallback to 'default' if empty or 403."""
        document = self._get("/api/v5/reference/sites", allow_forbidden=True)
        if document is None:
            return [DEFAULT_PIPELINE_ID], [DEFAULT_PIPELINE_ID], True
        raw_sites = document.get("sites")
        if raw_sites in (None, [], {}):
            return [DEFAULT_PIPELINE_ID], [DEFAULT_PIPELINE_ID], True
        if type(raw_sites) is not dict:
            _fail("rcrm_invalid_response")

        active_codes: list[str] = []
        all_codes: list[str] = []
        seen: set[str] = set()
        for key, site_obj in raw_sites.items():
            if type(site_obj) is not dict:
                _fail("rcrm_invalid_response")
            active = site_obj.get("active", True)
            if type(active) is not bool:
                _fail("rcrm_invalid_response")
            key_code = _code_id(key)
            inner_code = site_obj.get("code")
            if inner_code is not None and _code_id(inner_code) != key_code:
                _fail("rcrm_invalid_response")
            site_currency = site_obj.get("currency")
            if site_currency not in (None, ""):
                if type(site_currency) is not str:
                    _fail("rcrm_invalid_response")
                if site_currency != self.currency:
                    _fail("rcrm_currency_mismatch")
            if key_code in seen:
                _fail("rcrm_duplicate_id")
            seen.add(key_code)
            all_codes.append(key_code)
            if active:
                active_codes.append(key_code)

        if not all_codes:
            return [DEFAULT_PIPELINE_ID], [DEFAULT_PIPELINE_ID], True
        return sorted(active_codes), sorted(all_codes), False

    def _statuses(self) -> tuple[list[dict], set[str]]:
        """Step 2: GET /api/v5/reference/statuses -> statuses mapped to open/won/lost."""
        document = self._get("/api/v5/reference/statuses")
        if document is None:
            _fail("rcrm_access_denied")
        raw_statuses = document.get("statuses")
        if type(raw_statuses) is not dict or not raw_statuses:
            _fail("rcrm_invalid_response")

        stages: list[dict] = []
        active_ids: set[str] = set()
        seen: set[str] = set()
        for key, status_obj in raw_statuses.items():
            if type(status_obj) is not dict:
                _fail("rcrm_invalid_response")
            active = status_obj.get("active", True)
            if type(active) is not bool:
                _fail("rcrm_invalid_response")
            key_code = _code_id(key)
            inner_code = status_obj.get("code")
            if inner_code is not None and _code_id(inner_code) != key_code:
                _fail("rcrm_invalid_response")
            if key_code in seen:
                _fail("rcrm_duplicate_id")
            seen.add(key_code)
            raw_ordering = status_obj.get("ordering", 0)
            ordering = _integer(raw_ordering, 0, 1_000_000_000, "rcrm_invalid_response")
            group = status_obj.get("group")
            if group is not None and type(group) is not str:
                _fail("rcrm_invalid_response")
            if group in self.won_groups:
                outcome = "won"
            elif group in self.lost_groups:
                outcome = "lost"
            else:
                outcome = "open"
            stages.append({"id": key_code, "sort_order": ordering, "outcome": outcome})
            if active:
                active_ids.add(key_code)

        if not stages:
            _fail("rcrm_invalid_response")
        return sorted(stages, key=lambda item: (item["sort_order"], item["id"])), active_ids

    def _orders(
        self,
        pipeline_codes: list[str],
        *,
        fallback_default: bool,
        outcomes: dict[tuple[str, str], str],
        snapshot_ts: int,
    ) -> tuple[list[dict], list[dict]]:
        """Step 3: Paginate GET /api/v5/orders?limit=100&page=1..N and strip all PII in memory."""
        expected_total: int | None = None
        expected_pages: int | None = None
        raw_seen_count = 0
        deals: list[dict] = []
        payments: list[dict] = []
        seen_orders: set[int] = set()
        seen_payments: set[str] = set()
        total_budget_minor = 0
        total_paid_minor = 0

        for page in range(1, MAX_PAGES + 1):
            document = self._get("/api/v5/orders", {"limit": PAGE_LIMIT, "page": page})
            if document is None:
                _fail("rcrm_access_denied")
            pagination = document.get("pagination")
            batch = document.get("orders")
            if type(pagination) is not dict or type(batch) is not list:
                _fail("rcrm_invalid_response")
            if len(batch) > PAGE_LIMIT or not all(type(item) is dict for item in batch):
                _fail("rcrm_invalid_response")

            total_count = pagination.get("totalCount")
            total_pages = pagination.get("totalPageCount")
            if type(total_count) is not int or total_count < 0:
                _fail("rcrm_invalid_response")
            if type(total_pages) is not int or total_pages < 0:
                _fail("rcrm_invalid_response")
            if total_count > MAX_LEADS:
                _fail("rcrm_snapshot_too_large")
            if total_count > 0 and total_pages == 0:
                _fail("rcrm_invalid_pagination")
            current_page = pagination.get("currentPage")
            if current_page is not None and (type(current_page) is not int or current_page != page):
                _fail("rcrm_invalid_pagination")

            if expected_total is None:
                expected_total = total_count
                expected_pages = total_pages
                if expected_pages > MAX_PAGES:
                    _fail("rcrm_page_limit")
            elif total_count != expected_total or total_pages != expected_pages:
                _fail("rcrm_incomplete_snapshot")

            if expected_total == 0:
                if batch:
                    _fail("rcrm_incomplete_snapshot")
                break

            if not batch and raw_seen_count < expected_total:
                _fail("rcrm_incomplete_snapshot")

            for raw_item in batch:
                # Immediately project into a PII-free dictionary in memory.
                clean = _strip_order_pii_copy(raw_item)
                raw_seen_count += 1
                if raw_seen_count > MAX_LEADS:
                    _fail("rcrm_snapshot_too_large")

                oid = _integer(clean.get("id"), 1, MAX_INTEGER, "rcrm_invalid_response")
                if oid in seen_orders:
                    _fail("rcrm_duplicate_id")
                seen_orders.add(oid)
                oid_str = str(oid)

                order_currency = clean.get("currency")
                if order_currency not in (None, ""):
                    if type(order_currency) is not str:
                        _fail("rcrm_invalid_response")
                    if order_currency != self.currency:
                        _fail("rcrm_currency_mismatch")

                if fallback_default:
                    pipeline_id = DEFAULT_PIPELINE_ID
                else:
                    raw_site = clean.get("site")
                    if raw_site in (None, "") and len(pipeline_codes) == 1:
                        pipeline_id = pipeline_codes[0]
                    elif type(raw_site) is str and _CODE.fullmatch(raw_site):
                        pipeline_id = raw_site
                    else:
                        _fail("rcrm_broken_reference")

                raw_status = clean.get("status")
                if type(raw_status) is not str or not _CODE.fullmatch(raw_status):
                    _fail("rcrm_broken_reference")
                outcome = outcomes.get((pipeline_id, raw_status))
                if outcome is None:
                    _fail("rcrm_broken_reference")

                created_at = _parse_datetime(clean.get("createdAt"), self.zone)
                raw_status_updated = clean.get("statusUpdatedAt")
                if raw_status_updated in (None, ""):
                    status_updated_at = None
                    updated_at = created_at
                else:
                    status_updated_at = _parse_datetime(raw_status_updated, self.zone)
                    updated_at = max(created_at, status_updated_at)

                if outcome in ("won", "lost"):
                    if status_updated_at is not None and status_updated_at < created_at:
                        _fail("rcrm_invalid_dates")
                    closed_at = status_updated_at
                else:
                    closed_at = None

                raw_total = clean.get("totalSumm")
                minor = 0 if raw_total is None else _money_minor(raw_total)
                total_budget_minor += minor
                if total_budget_minor > MAX_INTEGER:
                    _fail("rcrm_invalid_money")

                deals.append({
                    "id": oid_str,
                    "pipeline_id": pipeline_id,
                    "stage_id": raw_status,
                    "created_at": created_at,
                    "updated_at": updated_at,
                    "closed_at": closed_at,
                    "budget_minor": minor,
                })

                order_payments, total_paid_minor = _extract_order_payments(
                    clean,
                    order_id_str=oid_str,
                    zone=self.zone,
                    fallback_ts=updated_at,
                    snapshot_ts=None,
                    seen_payment_ids=seen_payments,
                    total_paid_minor=total_paid_minor,
                )
                payments.extend(order_payments)

            assert expected_pages is not None
            if page >= expected_pages:
                break
        else:
            _fail("rcrm_page_limit")

        if expected_total is None or raw_seen_count != expected_total:
            _fail("rcrm_incomplete_snapshot")

        deals.sort(key=lambda deal: int(deal["id"]))
        return deals, payments

    def fetch_snapshot(self) -> dict:
        """Traverse sites, statuses, and orders into a complete PII-free snapshot."""
        self._received = 0
        now_utc = datetime.now(timezone.utc).replace(microsecond=0)
        snapshot_at = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        snapshot_ts = int(now_utc.timestamp())

        active_sites, all_sites, fallback_default = self._sites()
        all_stages, active_stage_ids = self._statuses()
        outcomes = {
            (site_code, stage["id"]): stage["outcome"]
            for site_code in all_sites
            for stage in all_stages
        }
        default_candidates = active_sites if active_sites else all_sites
        deals, payments = self._orders(
            default_candidates,
            fallback_default=fallback_default,
            outcomes=outcomes,
            snapshot_ts=snapshot_ts,
        )
        used_sites = {deal["pipeline_id"] for deal in deals}
        final_sites = sorted(set(active_sites) | used_sites)
        if not final_sites:
            final_sites = list(all_sites)
        if len(final_sites) > MAX_PIPELINES:
            _fail("rcrm_snapshot_too_large")

        used_stages = active_stage_ids | {deal["stage_id"] for deal in deals}
        if not used_stages:
            stage_templates = all_stages
        else:
            stage_templates = [stage for stage in all_stages if stage["id"] in used_stages]
        if len(stage_templates) > MAX_STAGES_PER_PIPELINE:
            _fail("rcrm_snapshot_too_large")

        pipelines = [
            {
                "id": site_code,
                "stages": [dict(stage) for stage in stage_templates],
            }
            for site_code in final_sites
        ]
        return {
            "source": SOURCE,
            "complete": True,
            "snapshot_at": snapshot_at,
            "domain": self.domain,
            "scope": self.domain,
            "currency": self.currency,
            "timezone": self.zone.key,
            "pipelines": pipelines,
            "deals": deals,
            "payments": payments,
        }


def extract_retailcrm_spine(
    orders_or_snapshot,
    *,
    currency: str,
    source_timezone: str,
    snapshot_at: str,
    scope: str,
) -> dict:
    """Extract RetailCRM paid order payments into a Money Spine v1 payload."""
    if type(currency) is not str or currency not in CURRENCIES:
        _fail("rcrm_unsupported_currency")
    zone = _timezone(source_timezone)
    snapshot_ts = _iso_utc_epoch(snapshot_at)
    normalized_scope = _host(scope, "rcrm_settings_invalid")
    if normalized_scope != scope:
        _fail("rcrm_settings_invalid")

    payments: list[dict] = []
    seen_payment_ids: set[str] = set()
    total_paid_minor = 0

    if type(orders_or_snapshot) is dict and orders_or_snapshot.get("source") == SOURCE:
        snap_domain = orders_or_snapshot.get("domain")
        if snap_domain is not None and _host(snap_domain, "rcrm_invalid_snapshot") != normalized_scope:
            _fail("rcrm_account_mismatch")
        snap_currency = orders_or_snapshot.get("currency")
        if snap_currency is not None and snap_currency != currency:
            _fail("rcrm_currency_mismatch")
        raw_list = orders_or_snapshot.get("payments", [])
        if type(raw_list) is not list:
            _fail("rcrm_invalid_snapshot")
        for entry in raw_list:
            if type(entry) is not dict or set(entry) != _PAYMENT_FIELDS:
                _fail("rcrm_invalid_snapshot")
            pay_id = _ref_id(entry["id"], "rcrm_invalid_snapshot")
            if pay_id in seen_payment_ids:
                _fail("rcrm_duplicate_id")
            seen_payment_ids.add(pay_id)
            deal_id = _order_id_str(entry["deal"], "rcrm_invalid_snapshot")
            if entry["kind"] != "payment" or entry["vat_mode"] != "none":
                _fail("rcrm_invalid_snapshot")
            minor = _money_minor(entry["amount"])
            if minor <= 0:
                _fail("rcrm_invalid_money")
            paid_at = _range(entry["paid_at"])
            if paid_at > snapshot_ts:
                _fail("rcrm_invalid_dates")
            total_paid_minor += minor
            if total_paid_minor > MAX_INTEGER:
                _fail("rcrm_invalid_money")
            if len(seen_payment_ids) > MAX_PAYMENTS:
                _fail("rcrm_snapshot_too_large")
            payments.append({
                "id": pay_id,
                "deal": deal_id,
                "kind": "payment",
                "amount": f"{minor // 100}.{minor % 100:02d}",
                "vat_mode": "none",
                "paid_at": paid_at,
            })
    else:
        if type(orders_or_snapshot) is dict and "orders" in orders_or_snapshot:
            raw_orders = orders_or_snapshot["orders"]
        else:
            raw_orders = orders_or_snapshot
        if type(raw_orders) is not list:
            _fail("rcrm_invalid_response")
        if len(raw_orders) > MAX_LEADS:
            _fail("rcrm_snapshot_too_large")

        seen_orders: set[int] = set()
        for raw_order in raw_orders:
            if type(raw_order) is not dict:
                _fail("rcrm_invalid_response")
            clean = _strip_order_pii_copy(raw_order)
            oid = _integer(clean.get("id"), 1, MAX_INTEGER, "rcrm_invalid_response")
            if oid in seen_orders:
                _fail("rcrm_duplicate_id")
            seen_orders.add(oid)

            order_currency = clean.get("currency")
            if order_currency not in (None, ""):
                if type(order_currency) is not str:
                    _fail("rcrm_invalid_response")
                if order_currency != currency:
                    _fail("rcrm_currency_mismatch")

            fallback_ts: int | None = None
            raw_status_updated = clean.get("statusUpdatedAt")
            raw_created = clean.get("createdAt")
            if raw_status_updated not in (None, ""):
                fallback_ts = _parse_datetime(raw_status_updated, zone)
            elif raw_created not in (None, ""):
                fallback_ts = _parse_datetime(raw_created, zone)

            order_payments, total_paid_minor = _extract_order_payments(
                clean,
                order_id_str=str(oid),
                zone=zone,
                fallback_ts=fallback_ts,
                snapshot_ts=snapshot_ts,
                seen_payment_ids=seen_payment_ids,
                total_paid_minor=total_paid_minor,
            )
            payments.extend(order_payments)

    payload = {
        "format": "machine-bridge.money-spine",
        "version": 1,
        "source": SOURCE,
        "scope": normalized_scope,
        "complete": True,
        "snapshot_at": snapshot_at,
        "currency": currency,
        "payments": payments,
        "transitions": [],
    }
    from .money_spine import validate_spine

    failure = None
    try:
        validate_spine(payload)
    except BridgeError as error:
        failure = error.code
    if failure is not None:
        raise BridgeError(failure)
    return payload


def load_retailcrm_settings(value: dict, *, loopback_http: bool = False) -> dict:
    """Validate and normalize a private RetailCRM binding document (`retailcrm.json`)."""
    if type(loopback_http) is not bool or type(value) is not dict:
        _fail("rcrm_settings_invalid")
    keys = set(value)
    if not _SETTINGS_REQUIRED <= keys or not keys <= (_SETTINGS_REQUIRED | _SETTINGS_OPTIONAL):
        _fail("rcrm_settings_invalid")
    version = value.get("version")
    if type(version) is not int or version != 1:
        _fail("rcrm_settings_invalid")

    origin, host = _account_url(value["account_url"], plain_loopback=loopback_http)
    if "domain" in value:
        if _host(value["domain"], "rcrm_settings_invalid") != host:
            _fail("rcrm_settings_invalid")
    if "scope" in value:
        if type(value["scope"]) is not str or value["scope"] != host:
            _fail("rcrm_settings_invalid")

    currency = value["currency"]
    if type(currency) is not str or currency not in CURRENCIES:
        _fail("rcrm_unsupported_currency")
    zone = _timezone(value["source_timezone"])

    won_groups = _group_list(value.get("won_groups", list(DEFAULT_WON_GROUPS)))
    lost_groups = _group_list(value.get("lost_groups", list(DEFAULT_LOST_GROUPS)))
    if set(won_groups) & set(lost_groups):
        _fail("rcrm_settings_invalid")

    return {
        "version": 1,
        "account_url": origin,
        "domain": host,
        "scope": host,
        "currency": currency,
        "source_timezone": zone.key,
        "won_groups": won_groups,
        "lost_groups": lost_groups,
    }


def _credential_document(credentials: dict, settings: dict, *, loopback_http: bool = False) -> dict:
    if type(credentials) is not dict:
        _fail("rcrm_invalid_credentials")
    keys = set(credentials)
    if not {"version", "api_key"} <= keys or not keys <= {"version", "account_url", "api_key"}:
        _fail("rcrm_invalid_credentials")
    version = credentials.get("version")
    if type(version) is not int or version != 1:
        _fail("rcrm_invalid_credentials")
    if "account_url" in credentials:
        cred_origin, cred_host = _account_url(
            credentials["account_url"],
            plain_loopback=loopback_http,
            code="rcrm_invalid_credentials",
        )
        if cred_origin != settings["account_url"] or cred_host != settings["domain"]:
            _fail("rcrm_account_mismatch")
    key = _api_key(credentials["api_key"], "rcrm_invalid_credentials")
    return {
        "version": 1,
        "account_url": settings["account_url"],
        "api_key": key,
    }


def _require_unused(root: Path, tenant: str, private: Path) -> None:
    if any((private / name).exists() or (private / name).is_symlink() for name in _FOREIGN_FILES):
        _fail("rcrm_tenant_in_use")
    runtime_file = private / "runtime.json"
    if runtime_file.exists() or runtime_file.is_symlink():
        failure = None
        try:
            mode = read_private_json(runtime_file).get("mode")
            if mode != SOURCE:
                failure = "rcrm_tenant_in_use"
        except BridgeError as error:
            failure = error.code
        if failure is not None:
            raise BridgeError(failure)


def bind_retailcrm(
    root: Path,
    tenant: str,
    settings: dict,
    credentials: dict,
    *,
    update: bool = False,
    loopback_http: bool = False,
) -> dict:
    """Trusted setup: pin one RetailCRM account and store private credentials (`0600`)."""
    if type(update) is not bool or type(loopback_http) is not bool:
        _fail("rcrm_settings_invalid")
    _valid_tenant(tenant)
    normalized = load_retailcrm_settings(settings, loopback_http=loopback_http)
    cred_doc = _credential_document(credentials, normalized, loopback_http=loopback_http)

    from .runtime import _existing_private, _lock

    failure = None
    try:
        _existing_private(root, tenant)
        private = private_directory(root, tenant)
        with _lock(private):
            _require_unused(root, tenant, private)
            binding = private / BINDING_FILE
            auth = private / CREDENTIALS_FILE
            existing_db = analytics_path(root, tenant)
            if existing_db.is_symlink():
                _fail("rcrm_publication_failed")
            if existing_db.is_file():
                with closing(
                    sqlite3.connect(existing_db.absolute().as_uri() + "?mode=ro", uri=True, timeout=1)
                ) as con:
                    con.execute("PRAGMA query_only=ON")
                    row = con.execute("SELECT source FROM snapshot_info LIMIT 1").fetchone()
                if row is not None and row[0] != SOURCE:
                    _fail("rcrm_tenant_in_use")

            if binding.exists() or binding.is_symlink():
                current = load_retailcrm_settings(
                    read_private_json(binding),
                    loopback_http=loopback_http,
                )
                if (
                    any(current[key] != normalized[key] for key in _IDENTITY_FIELDS)
                    or (not update and current != normalized)
                ):
                    _fail("rcrm_binding_mismatch")
            else:
                if existing_db.exists() or auth.exists() or auth.is_symlink():
                    _fail("rcrm_tenant_in_use")

            write_private_json(auth, cred_doc)
            write_private_json(binding, normalized)
    except BridgeError as error:
        failure = error.code
    except (OSError, sqlite3.Error):
        failure = "rcrm_storage_error"
    if failure is not None:
        raise BridgeError(failure)
    return {
        "ok": True,
        "bound": True,
        "tenant": tenant,
        "domain": normalized["domain"],
        "scope": normalized["scope"],
        "currency": normalized["currency"],
    }


def sync_retailcrm(
    root: Path,
    tenant: str,
    *,
    transport=None,
    loopback_http: bool = False,
    _locked: bool = False,
) -> dict:
    """Fetch a complete RetailCRM snapshot for a bound tenant and publish atomically."""
    if type(loopback_http) is not bool or type(_locked) is not bool:
        _fail("rcrm_settings_invalid")
    _valid_tenant(tenant)

    from .runtime import _existing_private, _lock

    failure = None
    result = None
    try:
        private = _existing_private(root, tenant)
        binding = None if private is None else private / BINDING_FILE
        auth = None if private is None else private / CREDENTIALS_FILE
        if (
            private is None
            or (not binding.exists() and not binding.is_symlink())
            or (not auth.exists() and not auth.is_symlink())
        ):
            _fail("rcrm_not_bound")

        guard = nullcontext() if _locked else _lock(private)
        with guard:
            _require_unused(root, tenant, private)
            plain = loopback_http or (transport is not None)
            settings = load_retailcrm_settings(read_private_json(binding), loopback_http=plain)
            cred_doc = _credential_document(read_private_json(auth), settings, loopback_http=plain)
            client = RetailCRMClient(
                settings["account_url"],
                cred_doc["api_key"],
                currency=settings["currency"],
                timezone=settings["source_timezone"],
                won_groups=settings["won_groups"],
                lost_groups=settings["lost_groups"],
                transport=transport,
                loopback_http=loopback_http,
            )
            snapshot = client.fetch_snapshot()
            if snapshot["domain"] != settings["domain"]:
                _fail("rcrm_account_mismatch")
            result = publish_snapshot(root, tenant, snapshot)
    except BridgeError as error:
        failure = error.code
    if failure is not None:
        raise BridgeError(failure)
    assert result is not None
    return result


def _validated(snapshot: dict) -> dict:
    if type(snapshot) is not dict:
        _fail("rcrm_invalid_snapshot")
    keys = set(snapshot)
    if not _SNAPSHOT_REQUIRED <= keys or not keys <= (_SNAPSHOT_REQUIRED | _SNAPSHOT_OPTIONAL):
        _fail("rcrm_invalid_snapshot")
    if snapshot["complete"] is not True:
        _fail("rcrm_incomplete_snapshot")
    if snapshot["source"] != SOURCE:
        _fail("rcrm_invalid_snapshot")

    domain = _host(snapshot["domain"], "rcrm_invalid_snapshot")
    if snapshot["domain"] != domain:
        _fail("rcrm_invalid_snapshot")
    if "scope" in snapshot and snapshot["scope"] != domain:
        _fail("rcrm_invalid_snapshot")

    snapshot_at = snapshot["snapshot_at"]
    snapshot_ts = _iso_utc_epoch(snapshot_at, "rcrm_invalid_dates")

    currency = snapshot["currency"]
    source_timezone = snapshot["timezone"]
    if type(currency) is not str or currency not in CURRENCIES:
        _fail("rcrm_unsupported_currency")
    _timezone(source_timezone, "rcrm_invalid_timezone")

    pipelines = snapshot["pipelines"]
    deals = snapshot["deals"]
    if type(pipelines) is not list or type(deals) is not list:
        _fail("rcrm_invalid_snapshot")
    if not 1 <= len(pipelines) <= MAX_PIPELINES:
        _fail("rcrm_snapshot_too_large" if len(pipelines) > MAX_PIPELINES else "rcrm_invalid_snapshot")
    if len(deals) > MAX_LEADS:
        _fail("rcrm_snapshot_too_large")

    safe_pipelines: list[str] = []
    safe_stages: list[tuple[str, str, int, str]] = []
    safe_deals: list[tuple[str, str, str, int, int, int | None, int]] = []
    seen_pipelines: set[str] = set()
    seen_stages: set[tuple[str, str]] = set()
    seen_deals: set[str] = set()
    outcomes: dict[tuple[str, str], str] = {}

    for pipeline in pipelines:
        if type(pipeline) is not dict or set(pipeline) != _PIPELINE_FIELDS:
            _fail("rcrm_invalid_snapshot")
        pipeline_id = _code_id(pipeline["id"], "rcrm_invalid_snapshot")
        if pipeline_id in seen_pipelines:
            _fail("rcrm_duplicate_id")
        seen_pipelines.add(pipeline_id)
        stages = pipeline["stages"]
        if type(stages) is not list or not 1 <= len(stages) <= MAX_STAGES_PER_PIPELINE:
            _fail("rcrm_invalid_snapshot")
        safe_pipelines.append(pipeline_id)
        for stage in stages:
            if type(stage) is not dict or set(stage) != _STAGE_FIELDS:
                _fail("rcrm_invalid_snapshot")
            stage_id = _code_id(stage["id"], "rcrm_invalid_snapshot")
            if (pipeline_id, stage_id) in seen_stages:
                _fail("rcrm_duplicate_id")
            seen_stages.add((pipeline_id, stage_id))
            order = _integer(stage["sort_order"], 0, 1_000_000_000, "rcrm_invalid_snapshot")
            outcome = stage["outcome"]
            if outcome not in ("open", "won", "lost"):
                _fail("rcrm_invalid_snapshot")
            outcomes[(pipeline_id, stage_id)] = outcome
            safe_stages.append((pipeline_id, stage_id, order, outcome))

    total_minor = 0
    for deal in deals:
        if type(deal) is not dict or set(deal) != _DEAL_FIELDS:
            _fail("rcrm_invalid_snapshot")
        deal_id = _order_id_str(deal["id"], "rcrm_invalid_snapshot")
        if deal_id in seen_deals:
            _fail("rcrm_duplicate_id")
        seen_deals.add(deal_id)
        pipeline_id = _code_id(deal["pipeline_id"], "rcrm_invalid_snapshot")
        stage_id = _code_id(deal["stage_id"], "rcrm_invalid_snapshot")
        outcome = outcomes.get((pipeline_id, stage_id))
        if outcome is None:
            _fail("rcrm_broken_reference")
        created = _range(deal["created_at"], "rcrm_invalid_dates")
        updated = _range(deal["updated_at"], "rcrm_invalid_dates")
        closed = deal["closed_at"]
        if closed is not None:
            if outcome == "open":
                _fail("rcrm_invalid_dates")
            closed = _range(closed, "rcrm_invalid_dates")
        if updated < created or (closed is not None and not created <= closed <= updated):
            _fail("rcrm_invalid_dates")
        minor = _integer(deal["budget_minor"], 0, MAX_INTEGER, "rcrm_invalid_money")
        total_minor += minor
        if total_minor > MAX_INTEGER:
            _fail("rcrm_invalid_money")
        safe_deals.append((deal_id, pipeline_id, stage_id, created, updated, closed, minor))

    if "payments" in snapshot:
        raw_payments = snapshot["payments"]
        if type(raw_payments) is not list:
            _fail("rcrm_invalid_snapshot")
        if len(raw_payments) > MAX_PAYMENTS:
            _fail("rcrm_snapshot_too_large")
        seen_pay_ids: set[str] = set()
        for pay in raw_payments:
            if type(pay) is not dict or set(pay) != _PAYMENT_FIELDS:
                _fail("rcrm_invalid_snapshot")
            pid = _ref_id(pay["id"], "rcrm_invalid_snapshot")
            if pid in seen_pay_ids:
                _fail("rcrm_duplicate_id")
            seen_pay_ids.add(pid)
            did = _order_id_str(pay["deal"], "rcrm_invalid_snapshot")
            if did not in seen_deals:
                _fail("rcrm_broken_reference")
            if pay["kind"] != "payment" or pay["vat_mode"] != "none":
                _fail("rcrm_invalid_snapshot")
            pay_minor = _money_minor(pay["amount"], "rcrm_invalid_money")
            if pay_minor <= 0:
                _fail("rcrm_invalid_money")
            _range(pay["paid_at"], "rcrm_invalid_dates")

    return {
        "source": SOURCE,
        "scope": domain,
        "currency": currency,
        "source_timezone": source_timezone,
        "snapshot_at": snapshot_at,
        "pipelines": safe_pipelines,
        "stages": safe_stages,
        "deals": safe_deals,
    }


def _check_publication_target(root: Path, tenant: str, data: dict) -> None:
    root = Path(root)
    private = root / "private" / tenant
    if private.exists() or private.is_symlink():
        if private.is_symlink() or not private.is_dir():
            _fail("rcrm_publication_failed")
        _require_unused(root, tenant, private)
        binding = private / BINDING_FILE
        if binding.exists() or binding.is_symlink():
            cfg = load_retailcrm_settings(read_private_json(binding), loopback_http=True)
            if data["scope"] != cfg["scope"]:
                _fail("rcrm_account_mismatch")
            if data["currency"] != cfg["currency"]:
                _fail("rcrm_currency_mismatch")
            if data["source_timezone"] != cfg["source_timezone"]:
                _fail("rcrm_timezone_mismatch")

    existing_db = analytics_path(root, tenant)
    if existing_db.is_symlink():
        _fail("rcrm_publication_failed")
    if existing_db.is_file():
        with closing(
            sqlite3.connect(existing_db.absolute().as_uri() + "?mode=ro", uri=True, timeout=1)
        ) as con:
            con.execute("PRAGMA query_only=ON")
            row = con.execute("SELECT source FROM snapshot_info LIMIT 1").fetchone()
        if row is not None and row[0] != SOURCE:
            _fail("rcrm_tenant_in_use")


def publish_snapshot(root: Path, tenant: str, snapshot: dict) -> dict:
    """Validate and atomically publish a complete RetailCRM snapshot via core."""
    _valid_tenant(tenant)
    data = _validated(snapshot)
    failure = None
    result = None
    try:
        _check_publication_target(root, tenant, data)
        result = _publish_validated(root, tenant, data)
    except BridgeError as error:
        failure = error.code if error.code.startswith("rcrm_") else "rcrm_publication_failed"
    except (OSError, sqlite3.Error):
        failure = "rcrm_publication_failed"
    if failure is not None:
        raise BridgeError(failure)
    assert result is not None
    return result
