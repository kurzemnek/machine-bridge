"""Bounded YCLIENTS REST API v1/v2 adapter. Client/staff PII and tokens never enter errors/logs.

The transport contract, multi-branch visit attendance traversal, service cost summation,
visit payment extraction for Money Spine, and tenant binding rules are documented in
docs/YCLIENTS.md. Partner and user tokens travel exclusively in the Authorization header.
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

SOURCE = "yclients"
BINDING_FILE = "yclients.json"
CREDENTIALS_FILE = "yclients-auth.json"
DEFAULT_API_BASE = "https://api.yclients.com/api/v1"
ACCEPT_HEADER = "application/vnd.api.v2+json"
PAGE_COUNT = 200
TIMEOUT = 20
MAX_BODY = 8 * 1024 * 1024
MAX_TOTAL_BODY = 64 * 1024 * 1024
MAX_PAGES = 2002
MAX_GET_RETRIES = 2
MAX_PAYMENTS = 200_000
CURRENCIES = frozenset({"RUB", "USD", "EUR"})
VISIT_STAGES = (
    ("att_0", 10, "open"),
    ("att_2", 20, "open"),
    ("att_1", 30, "won"),
    ("att_neg1", 40, "lost"),
)
ATTENDANCE_STAGE = {
    0: ("att_0", "open"),
    2: ("att_2", "open"),
    1: ("att_1", "won"),
    -1: ("att_neg1", "lost"),
}
_FOREIGN_FILES = foreign_private_files(SOURCE)

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_IPV4 = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}\Z")
_API_PATH = re.compile(r"(?:/[A-Za-z0-9._-]+)*\Z")
_TOKEN = re.compile(r"[!\x23-\x2b\x2d-\x7e]{1,4096}\Z")  # Printable ASCII without space, '"' or ','.
_DIGITS = re.compile(r"[1-9][0-9]{0,18}\Z")
_BRANCH_PIPELINE = re.compile(r"branch_([1-9][0-9]{0,18})\Z")
_COMPOSITE_DEAL = re.compile(r"([1-9][0-9]{0,18}):([1-9][0-9]{0,18})\Z")
_PRINTABLE_REF = re.compile(r"[\x21-\x7e]{1,128}\Z")
_DATETIME = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})[ T]([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.([0-9]{1,6}))?(Z|[+-][0-9]{2}:?[0-9]{2})?\Z"
)

_SETTINGS_ALLOWED = frozenset({
    "version", "api_base", "company_id", "company_ids", "currency",
    "source_timezone", "scope",
})
_IDENTITY_FIELDS = ("company_ids", "scope", "currency", "source_timezone")

_SNAPSHOT_REQUIRED = frozenset({
    "source", "complete", "snapshot_at", "company_ids", "currency", "timezone",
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

_PII_RECORD_KEYS = (
    "client", "clients", "staff", "comment", "custom_fields", "short_link",
    "sms_before", "sms_now", "email_now", "activity_id", "bookform_id",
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
        raise BridgeError("yc_invalid_tenant")
    return tenant


def _printable(value, limit: int) -> bool:
    return (
        type(value) is str
        and 1 <= len(value) <= limit
        and value.isascii()
        and all(33 <= ord(char) <= 126 for char in value)
    )


def _token(value, code: str = "yc_invalid_credentials") -> str:
    if type(value) is not str or not _TOKEN.fullmatch(value):
        _fail(code)
    return value


def _integer(value, lower: int, upper: int, code: str) -> int:
    if type(value) is not int or not lower <= value <= upper:
        _fail(code)
    return value


def _host(value, code: str = "yc_invalid_base_url") -> str:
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


def _api_base(value, *, plain_loopback: bool = False, code: str = "yc_invalid_base_url") -> str:
    if not _printable(value, 2048) or "://" not in value or "?" in value or "#" in value:
        _fail(code)
    bad = False
    scheme = ""
    host_raw = None
    port = None
    path = ""
    try:
        parsed = urlsplit(value)
        scheme, port = parsed.scheme.lower(), parsed.port
        host_raw, path = parsed.hostname, parsed.path
        if (
            parsed.query
            or parsed.fragment
            or parsed.username is not None
            or parsed.password is not None
            or scheme not in ("https", "http")
            or (port is not None and not 1 <= port <= 65535)
        ):
            raise ValueError
    except ValueError:
        bad = True
    if bad:
        _fail(code)
    host = _host(host_raw, code)
    if scheme == "http" and not (plain_loopback and host == "127.0.0.1"):
        _fail(code)
    trimmed_path = path.rstrip("/")
    if not _API_PATH.fullmatch(trimmed_path) or ".." in trimmed_path.split("/"):
        _fail(code)
    if port is None or (scheme, port) in (("https", 443), ("http", 80)):
        origin = f"{scheme}://{host}"
    else:
        origin = f"{scheme}://{host}:{port}"
    return origin + trimmed_path


def _timezone(value, code: str = "yc_invalid_timezone") -> ZoneInfo:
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


def _normalize_company_ids(raw_ids, code: str = "yc_settings_invalid") -> tuple[list[int], str]:
    if type(raw_ids) is int:
        candidates = [raw_ids]
    elif type(raw_ids) in (list, tuple):
        if not 1 <= len(raw_ids) <= MAX_PIPELINES * 4:
            _fail(code)
        candidates = list(raw_ids)
    else:
        _fail(code)

    dedup: set[int] = set()
    for item in candidates:
        cid = _integer(item, 1, MAX_INTEGER, code)
        dedup.add(cid)
    sorted_ids = sorted(dedup)
    if not 1 <= len(sorted_ids) <= MAX_PIPELINES:
        _fail(code)
    scope = ",".join(str(cid) for cid in sorted_ids)
    if len(scope) > 253:
        _fail(code)
    return sorted_ids, scope


def _parse_scope(scope: str, code: str = "yc_settings_invalid") -> list[int]:
    if type(scope) is not str or not 1 <= len(scope) <= 253:
        _fail(code)
    parts = scope.split(",")
    if not 1 <= len(parts) <= MAX_PIPELINES:
        _fail(code)
    ids: list[int] = []
    prev = 0
    for part in parts:
        if not _DIGITS.fullmatch(part):
            _fail(code)
        cid = int(part)
        if cid > MAX_INTEGER or cid <= prev:
            _fail(code)
        prev = cid
        ids.append(cid)
    return ids


def _money_minor(value, code: str = "yc_invalid_money") -> int:
    bad = False
    minor = 0
    try:
        minor = _core_budget_minor(value)
    except BridgeError:
        bad = True
    if bad:
        _fail(code)
    return minor


def _range(epoch, code: str = "yc_invalid_dates") -> int:
    if type(epoch) is not int or not MIN_TIMESTAMP <= epoch < MAX_TIMESTAMP:
        _fail(code)
    return epoch


def _iso_utc_epoch(value, code: str = "yc_invalid_dates") -> int:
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


def _parse_datetime(value, zone: ZoneInfo, code: str = "yc_invalid_dates") -> int:
    """Parse YCLIENTS ISO-8601 (with offset) or naive local datetime to UTC Unix seconds."""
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


def _strip_record_pii_copy(raw_record: dict) -> dict:
    """Return an in-memory technical projection of a YCLIENTS record with all PII stripped."""
    # Drop client, staff, comment, services[].title, custom_fields immediately in memory.
    clean: dict = {
        "id": raw_record.get("id"),
        "company_id": raw_record.get("company_id"),
        "deleted": raw_record.get("deleted"),
        "attendance": raw_record.get("attendance"),
        "create_date": raw_record.get("create_date"),
        "last_change_date": raw_record.get("last_change_date"),
        "date": raw_record.get("date"),
        "paid_full": raw_record.get("paid_full"),
    }
    if "paid_amount" in raw_record:
        clean["paid_amount"] = raw_record["paid_amount"]
    if "payment_amount" in raw_record:
        clean["payment_amount"] = raw_record["payment_amount"]
    if "paid_date" in raw_record:
        clean["paid_date"] = raw_record["paid_date"]
    if "payment_date" in raw_record:
        clean["payment_date"] = raw_record["payment_date"]

    raw_services = raw_record.get("services")
    if raw_services is not None:
        if type(raw_services) is list:
            clean_services = []
            for svc in raw_services:
                if type(svc) is dict:
                    entry = {}
                    if "cost" in svc:
                        entry["cost"] = svc["cost"]
                    if "first_cost" in svc:
                        entry["first_cost"] = svc["first_cost"]
                    clean_services.append(entry)
                else:
                    clean_services.append(svc)
            clean["services"] = clean_services
        else:
            clean["services"] = raw_services

    for pii_key in _PII_RECORD_KEYS:
        clean.pop(pii_key, None)
    return clean


def _services_budget_minor(clean_record: dict) -> int:
    raw_services = clean_record.get("services")
    if raw_services is None:
        return 0
    if type(raw_services) is not list:
        _fail("yc_invalid_response")
    total_minor = 0
    for svc in raw_services:
        if type(svc) is not dict:
            _fail("yc_invalid_response")
        if "cost" in svc and svc["cost"] is not None:
            raw_cost = svc["cost"]
        elif "first_cost" in svc and svc["first_cost"] is not None:
            raw_cost = svc["first_cost"]
        else:
            _fail("yc_invalid_money")
        total_minor += _money_minor(raw_cost)
        if total_minor > MAX_INTEGER:
            _fail("yc_invalid_money")
    return total_minor


def _extract_record_payment(
    clean_record: dict,
    *,
    company_id: int,
    rec_id: int,
    attendance: int,
    budget_minor: int,
    created_at: int,
    last_change_at: int,
    has_last_change: bool,
    visit_date: int,
    zone: ZoneInfo,
    snapshot_ts: int | None,
) -> dict | None:
    """Return a validated Money Spine payment entry if real received money > 0 exists."""
    paid_full = clean_record.get("paid_full", 0)
    if paid_full is None:
        paid_full = 0
    if type(paid_full) is bool:
        is_paid_full = paid_full is True
    elif type(paid_full) is int:
        if paid_full not in (0, 1, -1):
            _fail("yc_invalid_response")
        is_paid_full = paid_full == 1
    else:
        _fail("yc_invalid_response")

    has_paid_amount = "paid_amount" in clean_record and clean_record["paid_amount"] is not None
    has_payment_amount = (
        "payment_amount" in clean_record and clean_record["payment_amount"] is not None
    )
    explicit_minor: int | None = None
    if has_paid_amount and has_payment_amount:
        m1 = _money_minor(clean_record["paid_amount"])
        m2 = _money_minor(clean_record["payment_amount"])
        if m1 != m2:
            _fail("yc_invalid_money")
        explicit_minor = m1
    elif has_paid_amount:
        explicit_minor = _money_minor(clean_record["paid_amount"])
    elif has_payment_amount:
        explicit_minor = _money_minor(clean_record["payment_amount"])

    if explicit_minor is not None and explicit_minor > 0:
        paid_minor = explicit_minor
    elif is_paid_full:
        paid_minor = budget_minor
    else:
        paid_minor = 0

    if paid_minor <= 0:
        return None

    raw_paid_date = clean_record.get("paid_date")
    if raw_paid_date in (None, ""):
        raw_paid_date = clean_record.get("payment_date")

    if raw_paid_date not in (None, ""):
        paid_at = _parse_datetime(raw_paid_date, zone)
    elif attendance == 1:
        paid_at = last_change_at if has_last_change else max(created_at, visit_date)
    else:
        paid_at = last_change_at

    if snapshot_ts is not None and paid_at > snapshot_ts:
        _fail("yc_invalid_dates")

    deal_ref = f"{company_id}:{rec_id}"
    return {
        "id": f"pay:{company_id}:{rec_id}",
        "deal": deal_ref,
        "kind": "payment",
        "amount": f"{paid_minor // 100}.{paid_minor % 100:02d}",
        "vat_mode": "none",
        "paid_at": paid_at,
    }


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
            failure = "yc_network_error"
        elif len(payload) > MAX_BODY:
            failure = "yc_response_too_large"
    except BridgeError as error:
        failure = error.code
    except Exception:
        failure = "yc_network_error"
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


def _json(payload: bytes) -> dict | list:
    bad = False
    value = None
    try:
        value = json.loads(
            payload,
            parse_float=Decimal,
            object_pairs_hook=_unique_pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()),
        )
        if type(value) not in (dict, list):
            raise ValueError
    except (ValueError, UnicodeError, RecursionError):
        bad = True
    if bad or value is None:
        raise BridgeError("yc_invalid_response")
    return value


def _auth_header(partner_token: str, user_token: str | None) -> str:
    if user_token is not None:
        return f"Bearer {partner_token}, User {user_token}"
    return f"Bearer {partner_token}"


class YClientsClient:
    """Bounded YCLIENTS REST API v1/v2 reader across one or more company branches."""

    def __init__(
        self,
        company_ids: list[int] | tuple[int, ...] | int,
        partner_token: str,
        *,
        user_token: str | None = None,
        api_base: str = DEFAULT_API_BASE,
        currency: str,
        timezone: str | None = None,
        source_timezone: str | None = None,
        transport=None,
        loopback_http: bool = False,
    ):
        if type(loopback_http) is not bool:
            _fail("yc_settings_invalid")
        plain = loopback_http or (transport is not None)
        self.api_base = _api_base(api_base, plain_loopback=plain)
        sorted_ids, scope = _normalize_company_ids(company_ids)
        self.company_ids = tuple(sorted_ids)
        self.scope = scope
        self._partner_token = _token(partner_token)
        self._user_token = None if user_token is None else _token(user_token)
        if type(currency) is not str or currency not in CURRENCIES:
            _fail("yc_unsupported_currency")
        self.currency = currency
        if timezone is not None and source_timezone is not None and timezone != source_timezone:
            _fail("yc_settings_invalid")
        tz_name = timezone if timezone is not None else source_timezone
        self.zone = _timezone(tz_name)
        self.transport = transport or _stdlib_transport
        self._received = 0

    def __repr__(self) -> str:
        return f"<YClientsClient company_ids={list(self.company_ids)!r}>"

    def _get(self, path: str, params: dict | None = None) -> dict | list:
        url = f"{self.api_base}{path}"
        if params:
            query = urlencode(params)
            if query:
                url = f"{url}?{query}"
        headers = {
            "Authorization": _auth_header(self._partner_token, self._user_token),
            "Accept": ACCEPT_HEADER,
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
                if req_error != "yc_network_error" or retries >= MAX_GET_RETRIES:
                    raise BridgeError(req_error)
                time.sleep(0.25 * 2 ** retries)
                retries += 1
                continue

            self._received += len(payload)
            if self._received > MAX_TOTAL_BODY:
                raise BridgeError("yc_snapshot_too_large")
            if 300 <= status <= 399:
                raise BridgeError("yc_redirect_rejected")
            if status == 429 or 500 <= status <= 599:
                if retries < MAX_GET_RETRIES:
                    time.sleep(0.25 * 2 ** retries)
                    retries += 1
                    continue
                raise BridgeError("yc_temporarily_unavailable")
            if status == 401:
                raise BridgeError("yc_authorization_failed")
            if status == 403:
                raise BridgeError("yc_access_denied")
            if status == 400:
                raise BridgeError("yc_api_error")
            if status != 200:
                raise BridgeError("yc_http_error")
            return _json(payload)

    def _branch_records(self, company_id: int) -> list[dict]:
        """Paginate GET <api_base>/records/<company_id>?count=200&page=1..N (v2 or v1)."""
        declared_total: int | None = None
        envelope_mode: str | None = None  # 'v2_counted', 'v2_uncounted', 'v1_list'
        raw_count = 0
        sanitized_records: list[dict] = []

        for page in range(1, MAX_PAGES + 1):
            document = self._get(
                f"/records/{company_id}",
                {"count": PAGE_COUNT, "page": page},
            )
            if type(document) is dict:
                success = document.get("success")
                if success is False:
                    _fail("yc_api_error")
                if success is not True:
                    _fail("yc_invalid_response")
                batch = document.get("data")
                if type(batch) is not list or len(batch) > PAGE_COUNT:
                    _fail("yc_invalid_response")
                if not all(type(item) is dict for item in batch):
                    _fail("yc_invalid_response")

                meta = document.get("meta")
                total_count = None
                if meta not in (None, [], {}):
                    if type(meta) is not dict:
                        _fail("yc_invalid_response")
                    if "total_count" in meta and meta["total_count"] is not None:
                        total_count = meta["total_count"]
                        if type(total_count) is not int or total_count < 0:
                            _fail("yc_invalid_response")
                        if total_count > MAX_LEADS:
                            _fail("yc_snapshot_too_large")

                if total_count is not None:
                    if envelope_mode is None:
                        envelope_mode = "v2_counted"
                        declared_total = total_count
                    elif envelope_mode != "v2_counted":
                        _fail("yc_incomplete_snapshot")
                    elif total_count != declared_total:
                        _fail("yc_incomplete_snapshot")
                else:
                    if envelope_mode == "v2_counted":
                        _fail("yc_incomplete_snapshot")
                    if envelope_mode == "v1_list":
                        _fail("yc_invalid_response")
                    envelope_mode = "v2_uncounted"
            elif type(document) is list:
                if envelope_mode is not None and envelope_mode != "v1_list":
                    _fail("yc_invalid_response")
                envelope_mode = "v1_list"
                if len(document) > PAGE_COUNT or not all(type(item) is dict for item in document):
                    _fail("yc_invalid_response")
                batch = document
            else:
                _fail("yc_invalid_response")

            if envelope_mode == "v2_counted":
                assert declared_total is not None
                if declared_total == 0:
                    if batch:
                        _fail("yc_incomplete_snapshot")
                    break
                if not batch and raw_count < declared_total:
                    _fail("yc_incomplete_snapshot")

            for raw_item in batch:
                sanitized_records.append(_strip_record_pii_copy(raw_item))
            raw_count += len(batch)
            if raw_count > MAX_LEADS:
                _fail("yc_snapshot_too_large")

            if envelope_mode == "v2_counted":
                assert declared_total is not None
                if raw_count > declared_total:
                    _fail("yc_incomplete_snapshot")
                if raw_count == declared_total:
                    break
            else:
                if len(batch) < PAGE_COUNT:
                    break
        else:
            _fail("yc_page_limit")

        if envelope_mode == "v2_counted" and raw_count != declared_total:
            _fail("yc_incomplete_snapshot")
        return sanitized_records

    def fetch_snapshot(self) -> dict:
        """Traverse all bound branches into a complete PII-free vitrine snapshot."""
        self._received = 0
        snapshot_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        pipelines = [
            {
                "id": f"branch_{cid}",
                "stages": [
                    {"id": sid, "sort_order": order, "outcome": outcome}
                    for sid, order, outcome in VISIT_STAGES
                ],
            }
            for cid in self.company_ids
        ]

        deals: list[dict] = []
        payments: list[dict] = []
        seen_deals: set[str] = set()
        total_budget_minor = 0
        total_paid_minor = 0

        for cid in self.company_ids:
            pipeline_id = f"branch_{cid}"
            branch_records = self._branch_records(cid)
            for clean in branch_records:
                rec_id = _integer(clean.get("id"), 1, MAX_INTEGER, "yc_invalid_response")
                rec_company = clean.get("company_id")
                if rec_company is not None:
                    if type(rec_company) is not int or rec_company != cid:
                        _fail("yc_company_mismatch")
                deal_id = f"{cid}:{rec_id}"
                if deal_id in seen_deals:
                    _fail("yc_duplicate_id")
                seen_deals.add(deal_id)

                deleted = clean.get("deleted", False)
                if deleted not in (False, True, 0, 1, None):
                    _fail("yc_invalid_response")
                if deleted is True or deleted == 1:
                    continue

                if len(deals) >= MAX_LEADS:
                    _fail("yc_snapshot_too_large")

                attendance = clean.get("attendance")
                if type(attendance) is not int or attendance not in ATTENDANCE_STAGE:
                    _fail("yc_invalid_response")
                stage_id, outcome = ATTENDANCE_STAGE[attendance]

                created_at = _parse_datetime(clean.get("create_date"), self.zone)
                raw_last_change = clean.get("last_change_date")
                has_last_change = raw_last_change not in (None, "")
                last_change_at = (
                    _parse_datetime(raw_last_change, self.zone) if has_last_change else created_at
                )
                visit_date = _parse_datetime(clean.get("date"), self.zone)

                updated_at = max(
                    created_at,
                    last_change_at,
                    visit_date if outcome != "open" else created_at,
                )
                if outcome == "open":
                    closed_at = None
                elif outcome == "won":
                    closed_at = max(created_at, visit_date)
                else:
                    closed_at = max(created_at, last_change_at)

                minor = _services_budget_minor(clean)
                total_budget_minor += minor
                if total_budget_minor > MAX_INTEGER:
                    _fail("yc_invalid_money")

                deals.append({
                    "id": deal_id,
                    "pipeline_id": pipeline_id,
                    "stage_id": stage_id,
                    "created_at": created_at,
                    "updated_at": updated_at,
                    "closed_at": closed_at,
                    "budget_minor": minor,
                })

                payment = _extract_record_payment(
                    clean,
                    company_id=cid,
                    rec_id=rec_id,
                    attendance=attendance,
                    budget_minor=minor,
                    created_at=created_at,
                    last_change_at=last_change_at,
                    has_last_change=has_last_change,
                    visit_date=visit_date,
                    zone=self.zone,
                    snapshot_ts=None,
                )
                if payment is not None:
                    pay_minor = _money_minor(payment["amount"])
                    total_paid_minor += pay_minor
                    if total_paid_minor > MAX_INTEGER:
                        _fail("yc_invalid_money")
                    if len(payments) >= MAX_PAYMENTS:
                        _fail("yc_snapshot_too_large")
                    payments.append(payment)

        deals.sort(key=lambda d: tuple(int(part) for part in d["id"].split(":")))
        return {
            "source": SOURCE,
            "complete": True,
            "snapshot_at": snapshot_at,
            "company_ids": list(self.company_ids),
            "scope": self.scope,
            "currency": self.currency,
            "timezone": self.zone.key,
            "pipelines": pipelines,
            "deals": deals,
            "payments": payments,
        }


def _branch_key_to_id(key) -> int:
    if type(key) is int:
        return _integer(key, 1, MAX_INTEGER, "yc_settings_invalid")
    if type(key) is str:
        if _DIGITS.fullmatch(key):
            return _integer(int(key), 1, MAX_INTEGER, "yc_settings_invalid")
        match = _BRANCH_PIPELINE.fullmatch(key)
        if match is not None:
            return _integer(int(match.group(1)), 1, MAX_INTEGER, "yc_settings_invalid")
    _fail("yc_settings_invalid")
    return 0


def extract_yclients_spine(
    records_by_branch,
    *,
    currency: str,
    source_timezone: str,
    snapshot_at: str,
    scope: str,
) -> dict:
    """Extract verified YCLIENTS visit payments (> 0) into a Money Spine v1 payload."""
    if type(currency) is not str or currency not in CURRENCIES:
        _fail("yc_unsupported_currency")
    zone = _timezone(source_timezone)
    snapshot_ts = _iso_utc_epoch(snapshot_at)
    allowed_branches = set(_parse_scope(scope, "yc_settings_invalid"))

    payments: list[dict] = []
    seen_payment_ids: set[str] = set()
    total_paid_minor = 0

    if type(records_by_branch) is dict and records_by_branch.get("source") == SOURCE:
        snap_cids = records_by_branch.get("company_ids")
        if snap_cids is not None:
            norm_cids, norm_scope = _normalize_company_ids(snap_cids, "yc_invalid_snapshot")
            if norm_scope != scope or set(norm_cids) != allowed_branches:
                _fail("yc_company_mismatch")
        snap_currency = records_by_branch.get("currency")
        if snap_currency is not None and snap_currency != currency:
            _fail("yc_currency_mismatch")
        raw_list = records_by_branch.get("payments", [])
        if type(raw_list) is not list:
            _fail("yc_invalid_snapshot")
        for entry in raw_list:
            if type(entry) is not dict or set(entry) != _PAYMENT_FIELDS:
                _fail("yc_invalid_snapshot")
            pay_id = entry["id"]
            if type(pay_id) is not str or not _PRINTABLE_REF.fullmatch(pay_id):
                _fail("yc_invalid_snapshot")
            if pay_id in seen_payment_ids:
                _fail("yc_duplicate_id")
            seen_payment_ids.add(pay_id)
            deal_id = entry["deal"]
            match = _COMPOSITE_DEAL.fullmatch(deal_id) if type(deal_id) is str else None
            if match is None:
                _fail("yc_invalid_snapshot")
            cid = int(match.group(1))
            if cid not in allowed_branches:
                _fail("yc_company_mismatch")
            if entry["kind"] != "payment" or entry["vat_mode"] != "none":
                _fail("yc_invalid_snapshot")
            minor = _money_minor(entry["amount"])
            if minor <= 0:
                _fail("yc_invalid_money")
            paid_at = _range(entry["paid_at"])
            if paid_at > snapshot_ts:
                _fail("yc_invalid_dates")
            total_paid_minor += minor
            if total_paid_minor > MAX_INTEGER:
                _fail("yc_invalid_money")
            if len(seen_payment_ids) > MAX_PAYMENTS:
                _fail("yc_snapshot_too_large")
            payments.append({
                "id": pay_id,
                "deal": deal_id,
                "kind": "payment",
                "amount": f"{minor // 100}.{minor % 100:02d}",
                "vat_mode": "none",
                "paid_at": paid_at,
            })
    else:
        grouped_batches: list[tuple[int, list]] = []
        if type(records_by_branch) is dict:
            for branch_key, branch_payload in records_by_branch.items():
                cid = _branch_key_to_id(branch_key)
                if cid not in allowed_branches:
                    _fail("yc_company_mismatch")
                if type(branch_payload) is dict and "data" in branch_payload:
                    if branch_payload.get("success") is False:
                        _fail("yc_api_error")
                    raw_records = branch_payload["data"]
                else:
                    raw_records = branch_payload
                if type(raw_records) is not list:
                    _fail("yc_invalid_response")
                grouped_batches.append((cid, raw_records))
        elif type(records_by_branch) is list:
            for item in records_by_branch:
                if type(item) is not dict:
                    _fail("yc_invalid_response")
                raw_cid = item.get("company_id")
                if type(raw_cid) is not int or not 1 <= raw_cid <= MAX_INTEGER:
                    _fail("yc_invalid_response")
                if raw_cid not in allowed_branches:
                    _fail("yc_company_mismatch")
                grouped_batches.append((raw_cid, [item]))
        else:
            _fail("yc_invalid_response")

        seen_deals: set[str] = set()
        raw_total_records = 0
        for cid, raw_records in sorted(grouped_batches, key=lambda pair: pair[0]):
            for raw_rec in raw_records:
                if type(raw_rec) is not dict:
                    _fail("yc_invalid_response")
                raw_total_records += 1
                if raw_total_records > MAX_LEADS:
                    _fail("yc_snapshot_too_large")
                clean = _strip_record_pii_copy(raw_rec)
                rec_id = _integer(clean.get("id"), 1, MAX_INTEGER, "yc_invalid_response")
                rec_company = clean.get("company_id")
                if rec_company is not None:
                    if type(rec_company) is not int or rec_company != cid:
                        _fail("yc_company_mismatch")
                deal_id = f"{cid}:{rec_id}"
                if deal_id in seen_deals:
                    _fail("yc_duplicate_id")
                seen_deals.add(deal_id)

                deleted = clean.get("deleted", False)
                if deleted not in (False, True, 0, 1, None):
                    _fail("yc_invalid_response")
                if deleted is True or deleted == 1:
                    continue

                attendance = clean.get("attendance")
                if type(attendance) is not int or attendance not in ATTENDANCE_STAGE:
                    _fail("yc_invalid_response")

                created_at = _parse_datetime(clean.get("create_date"), zone)
                raw_last_change = clean.get("last_change_date")
                has_last_change = raw_last_change not in (None, "")
                last_change_at = (
                    _parse_datetime(raw_last_change, zone) if has_last_change else created_at
                )
                visit_date = _parse_datetime(clean.get("date"), zone)
                budget_minor = _services_budget_minor(clean)

                payment = _extract_record_payment(
                    clean,
                    company_id=cid,
                    rec_id=rec_id,
                    attendance=attendance,
                    budget_minor=budget_minor,
                    created_at=created_at,
                    last_change_at=last_change_at,
                    has_last_change=has_last_change,
                    visit_date=visit_date,
                    zone=zone,
                    snapshot_ts=snapshot_ts,
                )
                if payment is not None:
                    if payment["id"] in seen_payment_ids:
                        _fail("yc_duplicate_id")
                    seen_payment_ids.add(payment["id"])
                    minor = _money_minor(payment["amount"])
                    total_paid_minor += minor
                    if total_paid_minor > MAX_INTEGER:
                        _fail("yc_invalid_money")
                    if len(seen_payment_ids) > MAX_PAYMENTS:
                        _fail("yc_snapshot_too_large")
                    payments.append(payment)

    payload = {
        "format": "machine-bridge.money-spine",
        "version": 1,
        "source": SOURCE,
        "scope": scope,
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


def load_yclients_settings(value: dict, *, loopback_http: bool = False) -> dict:
    """Validate and normalize a private YCLIENTS binding document (`yclients.json`)."""
    if type(loopback_http) is not bool or type(value) is not dict:
        _fail("yc_settings_invalid")
    keys = set(value)
    if not {"version", "currency", "source_timezone"} <= keys or not keys <= _SETTINGS_ALLOWED:
        _fail("yc_settings_invalid")
    version = value.get("version")
    if type(version) is not int or version != 1:
        _fail("yc_settings_invalid")

    has_single = "company_id" in value
    has_multi = "company_ids" in value
    if has_single == has_multi:
        _fail("yc_settings_invalid")
    raw_cids = value["company_id"] if has_single else value["company_ids"]
    sorted_ids, scope = _normalize_company_ids(raw_cids, "yc_settings_invalid")

    if "scope" in value:
        if type(value["scope"]) is not str or value["scope"] != scope:
            _fail("yc_settings_invalid")

    api_base = _api_base(
        value.get("api_base", DEFAULT_API_BASE),
        plain_loopback=loopback_http,
    )
    currency = value["currency"]
    if type(currency) is not str or currency not in CURRENCIES:
        _fail("yc_unsupported_currency")
    zone = _timezone(value["source_timezone"])

    return {
        "version": 1,
        "api_base": api_base,
        "company_ids": sorted_ids,
        "scope": scope,
        "currency": currency,
        "source_timezone": zone.key,
    }


def _credential_document(credentials: dict) -> dict:
    if type(credentials) is not dict:
        _fail("yc_invalid_credentials")
    keys = set(credentials)
    if not {"version", "partner_token"} <= keys or not keys <= {
        "version", "partner_token", "user_token",
    }:
        _fail("yc_invalid_credentials")
    version = credentials.get("version")
    if type(version) is not int or version != 1:
        _fail("yc_invalid_credentials")
    partner = _token(credentials["partner_token"], "yc_invalid_credentials")
    raw_user = credentials.get("user_token")
    doc: dict = {"version": 1, "partner_token": partner}
    if raw_user is not None:
        doc["user_token"] = _token(raw_user, "yc_invalid_credentials")
    return doc


def _require_unused(root: Path, tenant: str, private: Path) -> None:
    if any((private / name).exists() or (private / name).is_symlink() for name in _FOREIGN_FILES):
        _fail("yc_tenant_in_use")
    runtime_file = private / "runtime.json"
    if runtime_file.exists() or runtime_file.is_symlink():
        failure = None
        try:
            mode = read_private_json(runtime_file).get("mode")
            if mode != SOURCE:
                failure = "yc_tenant_in_use"
        except BridgeError as error:
            failure = error.code
        if failure is not None:
            raise BridgeError(failure)


def bind_yclients(
    root: Path,
    tenant: str,
    settings: dict,
    credentials: dict,
    *,
    update: bool = False,
    loopback_http: bool = False,
) -> dict:
    """Trusted setup: pin YCLIENTS company branch(es) and store private tokens (`0600`)."""
    if type(update) is not bool or type(loopback_http) is not bool:
        _fail("yc_settings_invalid")
    _valid_tenant(tenant)
    normalized = load_yclients_settings(settings, loopback_http=loopback_http)
    cred_doc = _credential_document(credentials)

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
                _fail("yc_publication_failed")
            if existing_db.is_file():
                with closing(
                    sqlite3.connect(existing_db.absolute().as_uri() + "?mode=ro", uri=True, timeout=1)
                ) as con:
                    con.execute("PRAGMA query_only=ON")
                    row = con.execute("SELECT source FROM snapshot_info LIMIT 1").fetchone()
                if row is not None and row[0] != SOURCE:
                    _fail("yc_tenant_in_use")

            if binding.exists() or binding.is_symlink():
                current = load_yclients_settings(
                    read_private_json(binding),
                    loopback_http=loopback_http,
                )
                if (
                    any(current[key] != normalized[key] for key in _IDENTITY_FIELDS)
                    or (not update and current != normalized)
                ):
                    _fail("yc_binding_mismatch")
            else:
                if existing_db.exists() or auth.exists() or auth.is_symlink():
                    _fail("yc_tenant_in_use")

            write_private_json(auth, cred_doc)
            write_private_json(binding, normalized)
    except BridgeError as error:
        failure = error.code
    except (OSError, sqlite3.Error):
        failure = "yc_storage_error"
    if failure is not None:
        raise BridgeError(failure)
    return {
        "ok": True,
        "bound": True,
        "tenant": tenant,
        "company_ids": list(normalized["company_ids"]),
        "scope": normalized["scope"],
        "currency": normalized["currency"],
        "has_user_token": "user_token" in cred_doc,
    }


def sync_yclients(
    root: Path,
    tenant: str,
    *,
    transport=None,
    loopback_http: bool = False,
    _locked: bool = False,
) -> dict:
    """Fetch a complete YCLIENTS snapshot across bound branches and publish atomically."""
    if type(loopback_http) is not bool or type(_locked) is not bool:
        _fail("yc_settings_invalid")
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
            _fail("yc_not_bound")

        guard = nullcontext() if _locked else _lock(private)
        with guard:
            _require_unused(root, tenant, private)
            plain = loopback_http or (transport is not None)
            settings = load_yclients_settings(read_private_json(binding), loopback_http=plain)
            cred_doc = _credential_document(read_private_json(auth))
            client = YClientsClient(
                settings["company_ids"],
                cred_doc["partner_token"],
                user_token=cred_doc.get("user_token"),
                api_base=settings["api_base"],
                currency=settings["currency"],
                timezone=settings["source_timezone"],
                transport=transport,
                loopback_http=loopback_http,
            )
            snapshot = client.fetch_snapshot()
            if snapshot["scope"] != settings["scope"]:
                _fail("yc_company_mismatch")
            result = publish_snapshot(root, tenant, snapshot)
    except BridgeError as error:
        failure = error.code
    if failure is not None:
        raise BridgeError(failure)
    assert result is not None
    return result


def _validated(snapshot: dict) -> dict:
    if type(snapshot) is not dict:
        _fail("yc_invalid_snapshot")
    keys = set(snapshot)
    if not _SNAPSHOT_REQUIRED <= keys or not keys <= (_SNAPSHOT_REQUIRED | _SNAPSHOT_OPTIONAL):
        _fail("yc_invalid_snapshot")
    if snapshot["complete"] is not True:
        _fail("yc_incomplete_snapshot")
    if snapshot["source"] != SOURCE:
        _fail("yc_invalid_snapshot")

    raw_cids = snapshot["company_ids"]
    if type(raw_cids) is not list:
        _fail("yc_invalid_snapshot")
    sorted_ids, scope = _normalize_company_ids(raw_cids, "yc_invalid_snapshot")
    if raw_cids != sorted_ids:
        _fail("yc_invalid_snapshot")
    if "scope" in snapshot and snapshot["scope"] != scope:
        _fail("yc_invalid_snapshot")

    snapshot_at = snapshot["snapshot_at"]
    _iso_utc_epoch(snapshot_at, "yc_invalid_dates")

    currency = snapshot["currency"]
    source_timezone = snapshot["timezone"]
    if type(currency) is not str or currency not in CURRENCIES:
        _fail("yc_unsupported_currency")
    _timezone(source_timezone, "yc_invalid_timezone")

    pipelines = snapshot["pipelines"]
    deals = snapshot["deals"]
    if type(pipelines) is not list or type(deals) is not list:
        _fail("yc_invalid_snapshot")
    if len(pipelines) > MAX_PIPELINES or len(deals) > MAX_LEADS:
        _fail("yc_snapshot_too_large")

    expected_pipelines = [f"branch_{cid}" for cid in sorted_ids]
    expected_stage_tuples = list(VISIT_STAGES)

    safe_pipelines: list[str] = []
    safe_stages: list[tuple[str, str, int, str]] = []
    safe_deals: list[tuple[str, str, str, int, int, int | None, int]] = []
    seen_pipelines: set[str] = set()
    seen_stages: set[tuple[str, str]] = set()
    seen_deals: set[str] = set()
    outcomes: dict[tuple[str, str], str] = {}

    for pipeline in pipelines:
        if type(pipeline) is not dict or set(pipeline) != _PIPELINE_FIELDS:
            _fail("yc_invalid_snapshot")
        pipeline_id = pipeline["id"]
        if type(pipeline_id) is not str or not _BRANCH_PIPELINE.fullmatch(pipeline_id):
            _fail("yc_invalid_snapshot")
        if pipeline_id in seen_pipelines:
            _fail("yc_duplicate_id")
        seen_pipelines.add(pipeline_id)
        stages = pipeline["stages"]
        if type(stages) is not list or not 1 <= len(stages) <= MAX_STAGES_PER_PIPELINE:
            _fail("yc_invalid_snapshot")
        safe_pipelines.append(pipeline_id)
        parsed_stages: list[tuple[str, int, str]] = []
        for stage in stages:
            if type(stage) is not dict or set(stage) != _STAGE_FIELDS:
                _fail("yc_invalid_snapshot")
            stage_id = stage["id"]
            if type(stage_id) is not str or not _PRINTABLE_REF.fullmatch(stage_id):
                _fail("yc_invalid_snapshot")
            if (pipeline_id, stage_id) in seen_stages:
                _fail("yc_duplicate_id")
            seen_stages.add((pipeline_id, stage_id))
            order = _integer(stage["sort_order"], 0, 1_000_000_000, "yc_invalid_snapshot")
            outcome = stage["outcome"]
            if outcome not in ("open", "won", "lost"):
                _fail("yc_invalid_snapshot")
            outcomes[(pipeline_id, stage_id)] = outcome
            safe_stages.append((pipeline_id, stage_id, order, outcome))
            parsed_stages.append((stage_id, order, outcome))
        if parsed_stages != expected_stage_tuples:
            _fail("yc_invalid_snapshot")

    if safe_pipelines != expected_pipelines:
        _fail("yc_company_mismatch")

    total_minor = 0
    for deal in deals:
        if type(deal) is not dict or set(deal) != _DEAL_FIELDS:
            _fail("yc_invalid_snapshot")
        deal_id = deal["id"]
        match = _COMPOSITE_DEAL.fullmatch(deal_id) if type(deal_id) is str else None
        if match is None:
            _fail("yc_invalid_snapshot")
        cid, rid = int(match.group(1)), int(match.group(2))
        if not (1 <= cid <= MAX_INTEGER and 1 <= rid <= MAX_INTEGER):
            _fail("yc_invalid_snapshot")
        if deal_id in seen_deals:
            _fail("yc_duplicate_id")
        seen_deals.add(deal_id)
        pipeline_id = deal["pipeline_id"]
        stage_id = deal["stage_id"]
        if type(pipeline_id) is not str or type(stage_id) is not str:
            _fail("yc_invalid_snapshot")
        if pipeline_id != f"branch_{cid}":
            _fail("yc_broken_reference")
        outcome = outcomes.get((pipeline_id, stage_id))
        if outcome is None:
            _fail("yc_broken_reference")
        created = _range(deal["created_at"], "yc_invalid_dates")
        updated = _range(deal["updated_at"], "yc_invalid_dates")
        closed = deal["closed_at"]
        if closed is not None:
            if outcome == "open":
                _fail("yc_invalid_dates")
            closed = _range(closed, "yc_invalid_dates")
        if updated < created or (closed is not None and not created <= closed <= updated):
            _fail("yc_invalid_dates")
        minor = _integer(deal["budget_minor"], 0, MAX_INTEGER, "yc_invalid_money")
        total_minor += minor
        if total_minor > MAX_INTEGER:
            _fail("yc_invalid_money")
        safe_deals.append((deal_id, pipeline_id, stage_id, created, updated, closed, minor))

    if "payments" in snapshot:
        raw_payments = snapshot["payments"]
        if type(raw_payments) is not list:
            _fail("yc_invalid_snapshot")
        if len(raw_payments) > MAX_PAYMENTS:
            _fail("yc_snapshot_too_large")
        seen_pay_ids: set[str] = set()
        for pay in raw_payments:
            if type(pay) is not dict or set(pay) != _PAYMENT_FIELDS:
                _fail("yc_invalid_snapshot")
            pid = pay["id"]
            if type(pid) is not str or not _PRINTABLE_REF.fullmatch(pid):
                _fail("yc_invalid_snapshot")
            if pid in seen_pay_ids:
                _fail("yc_duplicate_id")
            seen_pay_ids.add(pid)
            did = pay["deal"]
            if type(did) is not str or did not in seen_deals:
                _fail("yc_broken_reference")
            if pay["kind"] != "payment" or pay["vat_mode"] != "none":
                _fail("yc_invalid_snapshot")
            pay_minor = _money_minor(pay["amount"], "yc_invalid_money")
            if pay_minor <= 0:
                _fail("yc_invalid_money")
            _range(pay["paid_at"], "yc_invalid_dates")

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


def _check_publication_target(root: Path, tenant: str, data: dict) -> None:
    root = Path(root)
    private = root / "private" / tenant
    if private.exists() or private.is_symlink():
        if private.is_symlink() or not private.is_dir():
            _fail("yc_publication_failed")
        _require_unused(root, tenant, private)
        binding = private / BINDING_FILE
        if binding.exists() or binding.is_symlink():
            cfg = load_yclients_settings(read_private_json(binding), loopback_http=True)
            if data["scope"] != cfg["scope"]:
                _fail("yc_company_mismatch")
            if data["currency"] != cfg["currency"]:
                _fail("yc_currency_mismatch")
            if data["source_timezone"] != cfg["source_timezone"]:
                _fail("yc_timezone_mismatch")

    existing_db = analytics_path(root, tenant)
    if existing_db.is_symlink():
        _fail("yc_publication_failed")
    if existing_db.is_file():
        with closing(
            sqlite3.connect(existing_db.absolute().as_uri() + "?mode=ro", uri=True, timeout=1)
        ) as con:
            con.execute("PRAGMA query_only=ON")
            row = con.execute("SELECT source FROM snapshot_info LIMIT 1").fetchone()
        if row is not None and row[0] != SOURCE:
            _fail("yc_tenant_in_use")


def publish_snapshot(root: Path, tenant: str, snapshot: dict) -> dict:
    """Validate and atomically publish a complete YCLIENTS snapshot via core."""
    _valid_tenant(tenant)
    data = _validated(snapshot)
    failure = None
    result = None
    try:
        _check_publication_target(root, tenant, data)
        result = _publish_validated(root, tenant, data)
    except BridgeError as error:
        failure = error.code if error.code.startswith("yc_") else "yc_publication_failed"
    except (OSError, sqlite3.Error):
        failure = "yc_publication_failed"
    if failure is not None:
        raise BridgeError(failure)
    assert result is not None
    return result
