"""Bounded Мегаплан REST API v3 adapter. Source bodies and tokens never enter errors/logs.

The transport contract, cursor pagination (`pageAfter`), DateTime/Money object
envelopes, outcome overrides, and Money Spine extraction rules are documented
in docs/MEGAPLAN.md. This module is POSIX-only because tenant state and
publication serialization use flock.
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
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .core import (
    MAX_INTEGER, MAX_LEADS, MAX_PIPELINES, MAX_STAGES_PER_PIPELINE, MAX_TIMESTAMP,
    MIN_TIMESTAMP, _TIMEZONES, _UTC_TIME, _budget_minor as _core_budget_minor,
    _publish_validated, _tenant, analytics_path, foreign_private_files,
    private_directory,
)
from .errors import BridgeError
from .private_files import read_private_json, write_private_json

SOURCE = "megaplan"
BINDING_FILE = "megaplan.json"
CREDENTIALS_FILE = "megaplan-auth.json"
TIMEOUT = 20
MAX_BODY = 8 * 1024 * 1024
MAX_TOTAL_BODY = 64 * 1024 * 1024
MAX_PAGES = 2002
PAGE_LIMIT = 100
MAX_PAGE_ITEMS = 1000
MAX_RAW_PAYMENTS = 200_000
MAX_GET_RETRIES = 2
CURRENCIES = frozenset({"RUB", "USD", "EUR"})
OUTCOMES = ("won", "lost", "open")

_WON_SEMANTICS = frozenset({"positive", "win", "won", "success"})
_LOST_SEMANTICS = frozenset({"negative", "lose", "lost", "cancel", "failure"})
_OPEN_SEMANTICS = frozenset({"initial", "intermediate", "regular", "open"})
_PROGRAM_TYPES = frozenset({"Program", "DealProgram"})
_STATE_TYPES = frozenset({"ProgramState", "DealProgramState", "State"})
_INVOICE_TYPES = frozenset({"Invoice", "Payment", "DealPayment"})

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_IPV4 = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}\Z")
_POSITIVE_DIGITS = re.compile(r"[1-9][0-9]{0,18}\Z")
_NONNEG_DIGITS = re.compile(r"(?:0|[1-9][0-9]{0,18})\Z")
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}\Z")
_ISO_DATETIME = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.([0-9]{1,6}))?(Z|[+-][0-9]{2}:?[0-9]{2})\Z"
)
_ISO_DATE = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})\Z")

_SETTINGS_REQUIRED = frozenset({"version", "account_url", "currency", "source_timezone"})
_SETTINGS_OPTIONAL = frozenset({"outcomes", "domain", "scope"})
_CREDENTIALS_FIELDS = frozenset({"version", "account_url", "access_token"})
_IDENTITY_FIELDS = ("account_url", "domain", "scope", "currency", "source_timezone")
_SNAPSHOT_REQUIRED = frozenset({
    "source", "complete", "snapshot_at", "currency", "timezone", "pipelines", "deals",
})
_SNAPSHOT_OPTIONAL = frozenset({"domain", "scope"})
_PIPELINE_FIELDS = frozenset({"id", "stages"})
_STAGE_FIELDS = frozenset({"id", "sort_order", "outcome"})
_DEAL_FIELDS = frozenset({
    "id", "pipeline_id", "stage_id", "created_at", "updated_at", "closed_at", "budget_minor",
})
_FOREIGN_FILES = foreign_private_files(SOURCE)


def _fail(code: str):
    raise BridgeError(code)


def _printable(value, limit: int) -> bool:
    return (type(value) is str and 1 <= len(value) <= limit and value.isascii()
            and all(33 <= ord(char) <= 126 for char in value))


def _credential(value, code: str = "mp_invalid_credentials") -> str:
    if not _printable(value, 16384):
        _fail(code)
    return value


def _host(value, code: str = "mp_invalid_account_url") -> str:
    """Normalize a bare DNS name or IPv4 literal; reject everything else."""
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
    """Split a configured URL or bare host into (scheme, host, port, path, query)."""
    if not _printable(value, 2048):
        _fail(code)
    bad = False
    scheme = host = port = path = query = None
    try:
        if "://" in value:
            parsed = urlsplit(value)
            scheme, port = parsed.scheme.lower(), parsed.port
            host, path, query = parsed.hostname, parsed.path, parsed.query
            if parsed.fragment or parsed.username is not None or parsed.password is not None:
                bad = True
        else:
            if any(char in value for char in "/?#@:"):
                bad = True
            else:
                scheme, host, port, path, query = "https", value, None, "", ""
        if not bad and (scheme not in ("https", "http")
                        or (port is not None and not 1 <= port <= 65535)):
            bad = True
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
    # Plain HTTP is permitted exclusively on 127.0.0.1 when loopback_http or
    # an explicit test transport is active.
    if scheme == "http" and not (allowed and host == "127.0.0.1"):
        _fail(code)


def _account_url(value, *, plain_loopback: bool = False,
                 code: str = "mp_invalid_account_url") -> tuple[str, str]:
    if type(value) is str and ("?" in value or "#" in value):
        _fail(code)
    scheme, host, port, path, query = _url(value, code)
    if path not in ("", "/") or query:
        _fail(code)
    _plain(scheme, host, code, plain_loopback)
    return _origin(scheme, host, port), host


def _timezone(value, code: str = "mp_invalid_timezone") -> ZoneInfo:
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


def _identifier(value, code: str = "mp_invalid_response") -> str:
    if type(value) is int:
        if not 0 <= value <= MAX_INTEGER:
            _fail(code)
        return str(value)
    if type(value) is str:
        if _NONNEG_DIGITS.fullmatch(value):
            number = int(value)
            if number > MAX_INTEGER:
                _fail(code)
            return str(number)
        if _IDENTIFIER.fullmatch(value):
            return value
    _fail(code)
    return ""


def _deal_id(value, code: str = "mp_invalid_response") -> int:
    if type(value) is int:
        number = value
    elif type(value) is str and _POSITIVE_DIGITS.fullmatch(value):
        number = int(value)
    else:
        _fail(code)
        return 0
    if not 1 <= number <= MAX_INTEGER:
        _fail(code)
    return number


def _sort_order(value, default: int, code: str = "mp_invalid_response") -> int:
    if value is None:
        return default
    if type(value) is int:
        number = value
    elif type(value) is str and _NONNEG_DIGITS.fullmatch(value):
        number = int(value)
    else:
        _fail(code)
        return 0
    if not 0 <= number <= 1_000_000_000:
        _fail(code)
    return number


def _range(epoch, code: str = "mp_invalid_dates") -> int:
    if type(epoch) is not int or not MIN_TIMESTAMP <= epoch < MAX_TIMESTAMP:
        _fail(code)
    return epoch


def _normalize_outcomes(raw, code: str = "mp_settings_invalid") -> dict[str, list[str]]:
    if raw is None:
        return {"won": [], "lost": [], "open": []}
    if type(raw) is not dict or not set(raw) <= set(OUTCOMES):
        _fail(code)
    normalized: dict[str, list[str]] = {}
    seen: set[str] = set()
    for bucket in OUTCOMES:
        items = raw.get(bucket, [])
        if type(items) is not list or len(items) > MAX_PIPELINES * MAX_STAGES_PER_PIPELINE:
            _fail(code)
        cleaned: list[str] = []
        for item in items:
            state_id = _identifier(item, code=code)
            if state_id in seen:
                _fail(code)
            seen.add(state_id)
            cleaned.append(state_id)
        normalized[bucket] = cleaned
    return normalized


def _outcomes_lookup(outcomes: dict[str, list[str]]) -> dict[str, str]:
    lookup: dict[str, str] = {}
    for bucket in OUTCOMES:
        for state_id in outcomes[bucket]:
            lookup[state_id] = bucket
    return lookup


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _stdlib_transport(method, url, headers, body, timeout, max_body):
    # Ambient HTTP(S)_PROXY environment variables are ignored so Bearer tokens
    # are never routed through an untrusted proxy. HTTP error bodies are never read.
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    request = Request(url, data=body, headers=headers, method=method)
    status = None
    response_headers = None
    response = None
    try:
        response = opener.open(request, timeout=timeout)
    except HTTPError as exc:
        status = exc.code
        response_headers = dict(exc.headers) if exc.headers is not None else {}
        exc.close()
    if status is not None:
        return status, response_headers, b""
    with response:
        payload = response.read(max_body + 1)
        return response.status, dict(response.headers), payload


def _request(transport, method: str, url: str, headers: dict, body: bytes | None = None):
    failure = None
    status = None
    response_headers = None
    payload = None
    try:
        result = transport(method, url, headers, body, TIMEOUT, MAX_BODY)
        status, response_headers, payload = result
        if (type(status) is not int or not isinstance(response_headers, dict)
                or not isinstance(payload, bytes)):
            failure = "mp_network_error"
        elif len(payload) > MAX_BODY:
            failure = "mp_response_too_large"
    except BridgeError as error:
        failure = error.code
    except Exception:
        failure = "mp_network_error"
    if failure is not None:
        raise BridgeError(failure)
    return status, response_headers, payload


def _json(payload: bytes) -> dict:
    bad = False
    value = None

    def _no_constant(_):
        raise ValueError

    def _unique_pairs(pairs):
        result = {}
        for key, item in pairs:
            if key in result:
                raise ValueError
            result[key] = item
        return result

    try:
        text = payload.decode("utf-8")
        value = json.loads(
            text,
            parse_float=Decimal,
            parse_constant=_no_constant,
            object_pairs_hook=_unique_pairs,
        )
        if type(value) is not dict:
            bad = True
    except (ValueError, UnicodeError, RecursionError, TypeError):
        bad = True
    if bad:
        _fail("mp_invalid_response")
    return value


def _extract_currency_code(raw_currency, *, money_code: str = "mp_invalid_money") -> str | None:
    if raw_currency is None:
        return None
    if type(raw_currency) is str:
        return raw_currency
    if type(raw_currency) is dict:
        ctype = raw_currency.get("contentType")
        if ctype is not None and ctype != "Currency":
            _fail(money_code)
        code_val = (raw_currency.get("code")
                    if raw_currency.get("code") is not None
                    else raw_currency.get("alfa3"))
        if type(code_val) is not str or not code_val:
            _fail(money_code)
        return code_val
    _fail(money_code)
    return None


def _parse_money_slot(raw, expected_currency: str, *,
                      fallback_currency=None) -> tuple[int, bool]:
    """Parse a Megaplan v3 Money envelope or scalar into (minor_units, has_explicit_value).

    `has_explicit_value` is False when `raw` is None or an empty Money shell
    (`value` and `valueInMain` both None), letting `finalPrice` fall back to `price`
    while still verifying any present `currency`.
    """
    if raw is None:
        cur = _extract_currency_code(fallback_currency)
        if cur is not None and cur != expected_currency:
            _fail("mp_currency_mismatch")
        return 0, False

    if type(raw) is dict:
        ctype = raw.get("contentType")
        if ctype is not None and ctype != "Money":
            _fail("mp_invalid_money")
        if ctype is None and "value" not in raw and "valueInMain" not in raw:
            _fail("mp_invalid_money")
        cur_source = raw["currency"] if "currency" in raw and raw["currency"] is not None else fallback_currency
        currency_code = _extract_currency_code(cur_source)
        if raw.get("value") is not None:
            amount_raw = raw["value"]
            has_value = True
        elif raw.get("valueInMain") is not None:
            amount_raw = raw["valueInMain"]
            has_value = True
        else:
            amount_raw = None
            has_value = False
        if amount_raw is None:
            minor = 0
        else:
            bad_money = False
            minor = 0
            try:
                minor = _core_budget_minor(amount_raw)
            except BridgeError:
                bad_money = True
            if bad_money:
                _fail("mp_invalid_money")
        if (minor > 0 or currency_code is not None) and currency_code != expected_currency:
            _fail("mp_currency_mismatch")
        return minor, has_value

    bad_money = False
    minor = 0
    try:
        minor = _core_budget_minor(raw)
    except BridgeError:
        bad_money = True
    if bad_money:
        _fail("mp_invalid_money")
    currency_code = _extract_currency_code(fallback_currency)
    if (minor > 0 or currency_code is not None) and currency_code != expected_currency:
        _fail("mp_currency_mismatch")
    return minor, True


def _parse_timestamp(raw, zone: ZoneInfo, *, allow_none: bool = False,
                     allow_date_only: bool = False) -> tuple[int | None, bool]:
    """Parse a Megaplan v3 DateTime envelope or ISO-8601 string into (epoch_utc, is_date_only)."""
    if raw is None:
        if allow_none:
            return None, False
        _fail("mp_invalid_dates")
    value = raw
    is_date_only_type = False
    if type(raw) is dict:
        ctype = raw.get("contentType")
        if ctype not in (None, "DateTime", "DateOnly"):
            _fail("mp_invalid_dates")
        if ctype == "DateOnly":
            if not allow_date_only:
                _fail("mp_invalid_dates")
            is_date_only_type = True
        if "value" not in raw:
            _fail("mp_invalid_dates")
        value = raw["value"]
        if value is None:
            if allow_none:
                return None, False
            _fail("mp_invalid_dates")
    if allow_none and value == "":
        return None, False
    if type(value) is not str:
        _fail("mp_invalid_dates")

    if allow_date_only:
        date_match = _ISO_DATE.fullmatch(value)
        if date_match is not None:
            year, month, day = (int(part) for part in date_match.groups())
            bad_date = False
            epoch = 0
            try:
                local_dt = datetime(year, month, day, 0, 0, 0, tzinfo=zone)
                epoch = int(local_dt.timestamp())
            except (ValueError, OverflowError, OSError):
                bad_date = True
            if bad_date:
                _fail("mp_invalid_dates")
            return _range(epoch), True

    if is_date_only_type:
        _fail("mp_invalid_dates")

    match = _ISO_DATETIME.fullmatch(value)
    if match is None:
        _fail("mp_invalid_dates")
    year, month, day, hour, minute, second, _, offset = match.groups()
    bad = False
    epoch = 0
    try:
        if offset == "Z":
            shift = 0
        else:
            raw_off = offset[1:].replace(":", "")
            off_h, off_m = int(raw_off[:2]), int(raw_off[2:])
            if off_h > 23 or off_m > 59:
                bad = True
            shift = (1 if offset[0] == "+" else -1) * (off_h * 60 + off_m)
        if not bad:
            moment = datetime(
                int(year), int(month), int(day), int(hour), int(minute), int(second),
                tzinfo=timezone(timedelta(minutes=shift)),
            )
            epoch = int(moment.timestamp())
    except (ValueError, OverflowError, OSError):
        bad = True
    if bad:
        _fail("mp_invalid_dates")
    return _range(epoch), False


def _classify_semantic_token(token: str) -> str | None:
    lowered = token.strip().lower()
    if not lowered:
        return None
    if lowered in _WON_SEMANTICS:
        return "won"
    if lowered in _LOST_SEMANTICS:
        return "lost"
    if lowered in _OPEN_SEMANTICS:
        return "open"
    if lowered == "final":
        return "final"
    _fail("mp_invalid_response")
    return None


def _resolve_state_outcome(state: dict, pipeline_id: str, state_id: str,
                           overrides: dict[str, str]) -> str:
    raw_fields = []
    for field_name in ("result", "stateType", "type"):
        if field_name in state and state[field_name] is not None:
            raw_val = state[field_name]
            if type(raw_val) is not str:
                _fail("mp_invalid_response")
            raw_fields.append((field_name, raw_val))

    scoped_key = f"{pipeline_id}:{state_id}"
    if scoped_key in overrides:
        return overrides[scoped_key]
    if state_id in overrides:
        return overrides[state_id]

    classified: dict[str, str] = {}
    for field_name, raw_val in raw_fields:
        mapped = _classify_semantic_token(raw_val)
        if mapped is not None:
            classified[field_name] = mapped

    terminals = {val for val in classified.values() if val in ("won", "lost")}
    if len(terminals) > 1:
        _fail("mp_invalid_response")
    if len(terminals) == 1:
        if any(val == "open" for val in classified.values()):
            _fail("mp_invalid_response")
        return next(iter(terminals))
    if "final" in classified.values():
        _fail("mp_invalid_response")
    return "open"


class MegaplanClient:
    """Мегаплан REST API v3 client (`Authorization: Bearer <access_token>`)."""

    def __init__(
        self,
        account_url: str,
        access_token: str,
        *,
        currency: str,
        timezone: str,
        outcomes: dict | None = None,
        page_limit: int = PAGE_LIMIT,
        transport=None,
        loopback_http: bool = False,
    ):
        if type(loopback_http) is not bool:
            _fail("mp_invalid_account_url")
        plain = loopback_http or (transport is not None)
        self.origin, self.host = _account_url(account_url, plain_loopback=plain)
        self._access_token = _credential(access_token, "mp_invalid_credentials")
        if type(currency) is not str or currency not in CURRENCIES:
            _fail("mp_unsupported_currency")
        self.currency = currency
        self.zone = _timezone(timezone)
        normalized_outcomes = _normalize_outcomes(outcomes)
        self._outcome_overrides = _outcomes_lookup(normalized_outcomes)
        if type(page_limit) is not int or not 1 <= page_limit <= MAX_PAGE_ITEMS:
            _fail("mp_settings_invalid")
        self.page_limit = page_limit
        self.transport = transport or _stdlib_transport
        self._received = 0

    def __repr__(self) -> str:
        return f"<MegaplanClient host={self.host!r}>"

    def _call(self, path: str, query_obj: dict | None = None) -> dict:
        url = f"{self.origin}{path}"
        if query_obj is not None:
            raw_query = json.dumps(query_obj, separators=(",", ":"), ensure_ascii=True)
            url = f"{url}?{quote(raw_query, safe='')}"
        headers = {
            "Authorization": f"Bearer {self._access_token}",
            "Accept": "application/json",
        }
        retries = 0
        while True:
            net_failure = None
            status = 0
            payload = b""
            try:
                status, _, payload = _request(self.transport, "GET", url, headers)
            except BridgeError as error:
                net_failure = error.code
            if net_failure is not None:
                if net_failure == "mp_network_error" and retries < MAX_GET_RETRIES:
                    time.sleep(0.25 * (2 ** retries))
                    retries += 1
                    continue
                raise BridgeError(net_failure)

            self._received += len(payload)
            if self._received > MAX_TOTAL_BODY:
                _fail("mp_snapshot_too_large")
            if 300 <= status <= 399:
                _fail("mp_redirect_rejected")
            if status == 429 or 500 <= status <= 599:
                if retries < MAX_GET_RETRIES:
                    time.sleep(0.25 * (2 ** retries))
                    retries += 1
                    continue
                _fail("mp_temporarily_unavailable")
            if status == 401:
                _fail("mp_authorization_failed")
            if status == 403:
                _fail("mp_access_denied")
            if status == 400:
                _fail("mp_api_error")
            if status != 200:
                _fail("mp_http_error")

            document = _json(payload)
            meta = document.get("meta")
            if meta is not None:
                if type(meta) is not dict:
                    _fail("mp_invalid_response")
                meta_status = meta.get("status")
                if meta_status is not None:
                    if type(meta_status) is not int:
                        _fail("mp_invalid_response")
                    if meta_status == 401:
                        _fail("mp_authorization_failed")
                    if meta_status == 403:
                        _fail("mp_access_denied")
                    if meta_status == 429 or 500 <= meta_status <= 599:
                        if retries < MAX_GET_RETRIES:
                            time.sleep(0.25 * (2 ** retries))
                            retries += 1
                            continue
                        _fail("mp_temporarily_unavailable")
                    if meta_status != 200:
                        _fail("mp_api_error")
                meta_errors = meta.get("errors")
                if meta_errors is not None:
                    if type(meta_errors) is not list:
                        _fail("mp_invalid_response")
                    if meta_errors:
                        _fail("mp_api_error")
            return document

    def _programs(self) -> list[dict]:
        document = self._call("/api/v3/dealProgram")
        data = document.get("data")
        if type(data) is list:
            raw_programs = data
        elif type(data) is dict:
            if data.get("contentType") in _PROGRAM_TYPES and ("states" in data or "statuses" in data):
                raw_programs = [data]
            else:
                extracted = None
                for alias in ("programs", "dealPrograms", "items"):
                    if alias in data and type(data[alias]) is list:
                        extracted = data[alias]
                        break
                if extracted is None:
                    _fail("mp_invalid_response")
                raw_programs = extracted
        else:
            _fail("mp_invalid_response")
            raw_programs = []

        if len(raw_programs) > MAX_PIPELINES:
            _fail("mp_snapshot_too_large")

        pipelines: list[dict] = []
        seen_pipelines: set[str] = set()
        for prog in raw_programs:
            if type(prog) is not dict:
                _fail("mp_invalid_response")
            ctype = prog.get("contentType")
            if ctype is not None and ctype not in _PROGRAM_TYPES:
                _fail("mp_invalid_response")
            pipeline_id = _identifier(prog.get("id"), "mp_invalid_response")
            if pipeline_id in seen_pipelines:
                _fail("mp_duplicate_id")
            seen_pipelines.add(pipeline_id)

            if "states" in prog and prog["states"] is not None:
                raw_states = prog["states"]
            elif "statuses" in prog and prog["statuses"] is not None:
                raw_states = prog["statuses"]
            else:
                _fail("mp_invalid_response")
                raw_states = []

            if type(raw_states) is not list or not raw_states:
                _fail("mp_invalid_response")
            if len(raw_states) > MAX_STAGES_PER_PIPELINE:
                _fail("mp_snapshot_too_large")

            stages: list[dict] = []
            seen_stages: set[str] = set()
            for idx, state in enumerate(raw_states):
                if type(state) is not dict:
                    _fail("mp_invalid_response")
                s_ctype = state.get("contentType")
                if s_ctype is not None and s_ctype not in _STATE_TYPES:
                    _fail("mp_invalid_response")
                stage_id = _identifier(state.get("id"), "mp_invalid_response")
                if stage_id in seen_stages:
                    _fail("mp_duplicate_id")
                seen_stages.add(stage_id)
                raw_order = state["position"] if state.get("position") is not None else state.get("sort")
                order = _sort_order(raw_order, idx, "mp_invalid_response")
                outcome = _resolve_state_outcome(state, pipeline_id, stage_id, self._outcome_overrides)
                stages.append({"id": stage_id, "sort_order": order, "outcome": outcome})

            pipelines.append({"id": pipeline_id, "stages": stages})
        return pipelines

    def _closed_timestamp(self, item: dict, outcome: str, created: int, updated: int, *,
                          state_ts: int | None = None) -> int | None:
        # Validate syntax of any present closeTime / stateTimeUpdated even on open deals,
        # while only attributing closed_at to terminal (won / lost) deals.
        close_ts, close_date_only = _parse_timestamp(
            item.get("closeTime"), self.zone, allow_none=True, allow_date_only=True
        )
        if state_ts is None and item.get("stateTimeUpdated") is not None:
            state_ts, _ = _parse_timestamp(
                item.get("stateTimeUpdated"), self.zone, allow_none=True, allow_date_only=False
            )
        if outcome == "open":
            return None
        for candidate, is_date_only in ((close_ts, close_date_only), (state_ts, False)):
            if candidate is None:
                continue
            if created <= candidate <= updated:
                return candidate
            if (is_date_only and candidate < created
                    and datetime.fromtimestamp(candidate, self.zone).date()
                    == datetime.fromtimestamp(created, self.zone).date()):
                return created
        return None

    def _deal_budget_minor(self, item: dict) -> int:
        deal_currency = item.get("currency")
        has_final = "finalPrice" in item and item["finalPrice"] is not None
        has_price = "price" in item and item["price"] is not None
        if has_final:
            final_minor, final_explicit = _parse_money_slot(
                item["finalPrice"], self.currency, fallback_currency=deal_currency
            )
            if has_price:
                price_minor, _ = _parse_money_slot(
                    item["price"], self.currency, fallback_currency=deal_currency
                )
            else:
                price_minor = 0
            return final_minor if final_explicit else price_minor
        if has_price:
            price_minor, _ = _parse_money_slot(
                item["price"], self.currency, fallback_currency=deal_currency
            )
            return price_minor
        _parse_money_slot(None, self.currency, fallback_currency=deal_currency)
        return 0

    def _deals(self, outcomes: dict[tuple[str, str], str]) -> list[dict]:
        deals: list[dict] = []
        last_id: int | None = None
        expected_total: int | None = None
        total_minor = 0

        for _ in range(MAX_PAGES):
            query_obj: dict = {"limit": self.page_limit}
            if last_id is not None:
                query_obj["pageAfter"] = {"contentType": "Deal", "id": str(last_id)}
            document = self._call("/api/v3/deal", query_obj)
            batch = document.get("data")
            if (type(batch) is not list or len(batch) > self.page_limit
                    or not all(type(row) is dict for row in batch)):
                _fail("mp_invalid_response")

            has_more: bool | None = None
            meta = document.get("meta")
            if type(meta) is dict and meta.get("pagination") is not None:
                pagination = meta["pagination"]
                if type(pagination) is not dict:
                    _fail("mp_invalid_response")
                for count_key in ("count", "total"):
                    if pagination.get(count_key) is not None:
                        declared = pagination[count_key]
                        if type(declared) is not int or declared < 0:
                            _fail("mp_invalid_response")
                        if declared > MAX_LEADS:
                            _fail("mp_snapshot_too_large")
                        if count_key == "total":
                            if expected_total is not None and declared != expected_total:
                                _fail("mp_incomplete_snapshot")
                            expected_total = declared
                if "hasMore" in pagination and pagination["hasMore"] is not None:
                    if type(pagination["hasMore"]) is not bool:
                        _fail("mp_invalid_response")
                    has_more = pagination["hasMore"]

            if not batch:
                if has_more is True:
                    _fail("mp_invalid_pagination")
                if expected_total is not None and len(deals) != expected_total:
                    _fail("mp_incomplete_snapshot")
                return deals

            for item in batch:
                ctype = item.get("contentType")
                if ctype is not None and ctype != "Deal":
                    _fail("mp_invalid_response")
                deal_num = _deal_id(item.get("id"), "mp_invalid_response")
                if last_id is not None and deal_num <= last_id:
                    _fail("mp_invalid_pagination")
                last_id = deal_num

                raw_prog = item.get("program")
                if type(raw_prog) is not dict:
                    _fail("mp_invalid_response")
                if raw_prog.get("contentType") not in (None, *_PROGRAM_TYPES):
                    _fail("mp_invalid_response")
                pipeline_id = _identifier(raw_prog.get("id"), "mp_invalid_response")

                raw_state = item.get("state") if item.get("state") is not None else item.get("status")
                if type(raw_state) is not dict:
                    _fail("mp_invalid_response")
                if raw_state.get("contentType") not in (None, *_STATE_TYPES):
                    _fail("mp_invalid_response")
                stage_id = _identifier(raw_state.get("id"), "mp_invalid_response")

                outcome = outcomes.get((pipeline_id, stage_id))
                if outcome is None:
                    _fail("mp_broken_reference")

                created, _ = _parse_timestamp(item.get("timeCreated"), self.zone, allow_none=False)
                if "timeUpdated" in item and item["timeUpdated"] == "":
                    _fail("mp_invalid_dates")
                updated_opt, _ = _parse_timestamp(item.get("timeUpdated"), self.zone, allow_none=True)
                if "stateTimeUpdated" in item and item["stateTimeUpdated"] == "":
                    _fail("mp_invalid_dates")
                state_ts, _ = _parse_timestamp(
                    item.get("stateTimeUpdated"), self.zone, allow_none=True, allow_date_only=False
                )
                if updated_opt is not None:
                    updated = updated_opt
                elif state_ts is not None and state_ts >= created:
                    updated = state_ts
                else:
                    updated = created
                if updated < created:
                    _fail("mp_invalid_dates")

                closed = self._closed_timestamp(item, outcome, created, updated, state_ts=state_ts)
                minor = self._deal_budget_minor(item)
                total_minor += minor
                if total_minor > MAX_INTEGER:
                    _fail("mp_invalid_money")

                # Only technical allowlisted keys are retained; name, description,
                # contractor, manager, auditors, comments, and customFields are discarded.
                deals.append({
                    "id": str(deal_num),
                    "pipeline_id": pipeline_id,
                    "stage_id": stage_id,
                    "created_at": created,
                    "updated_at": updated,
                    "closed_at": closed,
                    "budget_minor": minor,
                })

            if len(deals) > MAX_LEADS:
                _fail("mp_snapshot_too_large")
            if has_more is False:
                if expected_total is not None and len(deals) != expected_total:
                    _fail("mp_incomplete_snapshot")
                return deals
            if has_more is None and len(batch) < self.page_limit:
                if expected_total is not None and len(deals) != expected_total:
                    _fail("mp_incomplete_snapshot")
                return deals

        _fail("mp_page_limit")
        return []

    def fetch_snapshot(self) -> dict:
        """Traverse `/api/v3/dealProgram` + `/api/v3/deal` and return an allowlisted snapshot."""
        self._received = 0
        pipelines = self._programs()
        outcomes = {
            (pipeline["id"], stage["id"]): stage["outcome"]
            for pipeline in pipelines
            for stage in pipeline["stages"]
        }
        deals = self._deals(outcomes)
        return {
            "source": SOURCE,
            "complete": True,
            "snapshot_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "domain": self.host,
            "scope": self.host,
            "currency": self.currency,
            "timezone": self.zone.key,
            "pipelines": pipelines,
            "deals": deals,
        }


def extract_megaplan_spine(
    deals_or_invoices: list[dict],
    *,
    currency: str,
    source_timezone: str,
    snapshot_at: str,
    scope: str,
) -> dict:
    """Extract paid invoice / deal payment records into a Money Spine v1 payload.

    All free-text invoice descriptions, contractor fields, numbers, and PII are
    stripped in memory before returning. Only records with `paid` / `payedAmount` > 0
    and a valid `paidAt` timestamp `<= snapshot_at` enter `payments`.
    """
    if type(deals_or_invoices) is not list:
        _fail("mp_invalid_response")
    if len(deals_or_invoices) > MAX_RAW_PAYMENTS:
        _fail("mp_snapshot_too_large")
    if type(currency) is not str or currency not in CURRENCIES:
        _fail("mp_unsupported_currency")
    zone = _timezone(source_timezone)
    normalized_scope = _host(scope, "mp_settings_invalid")

    if type(snapshot_at) is not str or not _UTC_TIME.fullmatch(snapshot_at):
        _fail("mp_invalid_dates")
    bad_snap = False
    snapshot_ts = 0
    try:
        snapshot_ts = int(
            datetime.strptime(snapshot_at, "%Y-%m-%dT%H:%M:%SZ")
            .replace(tzinfo=timezone.utc)
            .timestamp()
        )
    except (ValueError, OverflowError, OSError):
        bad_snap = True
    if bad_snap:
        _fail("mp_invalid_dates")
    _range(snapshot_ts)

    payments: list[dict] = []
    seen_ids: set[str] = set()
    total_minor = 0

    for item in deals_or_invoices:
        if type(item) is not dict:
            _fail("mp_invalid_response")
        ctype = item.get("contentType")
        if ctype is not None and ctype not in ("Deal", *_INVOICE_TYPES):
            _fail("mp_invalid_response")

        is_invoice = ctype in _INVOICE_TYPES or "deal" in item or "dealId" in item
        if is_invoice:
            record_id = _identifier(item.get("id"), "mp_invalid_response")
            if record_id in seen_ids:
                _fail("mp_duplicate_id")
            seen_ids.add(record_id)
            raw_deal = item["deal"] if "deal" in item else item.get("dealId")
            if raw_deal is None:
                continue
            if type(raw_deal) is dict:
                if raw_deal.get("contentType") not in (None, "Deal"):
                    _fail("mp_invalid_response")
                deal_ref = str(_deal_id(raw_deal.get("id"), "mp_invalid_response"))
            else:
                deal_ref = str(_deal_id(raw_deal, "mp_invalid_response"))
        else:
            deal_num = _deal_id(item.get("id"), "mp_invalid_response")
            record_id = str(deal_num)
            if record_id in seen_ids:
                _fail("mp_duplicate_id")
            seen_ids.add(record_id)
            deal_ref = record_id

        raw_paid = None
        for amount_field in ("paid", "payedAmount", "paidAmount"):
            if amount_field in item and item[amount_field] is not None:
                raw_paid = item[amount_field]
                break

        item_currency = item.get("currency")
        if raw_paid is None:
            _parse_money_slot(None, currency, fallback_currency=item_currency)
            continue

        fallback_cur = item_currency if type(raw_paid) is dict else (
            item_currency if item_currency is not None else currency
        )
        minor, _ = _parse_money_slot(raw_paid, currency, fallback_currency=fallback_cur)
        if minor == 0:
            continue

        raw_paid_at = None
        for ts_field in ("paidAt", "timePaid", "paymentDate"):
            if ts_field in item and item[ts_field] is not None:
                raw_paid_at = item[ts_field]
                break
        if raw_paid_at is None:
            _fail("mp_invalid_dates")
        paid_at, _ = _parse_timestamp(
            raw_paid_at, zone, allow_none=False, allow_date_only=True
        )
        if paid_at is None or paid_at > snapshot_ts:
            _fail("mp_invalid_dates")

        raw_kind = item.get("kind", "payment")
        if raw_kind not in ("payment", "refund"):
            _fail("mp_invalid_response")

        total_minor += minor
        if total_minor > MAX_INTEGER:
            _fail("mp_invalid_money")

        payments.append({
            "id": record_id,
            "deal": deal_ref,
            "kind": raw_kind,
            "amount": f"{minor // 100}.{minor % 100:02d}",
            "vat_mode": "none",
            "paid_at": paid_at,
        })

    payload = {
        "format": "machine-bridge.money-spine",
        "version": 1,
        "complete": True,
        "source": SOURCE,
        "scope": normalized_scope,
        "snapshot_at": snapshot_at,
        "currency": currency,
        "payments": payments,
        "transitions": [],
    }
    from .money_spine import validate_spine
    spine_failure = None
    try:
        validate_spine(payload)
    except BridgeError as error:
        spine_failure = error.code
    if spine_failure is not None:
        _fail(spine_failure)
    return payload


def load_megaplan_settings(value: dict, *, loopback_http: bool = False) -> dict:
    """Validate and normalize a private Мегаплан binding document (`megaplan.json`)."""
    if type(loopback_http) is not bool or type(value) is not dict:
        _fail("mp_settings_invalid")
    version = value.get("version")
    if type(version) is not int or version != 1:
        _fail("mp_settings_invalid")
    keys = set(value)
    if not _SETTINGS_REQUIRED <= keys or not keys <= (_SETTINGS_REQUIRED | _SETTINGS_OPTIONAL):
        _fail("mp_settings_invalid")

    origin, host = _account_url(value["account_url"], plain_loopback=loopback_http)
    if "domain" in value:
        if type(value["domain"]) is not str or _host(value["domain"], "mp_settings_invalid") != host:
            _fail("mp_settings_invalid")
    if "scope" in value:
        if type(value["scope"]) is not str or _host(value["scope"], "mp_settings_invalid") != host:
            _fail("mp_settings_invalid")

    currency = value["currency"]
    if type(currency) is not str or currency not in CURRENCIES:
        _fail("mp_unsupported_currency")
    zone = _timezone(value["source_timezone"])
    outcomes = _normalize_outcomes(value.get("outcomes"), code="mp_settings_invalid")
    return {
        "version": 1,
        "account_url": origin,
        "domain": host,
        "scope": host,
        "currency": currency,
        "source_timezone": zone.key,
        "outcomes": outcomes,
    }


def _credential_document(credentials: dict, settings: dict, *,
                         loopback_http: bool = False) -> dict:
    if type(credentials) is not dict or set(credentials) != _CREDENTIALS_FIELDS:
        _fail("mp_invalid_credentials")
    version = credentials.get("version")
    if type(version) is not int or version != 1:
        _fail("mp_invalid_credentials")
    cred_origin, cred_host = _account_url(
        credentials["account_url"],
        plain_loopback=loopback_http,
        code="mp_invalid_credentials",
    )
    if cred_origin != settings["account_url"] or cred_host != settings["domain"]:
        _fail("mp_account_mismatch")
    token = _credential(credentials["access_token"], "mp_invalid_credentials")
    return {
        "version": 1,
        "account_url": settings["account_url"],
        "access_token": token,
    }


def _require_unused(root: Path, tenant: str, private: Path) -> None:
    if any((private / name).exists() or (private / name).is_symlink()
           for name in _FOREIGN_FILES):
        _fail("mp_tenant_in_use")
    runtime_file = private / "runtime.json"
    if runtime_file.exists() or runtime_file.is_symlink():
        mode = read_private_json(runtime_file).get("mode")
        if mode != SOURCE:
            _fail("mp_tenant_in_use")
    existing_db = analytics_path(root, tenant)
    if existing_db.is_symlink():
        _fail("mp_publication_failed")
    if existing_db.is_file():
        with closing(sqlite3.connect(existing_db.absolute().as_uri() + "?mode=ro", uri=True, timeout=1)) as con:
            con.execute("PRAGMA query_only=ON")
            row = con.execute("SELECT source FROM snapshot_info LIMIT 1").fetchone()
        if row is not None and row[0] != SOURCE:
            _fail("mp_tenant_in_use")


def bind_megaplan(
    root: Path,
    tenant: str,
    settings: dict,
    credentials: dict,
    *,
    update: bool = False,
    loopback_http: bool = False,
) -> dict:
    """Trusted setup: pin one Мегаплан account and store private credentials (`0600`).

    A bound tenant is never re-pointed to another account_url, domain, currency,
    or source_timezone. `update=True` permits updating explicit `outcomes`
    overrides and rotating the `access_token`.
    """
    if type(update) is not bool or type(loopback_http) is not bool:
        _fail("mp_settings_invalid")
    invalid_tenant = False
    try:
        _tenant(tenant)
    except BridgeError:
        invalid_tenant = True
    if invalid_tenant:
        raise BridgeError("mp_invalid_tenant")

    normalized = load_megaplan_settings(settings, loopback_http=loopback_http)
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
            if binding.exists() or binding.is_symlink():
                current = load_megaplan_settings(
                    read_private_json(binding), loopback_http=loopback_http
                )
                if (any(current[key] != normalized[key] for key in _IDENTITY_FIELDS)
                        or (not update and current != normalized)):
                    _fail("mp_binding_mismatch")
            else:
                database = analytics_path(root, tenant)
                if (database.exists() or database.is_symlink()
                        or auth.exists() or auth.is_symlink()):
                    _fail("mp_tenant_in_use")
            write_private_json(auth, cred_doc)
            write_private_json(binding, normalized)
    except BridgeError as error:
        failure = error.code
    except (OSError, sqlite3.Error):
        failure = "mp_publication_failed"
    if failure is not None:
        raise BridgeError(failure)
    return {
        "ok": True,
        "bound": True,
        "tenant": tenant,
        "source": SOURCE,
        "currency": normalized["currency"],
    }


def sync_megaplan(
    root: Path,
    tenant: str,
    *,
    transport=None,
    loopback_http: bool = False,
    _locked: bool = False,
) -> dict:
    """Fetch a complete snapshot for a bound Мегаплан tenant and publish atomically."""
    if type(loopback_http) is not bool or type(_locked) is not bool:
        _fail("mp_settings_invalid")
    invalid_tenant = False
    try:
        _tenant(tenant)
    except BridgeError:
        invalid_tenant = True
    if invalid_tenant:
        raise BridgeError("mp_invalid_tenant")

    from .runtime import _existing_private, _lock
    failure = None
    result = None
    try:
        private = _existing_private(root, tenant)
        binding = None if private is None else private / BINDING_FILE
        auth = None if private is None else private / CREDENTIALS_FILE
        if (private is None
                or (not binding.exists() and not binding.is_symlink())
                or (not auth.exists() and not auth.is_symlink())):
            _fail("mp_not_bound")
        guard = nullcontext() if _locked else _lock(private)
        with guard:
            _require_unused(root, tenant, private)
            plain = loopback_http or (transport is not None)
            settings = load_megaplan_settings(
                read_private_json(binding), loopback_http=plain
            )
            cred_doc = _credential_document(
                read_private_json(auth), settings, loopback_http=plain
            )
            client = MegaplanClient(
                settings["account_url"],
                cred_doc["access_token"],
                currency=settings["currency"],
                timezone=settings["source_timezone"],
                outcomes=settings["outcomes"],
                transport=transport,
                loopback_http=loopback_http,
            )
            snapshot = client.fetch_snapshot()
            if (snapshot["domain"] != settings["domain"]
                    or snapshot["scope"] != settings["scope"]):
                _fail("mp_account_mismatch")
            result = publish_snapshot(root, tenant, snapshot)
    except BridgeError as error:
        failure = error.code
    except (OSError, sqlite3.Error):
        failure = "mp_publication_failed"
    if failure is not None:
        raise BridgeError(failure)
    return result


def _object(value, fields: frozenset[str], code: str = "mp_invalid_snapshot") -> None:
    if type(value) is not dict or set(value) != fields:
        _fail(code)


def _integer(value, lower: int, upper: int, code: str) -> int:
    if type(value) is not int or not lower <= value <= upper:
        _fail(code)
    return value


def _validated(snapshot: dict) -> dict:
    if type(snapshot) is not dict:
        _fail("mp_invalid_snapshot")
    keys = set(snapshot)
    if (not _SNAPSHOT_REQUIRED <= keys
            or not keys <= (_SNAPSHOT_REQUIRED | _SNAPSHOT_OPTIONAL)
            or not (keys & _SNAPSHOT_OPTIONAL)):
        _fail("mp_invalid_snapshot")
    if snapshot["complete"] is not True:
        _fail("mp_incomplete_snapshot")
    if snapshot["source"] != SOURCE:
        _fail("mp_invalid_snapshot")

    domain = _host(snapshot["domain"], "mp_invalid_snapshot") if "domain" in snapshot else None
    scope = _host(snapshot["scope"], "mp_invalid_snapshot") if "scope" in snapshot else None
    if domain is not None and scope is not None and domain != scope:
        _fail("mp_invalid_snapshot")
    resolved_scope = scope if scope is not None else domain

    snapshot_at = snapshot["snapshot_at"]
    bad_date = False
    snapshot_epoch = 0
    try:
        if type(snapshot_at) is not str or not _UTC_TIME.fullmatch(snapshot_at):
            bad_date = True
        else:
            snapshot_epoch = int(
                datetime.strptime(snapshot_at, "%Y-%m-%dT%H:%M:%SZ")
                .replace(tzinfo=timezone.utc)
                .timestamp()
            )
    except (ValueError, OverflowError, OSError):
        bad_date = True
    if bad_date:
        _fail("mp_invalid_dates")
    _range(snapshot_epoch)

    currency = snapshot["currency"]
    source_timezone = snapshot["timezone"]
    if type(currency) is not str or currency not in CURRENCIES:
        _fail("mp_unsupported_currency")
    if type(source_timezone) is not str or source_timezone not in _TIMEZONES:
        _fail("mp_invalid_timezone")

    pipelines = snapshot["pipelines"]
    deals = snapshot["deals"]
    if type(pipelines) is not list or type(deals) is not list:
        _fail("mp_invalid_snapshot")
    if len(pipelines) > MAX_PIPELINES or len(deals) > MAX_LEADS:
        _fail("mp_snapshot_too_large")

    safe_pipelines: list[str] = []
    safe_stages: list[tuple[str, str, int, str]] = []
    safe_deals: list[tuple[str, str, str, int, int, int | None, int]] = []
    seen_pipelines: set[str] = set()
    seen_stages: set[tuple[str, str]] = set()
    seen_deals: set[str] = set()
    outcomes: dict[tuple[str, str], str] = {}

    for pipeline in pipelines:
        _object(pipeline, _PIPELINE_FIELDS)
        if type(pipeline["id"]) is not str:
            _fail("mp_invalid_snapshot")
        pipeline_id = _identifier(pipeline["id"], "mp_invalid_snapshot")
        if pipeline_id != pipeline["id"]:
            _fail("mp_invalid_snapshot")
        if pipeline_id in seen_pipelines:
            _fail("mp_duplicate_id")
        seen_pipelines.add(pipeline_id)
        stages = pipeline["stages"]
        if type(stages) is not list or not stages:
            _fail("mp_invalid_snapshot")
        if len(stages) > MAX_STAGES_PER_PIPELINE:
            _fail("mp_snapshot_too_large")
        safe_pipelines.append(pipeline_id)
        for stage in stages:
            _object(stage, _STAGE_FIELDS)
            if type(stage["id"]) is not str:
                _fail("mp_invalid_snapshot")
            stage_id = _identifier(stage["id"], "mp_invalid_snapshot")
            if stage_id != stage["id"]:
                _fail("mp_invalid_snapshot")
            if (pipeline_id, stage_id) in seen_stages:
                _fail("mp_duplicate_id")
            seen_stages.add((pipeline_id, stage_id))
            order = _integer(stage["sort_order"], 0, 1_000_000_000, "mp_invalid_snapshot")
            outcome = stage["outcome"]
            if outcome not in OUTCOMES:
                _fail("mp_invalid_snapshot")
            outcomes[pipeline_id, stage_id] = outcome
            safe_stages.append((pipeline_id, stage_id, order, outcome))

    total_minor = 0
    unknown_close = 0
    for deal in deals:
        _object(deal, _DEAL_FIELDS)
        if type(deal["id"]) is not str or not _POSITIVE_DIGITS.fullmatch(deal["id"]):
            _fail("mp_invalid_snapshot")
        deal_id = str(_deal_id(deal["id"], "mp_invalid_snapshot"))
        if deal_id != deal["id"]:
            _fail("mp_invalid_snapshot")
        if deal_id in seen_deals:
            _fail("mp_duplicate_id")
        seen_deals.add(deal_id)

        if type(deal["pipeline_id"]) is not str or type(deal["stage_id"]) is not str:
            _fail("mp_invalid_snapshot")
        pipeline_id = _identifier(deal["pipeline_id"], "mp_invalid_snapshot")
        stage_id = _identifier(deal["stage_id"], "mp_invalid_snapshot")
        if pipeline_id != deal["pipeline_id"] or stage_id != deal["stage_id"]:
            _fail("mp_invalid_snapshot")
        if outcomes.get((pipeline_id, stage_id)) is None:
            _fail("mp_broken_reference")

        created = _range(deal["created_at"])
        updated = _range(deal["updated_at"])
        closed = deal["closed_at"]
        if closed is not None:
            closed = _range(closed)
        if updated < created or (closed is not None and not created <= closed <= updated):
            _fail("mp_invalid_dates")
        if outcomes[pipeline_id, stage_id] == "open" and closed is not None:
            _fail("mp_invalid_dates")

        minor = _integer(deal["budget_minor"], 0, MAX_INTEGER, "mp_invalid_money")
        total_minor += minor
        if total_minor > MAX_INTEGER:
            _fail("mp_invalid_money")
        unknown_close += int(closed is None and outcomes[pipeline_id, stage_id] != "open")
        safe_deals.append((deal_id, pipeline_id, stage_id, created, updated, closed, minor))

    return {
        "source": SOURCE,
        "scope": resolved_scope,
        "currency": currency,
        "source_timezone": source_timezone,
        "snapshot_at": snapshot_at,
        "pipelines": safe_pipelines,
        "stages": safe_stages,
        "deals": safe_deals,
        "unknown_close_dates": unknown_close,
    }


def _check_publication_target(root: Path, tenant: str, data: dict) -> None:
    root = Path(root)
    private = root / "private" / tenant
    if private.exists() or private.is_symlink():
        if private.is_symlink() or not private.is_dir():
            _fail("mp_publication_failed")
        _require_unused(root, tenant, private)
        binding = private / BINDING_FILE
        if binding.exists() or binding.is_symlink():
            cfg = load_megaplan_settings(read_private_json(binding), loopback_http=True)
            if data["scope"] != cfg["scope"]:
                _fail("mp_account_mismatch")
            if data["currency"] != cfg["currency"]:
                _fail("mp_currency_mismatch")
            if data["source_timezone"] != cfg["source_timezone"]:
                _fail("mp_timezone_mismatch")
    else:
        existing_db = analytics_path(root, tenant)
        if existing_db.is_symlink():
            _fail("mp_publication_failed")
        if existing_db.is_file():
            with closing(sqlite3.connect(existing_db.absolute().as_uri() + "?mode=ro", uri=True, timeout=1)) as con:
                con.execute("PRAGMA query_only=ON")
                row = con.execute("SELECT source FROM snapshot_info LIMIT 1").fetchone()
            if row is not None and row[0] != SOURCE:
                _fail("mp_tenant_in_use")


def publish_snapshot(root: Path, tenant: str, snapshot: dict) -> dict:
    """Validate and atomically publish a complete Мегаплан snapshot via core.

    Failures leave the previous database, its keys, and its timestamp intact.
    No raw payload cache is created; account coordinates stay in private state.
    """
    invalid_tenant = False
    try:
        _tenant(tenant)
    except BridgeError:
        invalid_tenant = True
    if invalid_tenant:
        raise BridgeError("mp_invalid_tenant")

    data = _validated(snapshot)
    failure = None
    result = None
    try:
        _check_publication_target(root, tenant, data)
        result = _publish_validated(root, tenant, data)
    except BridgeError as error:
        if error.code.startswith("mp_") or error.code == "private_file_invalid":
            failure = error.code
        else:
            failure = "mp_publication_failed"
    except (OSError, sqlite3.Error):
        failure = "mp_publication_failed"
    if failure is not None:
        raise BridgeError(failure)
    return {**result, "unknown_close_dates": data["unknown_close_dates"]}
