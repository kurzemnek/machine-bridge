"""Bounded Bitrix24 adapter. Source bodies and credentials never enter errors/logs.

The transport contract and the portal binding rules are documented in
docs/BITRIX24.md. This module is POSIX-only because refresh and binding
serialization use flock. It supports both OAuth 2.0 (with anti-replay refresh
rotation) and Incoming Webhooks (cloud NFR/commercial and on-premise box),
plus fast keyset pagination (start=-1 + filter[>ID]) and stage history reads.
"""
from __future__ import annotations

from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
import fcntl
import json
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
    MAX_INTEGER, MAX_LEADS, MAX_PIPELINES, MAX_STAGES_PER_PIPELINE, MAX_TIMESTAMP,
    MIN_TIMESTAMP, _TIMEZONES, _UTC_TIME, _publish_validated, _tenant,
    analytics_path, foreign_private_files, private_directory,
)
from .errors import BridgeError
from .private_files import read_private_json, write_private_json

SOURCE = "bitrix24"
BINDING_FILE = "b24.json"
CREDENTIALS_FILE = "b24-auth.json"
OAUTH_ENDPOINT = "https://oauth.bitrix.info/oauth/token/"
TIMEOUT = 20
MAX_BODY = 8 * 1024 * 1024
MAX_TOTAL_BODY = 64 * 1024 * 1024
MAX_PAGES = 2002
MAX_STAGE_HISTORY_PAGES = 10_002
MAX_PAGE_ITEMS = 1000
KEYSET_PAGE_SIZE = 50
MAX_STAGE_HISTORY = 500_000
MAX_GET_RETRIES = 2
LOCK_WAIT = 5
CURRENCIES = frozenset({"RUB", "USD", "EUR"})
AUTH_TYPES = frozenset({"webhook", "oauth"})
PAGINATION_MODES = frozenset({"offset", "keyset"})
DEAL_FIELDS = ("ID", "CATEGORY_ID", "STAGE_ID", "STAGE_SEMANTIC_ID", "OPPORTUNITY",
               "CURRENCY_ID", "DATE_CREATE", "DATE_MODIFY", "CLOSEDATE", "CLOSED")
STAGE_HISTORY_FIELDS = ("ID", "OWNER_ID", "STAGE_ID", "CATEGORY_ID", "CREATED_TIME")
SEMANTICS = {"P": "open", "S": "won", "F": "lost"}
_AUTH_ERRORS = frozenset({"EXPIRED_TOKEN", "INVALID_TOKEN", "NO_AUTH_FOUND", "INVALID_GRANT",
                          "UNAUTHORIZED", "AUTHORIZATION_FAILED"})
_WEBHOOK_AUTH_ERRORS = _AUTH_ERRORS | frozenset({"INVALID_CREDENTIALS"})
_DENIED_ERRORS = frozenset({"ACCESS_DENIED", "INSUFFICIENT_SCOPE"})
_LIMIT_ERRORS = frozenset({"QUERY_LIMIT_EXCEEDED", "TOO_MANY_REQUESTS"})
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_IPV4 = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}\Z")
_LOOPBACK = re.compile(r"127(?:\.[0-9]{1,3}){3}\Z")
_MEMBER = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
_WEBHOOK_USER = re.compile(r"[1-9][0-9]{0,17}\Z")
_WEBHOOK_CODE = re.compile(r"[A-Za-z0-9_-]{8,128}\Z")
_DIGITS = re.compile(r"[0-9]{1,18}\Z")
_REFERENCE = re.compile(r"(?:0|[1-9][0-9]{0,17})\Z")
_STAGE = re.compile(r"[\x21-\x7e]{1,64}\Z")
_MONEY = re.compile(r"[0-9]{1,30}(?:\.[0-9]{1,30})?\Z")
_ISO = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})"
                  r"(?:\.([0-9]{1,6}))?(Z|[+-][0-9]{2}:[0-9]{2})\Z")
_FINAL = {"WON": "won", "LOSE": "lost", "APOLOGY": "lost"}
_ROOT_FIELDS = {"source", "complete", "snapshot_at", "portal", "currency", "timezone",
                "pipelines", "deals"}
_PORTAL_FIELDS = {"member_id", "domain"}
_PIPELINE_FIELDS = {"id", "stages"}
_STAGE_FIELDS = {"id", "sort_order", "outcome"}
_DEAL_FIELDS = {"id", "pipeline_id", "stage_id", "created_at", "updated_at", "closed_at",
                "budget_minor"}
_STORED_FIELDS = ("access_token", "refresh_token", "expires_at", "member_id", "domain")
_WEBHOOK_SETTINGS_REQUIRED = frozenset({"version", "portal", "portal_pin", "auth_type",
                                        "currency", "source_timezone"})
_WEBHOOK_SETTINGS_OPTIONAL = frozenset({"pagination"})
_OAUTH_SETTINGS_REQUIRED = _WEBHOOK_SETTINGS_REQUIRED | frozenset({"client_id", "redirect_uri"})
_OAUTH_SETTINGS_OPTIONAL = frozenset({"pagination", "oauth_endpoint"})
_IDENTITY_FIELDS = ("portal", "portal_pin", "currency", "source_timezone", "auth_type")
_FOREIGN_FILES = foreign_private_files("bitrix24")


def _fail(code: str):
    # `from None` keeps an incidental parser exception out of error chains.
    raise BridgeError(code) from None


def _printable(value, limit) -> bool:
    return (type(value) is str and 1 <= len(value) <= limit and value.isascii()
            and all(33 <= ord(char) <= 126 for char in value))


def _credential(value, code="b24_invalid_tokens"):
    if not _printable(value, 16384):
        _fail(code)
    return value


def _member_id(value, code="b24_invalid_tokens"):
    if type(value) is not str or not _MEMBER.fullmatch(value):
        _fail(code)
    return value


def _host(value, code="b24_invalid_portal"):
    """Normalize a bare DNS name or IPv4 literal; everything else rejects."""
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


def portal_scope(member_id: str, domain: str) -> str:
    """Return the NUL-framed portal binding scope consumed by core.pseudonym_key."""
    return f"{_member_id(member_id, 'b24_invalid_portal_pin')}\0{_host(domain, 'b24_invalid_portal_pin')}"


def _url(value, code):
    """Split a configured URL or bare host into (scheme, host, port, path, query)."""
    if not _printable(value, 2048):
        _fail(code)
    bad = False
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


def _origin(scheme, host, port):
    if port is None or (scheme, port) in (("https", 443), ("http", 80)):
        return scheme + "://" + host
    return f"{scheme}://{host}:{port}"


def _plain(scheme, host, code, allowed=False):
    # Plain HTTP exists only for an explicitly enabled loopback test endpoint.
    if scheme == "http" and not (allowed and _LOOPBACK.fullmatch(host)):
        _fail(code)


def _portal(value, *, plain_loopback=False):
    if type(value) is str and ("?" in value or "#" in value):
        _fail("b24_invalid_portal")
    scheme, host, port, path, query = _url(value, "b24_invalid_portal")
    if path not in ("", "/") or query:
        _fail("b24_invalid_portal")
    _plain(scheme, host, "b24_invalid_portal", plain_loopback)
    return _origin(scheme, host, port), host


def _oauth(value, *, plain_loopback=False):
    if type(value) is str and ("?" in value or "#" in value):
        _fail("b24_invalid_oauth_endpoint")
    scheme, host, port, path, query = _url(value, "b24_invalid_oauth_endpoint")
    if query or path.rstrip("/") != "/oauth/token":
        _fail("b24_invalid_oauth_endpoint")
    _plain(scheme, host, "b24_invalid_oauth_endpoint", plain_loopback)
    return _origin(scheme, host, port) + "/oauth/token/"


def _configuration(client_id, redirect_uri, *, plain_loopback=False):
    _credential(client_id, "b24_invalid_credentials")
    scheme, host, port, path, query = _url(redirect_uri, "b24_invalid_redirect_uri")
    _plain(scheme, host, "b24_invalid_redirect_uri", plain_loopback)


def _webhook(value, portal_origin, portal_host, *, plain_loopback=False):
    """Validate an incoming webhook URL and verify it matches the configured portal."""
    if not _printable(value, 2048) or "://" not in value or "?" in value or "#" in value:
        _fail("b24_invalid_credentials")
    scheme, host, port, path, query = _url(value, "b24_invalid_credentials")
    if query:
        _fail("b24_invalid_credentials")
    _plain(scheme, host, "b24_invalid_credentials", plain_loopback)
    trimmed = path[:-1] if path.endswith("/") else path
    parts = trimmed.split("/")
    if len(parts) != 4 or parts[0] != "" or parts[1] != "rest":
        _fail("b24_invalid_credentials")
    user_id, webhook_code = parts[2], parts[3]
    if not _WEBHOOK_USER.fullmatch(user_id) or int(user_id) > MAX_INTEGER:
        _fail("b24_invalid_credentials")
    if not _WEBHOOK_CODE.fullmatch(webhook_code):
        _fail("b24_invalid_credentials")
    webhook_origin = _origin(scheme, host, port)
    if host != portal_host or webhook_origin != portal_origin:
        _fail("b24_portal_mismatch")
    canonical = f"{webhook_origin}/rest/{user_id}/{webhook_code}/"
    return user_id, canonical


def _timezone(value):
    if type(value) is not str or value not in _TIMEZONES:
        _fail("b24_invalid_timezone")
    bad = False
    try:
        zone = ZoneInfo(value)
    except (ValueError, OSError, ZoneInfoNotFoundError):
        bad = True
    if bad:
        _fail("b24_invalid_timezone")
    return zone


def _pagination_mode(value, code="b24_invalid_pagination"):
    if type(value) is not str or value not in PAGINATION_MODES:
        _fail(code)
    return value


def _endpoint(value, domain):
    scheme, host, port, path, query = _url(value, "b24_portal_mismatch")
    if host != domain or query or path.rstrip("/") != "/rest":
        _fail("b24_portal_mismatch")
    _plain(scheme, host, "b24_portal_mismatch", _LOOPBACK.fullmatch(host))
    return _origin(scheme, host, port) + "/rest/"


def _pin(value, host):
    if type(value) is not dict or set(value) != _PORTAL_FIELDS:
        _fail("b24_invalid_portal_pin")
    member = _member_id(value["member_id"], "b24_invalid_portal_pin")
    if _host(value["domain"], "b24_invalid_portal_pin") != host:
        _fail("b24_portal_mismatch")
    return member


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _stdlib_transport(method, url, headers, body, timeout, max_body):
    # Proxy environment variables are deliberately ignored to keep credentials
    # from being routed through an ambient proxy without an explicit decision.
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    request = Request(url, data=body, headers=headers, method=method)
    try:
        response = opener.open(request, timeout=timeout)
    except HTTPError as exc:
        # OAuth and API problem bodies can contain personal data or credentials.
        # They are unnecessary for the safe public error and are never read.
        status = exc.code
        response_headers = dict(exc.headers)
        exc.close()
        return status, response_headers, b""
    with response:
        payload = response.read(max_body + 1)
        return response.status, dict(response.headers), payload


def _request(transport, method, url, headers, body=None):
    failure = None
    try:
        result = transport(method, url, headers, body, TIMEOUT, MAX_BODY)
        status, response_headers, payload = result
        if (type(status) is not int or not isinstance(response_headers, dict)
                or not isinstance(payload, bytes)):
            raise ValueError
        if len(payload) > MAX_BODY:
            failure = "b24_response_too_large"
    except BridgeError as error:
        failure = error.code
    except Exception:
        failure = "b24_network_error"
    if failure is not None:
        # Raised outside the handler so neither URLs nor secret paths stay chained.
        raise BridgeError(failure) from None
    return status, response_headers, payload


def _json(payload):
    bad = False
    try:
        value = json.loads(payload, parse_float=Decimal,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        if not isinstance(value, dict):
            raise ValueError
    except (ValueError, UnicodeError, RecursionError):
        bad = True
    if bad:
        raise BridgeError("b24_invalid_response") from None
    return value


def _identity(tokens):
    """Validate the credential and portal identity fields of a token response."""
    if type(tokens) is not dict:
        _fail("b24_invalid_tokens")
    state = {"access_token": _credential(tokens.get("access_token")),
             "refresh_token": _credential(tokens.get("refresh_token")),
             "member_id": _member_id(tokens.get("member_id")),
             "domain": _host(tokens.get("domain"), "b24_invalid_tokens")}
    if "client_endpoint" in tokens:
        state["client_endpoint"] = _endpoint(tokens["client_endpoint"], state["domain"])
    return state


def _normalized_tokens(tokens):
    state = _identity(tokens)
    seconds = tokens.get("expires", tokens.get("expires_in"))
    if type(seconds) is not int or not 1 <= seconds <= 366 * 86400:
        _fail("b24_invalid_tokens")
    return {**state, "expires_at": int(time.time()) + seconds}


def _stored_token_state(raw, *, error_code="b24_token_storage_error", allow_pending=True):
    allowed = set(_STORED_FIELDS) | {"client_endpoint"}
    if allow_pending:
        allowed.add("refresh_pending")
    if type(raw) is not dict or not set(_STORED_FIELDS) <= set(raw) or not set(raw) <= allowed:
        _fail(error_code)
    bad = False
    try:
        state = _identity(raw)
        expiry, pending = raw["expires_at"], raw.get("refresh_pending")
        if type(expiry) is not int or not 0 <= expiry <= MAX_INTEGER:
            raise ValueError
        if "refresh_pending" in raw and pending is not True:
            raise ValueError
        state["expires_at"] = expiry
        if pending:
            state["refresh_pending"] = True
    except (BridgeError, ValueError, TypeError, KeyError):
        bad = True
    if bad:
        raise BridgeError(error_code) from None
    return state


def _load_token_envelope(path, *, expected_secret=None):
    failure = False
    try:
        raw = read_private_json(path)
    except BridgeError:
        failure = True
    if failure:
        raise BridgeError("b24_token_storage_error") from None
    if type(raw) is dict and raw.get("auth_type") == "oauth" and "tokens" in raw:
        if (set(raw) != {"version", "auth_type", "client_secret", "tokens"}
                or type(raw["version"]) is not int or raw["version"] != 1):
            _fail("b24_token_storage_error")
        secret = _credential(raw["client_secret"], "b24_token_storage_error")
        if expected_secret is not None and secret != expected_secret:
            _fail("b24_token_storage_error")
        state = _stored_token_state(raw["tokens"], error_code="b24_token_storage_error",
                                    allow_pending=True)
        return state, {"version": 1, "auth_type": "oauth", "client_secret": secret}
    return _stored_token_state(raw, error_code="b24_token_storage_error", allow_pending=True), None


def _load_tokens(path):
    state, _ = _load_token_envelope(path)
    return state


def _private_parent(path):
    failure = False
    try:
        current, missing = path.parent, []
        while not current.exists():
            missing.append(current)
            current = current.parent
        for directory in reversed(missing):
            directory.mkdir(mode=0o700)
        info = path.parent.lstat()
        # An existing directory is checked, never chmod-ed: it may be shared.
        if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077 or path.is_symlink():
            raise OSError
    except OSError:
        failure = True
    if failure:
        raise BridgeError("b24_token_storage_error") from None


def _write_tokens(path, state, *, envelope=None):
    _private_parent(path)
    payload = state if envelope is None else {**envelope, "tokens": state}
    failure = False
    try:
        write_private_json(path, payload)
    except BridgeError:
        failure = True
    if failure:
        raise BridgeError("b24_token_storage_error") from None


def save_tokens(path: Path, tokens: dict, *, portal_pin=None) -> None:
    """Trusted setup operation, never an LLM tool: atomically store a token pair.

    The first trusted save fixes member_id/domain of this installation. An
    explicit portal_pin refuses tokens of any other portal.
    """
    normalized = _normalized_tokens(tokens)
    if portal_pin is not None:
        if _pin(portal_pin, normalized["domain"]) != normalized["member_id"]:
            _fail("b24_portal_mismatch")
    _write_tokens(Path(path), normalized)


@contextmanager
def _refresh_lock(path):
    _private_parent(path)
    lock_path = path.with_name(path.name + ".lock")
    descriptor = None
    storage_failed = False
    busy = False
    try:
        try:
            descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise OSError
            os.fchmod(descriptor, 0o600)
            deadline = time.monotonic() + LOCK_WAIT
            while True:
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        busy = True
                        break
                    time.sleep(0.05)
        except OSError:
            storage_failed = True
        if busy:
            raise BridgeError("b24_refresh_busy")
        if storage_failed:
            raise BridgeError("b24_token_storage_error")
        yield
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _token_exchange(endpoint, payload, transport):
    status, _, body = _request(
        transport, "POST", endpoint,
        {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        urlencode(payload).encode("ascii"),
    )
    if 300 <= status <= 399:
        raise BridgeError("b24_redirect_rejected")
    if status != 200:
        raise BridgeError("b24_authorization_failed")
    return _normalized_tokens(_json(body))


def exchange_code(portal, client_id, client_secret, redirect_uri, code, *,
                  oauth_endpoint=OAUTH_ENDPOINT, transport=None,
                  loopback_http: bool = False) -> dict:
    """Trusted authorization-service primitive; never ship its secret to clients."""
    if type(loopback_http) is not bool:
        _fail("b24_invalid_portal")
    plain = loopback_http or (transport is not None)
    host = _portal(portal, plain_loopback=plain)[1]
    _configuration(client_id, redirect_uri, plain_loopback=plain)
    tokens = _token_exchange(
        _oauth(oauth_endpoint, plain_loopback=plain),
        {"grant_type": "authorization_code", "client_id": client_id,
         "client_secret": _credential(client_secret, "b24_invalid_credentials"),
         "redirect_uri": redirect_uri, "code": _credential(code, "b24_invalid_credentials")},
        transport or _stdlib_transport)
    if tokens["domain"] != host:
        _fail("b24_portal_mismatch")
    return tokens


def _budget_minor(value):
    """Convert an exact decimal amount into minor units without rounding."""
    if type(value) is int:
        amount = Decimal(value)
    elif type(value) is str and _MONEY.fullmatch(value):
        bad = False
        try:
            amount = Decimal(value)
        except InvalidOperation:
            bad = True
        if bad:
            _fail("b24_invalid_money")
    elif type(value) is Decimal and value.is_finite():
        amount = value
    else:
        _fail("b24_invalid_money")
    sign, digits, exponent = amount.as_tuple()
    if sign or len(digits) > 40 or not -40 <= exponent <= 20:
        _fail("b24_invalid_money")
    coefficient = int("".join(str(digit) for digit in digits))
    if exponent >= -2:
        result = coefficient * 10 ** (exponent + 2)
    else:
        result, remainder = divmod(coefficient, 10 ** (-exponent - 2))
        if remainder:
            _fail("b24_invalid_money")
    if result > MAX_INTEGER:
        _fail("b24_invalid_money")
    return result


def _range(epoch):
    if type(epoch) is not int or not MIN_TIMESTAMP <= epoch < MAX_TIMESTAMP:
        _fail("b24_invalid_dates")
    return epoch


def _object(value, fields, code="b24_invalid_snapshot"):
    if type(value) is not dict or set(value) != fields:
        _fail(code)


def _integer(value, lower, upper, code):
    if type(value) is not int or not lower <= value <= upper:
        _fail(code)
    return value


def _extract_items(document, *, allow_items_wrapper=False):
    result = document.get("result")
    if allow_items_wrapper and type(result) is dict:
        batch = result.get("items")
    else:
        batch = result
    if (type(batch) is not list or len(batch) > MAX_PAGE_ITEMS
            or not all(type(item) is dict for item in batch)):
        raise BridgeError("b24_invalid_response")
    return batch


class _BaseBitrixClient:
    def _init_common(self, *, currency: str, timezone: str, pagination: str,
                     empty_opportunity_zero: bool, transport):
        if type(currency) is not str or currency not in CURRENCIES:
            raise BridgeError("b24_unsupported_currency")
        if type(empty_opportunity_zero) is not bool:
            raise BridgeError("b24_settings_invalid")
        self.currency = currency
        self.zone = _timezone(timezone)
        self.pagination = _pagination_mode(pagination)
        self.empty_opportunity_zero = empty_opportunity_zero
        self.transport = transport or _stdlib_transport
        self._received = 0

    def _portal_identity(self) -> dict:
        raise NotImplementedError

    def _call(self, method, params) -> dict:
        raise NotImplementedError

    def _collection(self, method, params, limit, *, allow_items_wrapper=False, max_pages=None):
        items, offset, declared = [], None, None
        page_cap = MAX_PAGES if max_pages is None else max_pages
        for _ in range(page_cap):
            query = dict(params)
            if offset is not None:
                query["start"] = offset
            document = self._call(method, query)
            batch = _extract_items(document, allow_items_wrapper=allow_items_wrapper)
            total = document.get("total")
            if total is not None and (type(total) is not int or total < 0):
                raise BridgeError("b24_invalid_response")
            if total is not None and total > limit:
                raise BridgeError("b24_snapshot_too_large")
            # A changing total means the source moved during the traversal.
            if declared is not None and total is not None and declared != total:
                raise BridgeError("b24_incomplete_snapshot")
            declared = total if total is not None else declared
            following = document.get("next")
            if following is not None:
                current = offset or 0
                # A cursor must advance within one page and never on an empty page.
                if (type(following) is not int or not current < following <= current + MAX_PAGE_ITEMS
                        or not batch):
                    raise BridgeError("b24_invalid_pagination")
            items.extend(batch)
            if len(items) > limit:
                raise BridgeError("b24_snapshot_too_large")
            if following is None:
                # A declared total that was not reached means a truncated read.
                if total is not None and total != len(items):
                    raise BridgeError("b24_incomplete_snapshot")
                return items
            offset = following
        raise BridgeError("b24_page_limit")

    def _keyset_collection(self, method, params, limit, *, allow_items_wrapper=False, max_pages=None):
        """Traverse ordered integer-ID records via start=-1 and filter[>ID]=last_id.

        Bitrix24 REST returns up to KEYSET_PAGE_SIZE (50) rows per page and skips
        heavy SQL COUNT(*) when start=-1. A page with fewer than KEYSET_PAGE_SIZE
        rows (including an empty page) terminates the traversal immediately.
        """
        items, last_id = [], None
        page_cap = MAX_PAGES if max_pages is None else max_pages
        for _ in range(page_cap):
            query = dict(params)
            query["start"] = -1
            if last_id is not None:
                query["filter[>ID]"] = last_id
            document = self._call(method, query)
            batch = _extract_items(document, allow_items_wrapper=allow_items_wrapper)
            if not batch:
                return items
            for item in batch:
                identifier = _reference(item.get("ID"))
                if last_id is not None and identifier <= last_id:
                    raise BridgeError("b24_invalid_pagination")
                last_id = identifier
            items.extend(batch)
            if len(items) > limit:
                raise BridgeError("b24_snapshot_too_large")
            if len(batch) < KEYSET_PAGE_SIZE:
                return items
        raise BridgeError("b24_page_limit")

    def _timestamp(self, value, strict):
        match = _ISO.fullmatch(value) if type(value) is str else None
        if match is None:
            _fail("b24_invalid_dates")
        year, month, day, hour, minute, second, _, offset = match.groups()
        bad = False
        try:
            if offset != "Z" and (int(offset[1:3]) > 23 or int(offset[4:6]) > 59):
                raise ValueError
            moment = datetime(int(year), int(month), int(day), int(hour), int(minute), int(second))
        except ValueError:
            bad = True
        if bad:
            _fail("b24_invalid_dates")
        shift = 0 if offset == "Z" else (1 if offset[0] == "+" else -1) * (
            int(offset[1:3]) * 60 + int(offset[4:6]))
        overflow = False
        try:
            moment = moment.replace(tzinfo=timezone(timedelta(minutes=shift)))
            # The configured zone must be the zone of the API dates: date-only
            # source values are midnight of that zone.
            if strict and moment.utcoffset() != self.zone.utcoffset(moment):
                _fail("b24_timezone_mismatch")
            epoch = int(moment.timestamp())
        except (OverflowError, OSError):
            overflow = True
        if overflow:
            _fail("b24_invalid_dates")
        return _range(epoch)

    def _closed(self, item, outcome, created, updated):
        if outcome == "open":
            return None  # CLOSEDATE of an open deal is a planned date.
        value = item.get("CLOSEDATE")
        if value in (None, ""):
            return None
        try:
            moment = self._timestamp(value, False)
        except BridgeError as error:
            if error.code != "b24_invalid_dates":
                raise
            return None
        if created <= moment <= updated:
            return moment
        # CLOSEDATE is a calendar date at local midnight: a closing on the
        # creation day precedes the creation time. Keep that day's attribution.
        if (moment < created and datetime.fromtimestamp(moment, self.zone).date()
                == datetime.fromtimestamp(created, self.zone).date()):
            return created
        return None  # An edited date outside the deal's lifetime is not a fact.

    def _categories(self):
        result = self._call("crm.dealcategory.default.get", {}).get("result")
        expected = _reference(result.get("ID") if type(result) is dict else result)
        categories = {0}  # The general direction always exists and is never listed.
        for item in self._collection("crm.dealcategory.list", {}, MAX_PIPELINES - 1):
            category = _reference(item.get("ID"))
            if category != 0 and category in categories:
                raise BridgeError("b24_invalid_response")
            categories.add(category)
        if expected not in categories:
            raise BridgeError("b24_invalid_response")
        return sorted(categories)

    def _pipeline(self, category):
        items = self._collection("crm.dealcategory.stage.list", {"ID": category},
                                 MAX_STAGES_PER_PIPELINE)
        if items and all(item.get("SEMANTICS") in (None, "") for item in items):
            # Real Bitrix24 crm.dealcategory.stage.list omits SEMANTICS (needed for APOLOGY
            # and custom failed stages). Enrich from crm.status.list when available.
            entity_id = "DEAL_STAGE" if category == 0 else f"DEAL_STAGE_{category}"
            status_items = None
            rethrow = None
            try:
                status_items = self._collection(
                    "crm.status.list", {"filter[ENTITY_ID]": entity_id},
                    MAX_STAGES_PER_PIPELINE,
                )
            except BridgeError as error:
                if error.code in (
                    "b24_authorization_failed", "b24_access_denied",
                    "b24_temporarily_unavailable", "b24_network_error",
                    "b24_redirect_rejected", "b24_portal_mismatch",
                ):
                    rethrow = error.code
                status_items = None
            if rethrow is not None:
                raise BridgeError(rethrow)
            if status_items:
                sem_by_id = {}
                for st in status_items:
                    sid = st.get("STATUS_ID")
                    sem = st.get("SEMANTICS")
                    if type(sid) is str and sem in ("P", "S", "F"):
                        sem_by_id[sid] = sem
                enriched = []
                for item in items:
                    sid = item["STATUS_ID"] if type(item.get("STATUS_ID")) is str else item.get("ID")
                    if type(sid) is str and sid in sem_by_id:
                        enriched.append({**item, "SEMANTICS": sem_by_id[sid]})
                    else:
                        enriched.append(item)
                items = enriched
        stages, seen = [], set()
        for item in items:
            stage = _stage(item)
            if stage["id"] in seen:
                raise BridgeError("b24_invalid_response")
            seen.add(stage["id"])
            stages.append(stage)
        if not stages:
            raise BridgeError("b24_invalid_response")
        return {"id": str(category), "stages": stages}

    def _deals(self, outcomes):
        params = {"select[]": list(DEAL_FIELDS), "order[ID]": "ASC"}
        if self.pagination == "keyset":
            items = self._keyset_collection("crm.deal.list", params, MAX_LEADS)
        else:
            items = self._collection("crm.deal.list", params, MAX_LEADS)
        deals, seen, total = [], set(), 0
        for item in items:
            identifier = _reference(item.get("ID"))
            if identifier in seen:
                raise BridgeError("b24_invalid_response")
            seen.add(identifier)
            category = item.get("CATEGORY_ID")
            # A deal without a direction belongs to the general direction (ID 0).
            pipeline = "0" if category in (None, "") else str(_reference(category))
            stage = _stage_id(item.get("STAGE_ID"))
            outcome = outcomes.get((pipeline, stage))
            if outcome is None:
                raise BridgeError("b24_broken_reference")
            _consistent(item, outcome)
            created = self._timestamp(item.get("DATE_CREATE"), True)
            updated = self._timestamp(item.get("DATE_MODIFY"), True)
            if updated < created:
                raise BridgeError("b24_invalid_dates")
            if item.get("CURRENCY_ID") != self.currency:
                raise BridgeError("b24_currency_mismatch")
            opportunity = item.get("OPPORTUNITY")
            if self.empty_opportunity_zero and opportunity in (None, ""):
                minor = 0
            else:
                minor = _budget_minor(opportunity)
            total += minor
            if total > MAX_INTEGER:
                raise BridgeError("b24_invalid_money")
            deals.append({"id": str(identifier), "pipeline_id": pipeline, "stage_id": stage,
                          "created_at": created, "updated_at": updated,
                          "closed_at": self._closed(item, outcome, created, updated),
                          "budget_minor": minor})
        return sorted(deals, key=lambda deal: int(deal["id"]))

    def fetch_snapshot(self) -> dict:
        """Return a complete allowlisted snapshot or raise a safe BridgeError."""
        self._received = 0
        portal = self._portal_identity()
        pipelines = [self._pipeline(category) for category in self._categories()]
        outcomes = {(pipeline["id"], stage["id"]): stage["outcome"]
                    for pipeline in pipelines for stage in pipeline["stages"]}
        return {
            "source": SOURCE, "complete": True,
            "snapshot_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "portal": portal,
            "currency": self.currency, "timezone": self.zone.key,
            "pipelines": pipelines, "deals": self._deals(outcomes),
        }


class BitrixClient(_BaseBitrixClient):
    """Bitrix24 OAuth 2.0 client with anti-replay refresh_token rotation."""

    def __init__(self, portal: str, client_id: str, client_secret: str, redirect_uri: str,
                 token_path: Path, *, currency: str, timezone: str, portal_pin=None,
                 oauth_endpoint=OAUTH_ENDPOINT, pagination: str = "offset",
                 empty_opportunity_zero: bool = False, transport=None,
                 loopback_http: bool = False):
        if type(loopback_http) is not bool:
            _fail("b24_invalid_portal")
        plain = loopback_http or (transport is not None)
        self.origin, self.host = _portal(portal, plain_loopback=plain)
        _configuration(client_id, redirect_uri, plain_loopback=plain)
        self.client_secret = _credential(client_secret, "b24_invalid_credentials")
        self._init_common(currency=currency, timezone=timezone, pagination=pagination,
                          empty_opportunity_zero=empty_opportunity_zero, transport=transport)
        self.client_id, self.redirect_uri = client_id, redirect_uri
        self.token_path = Path(token_path)
        self.oauth_endpoint = _oauth(oauth_endpoint, plain_loopback=plain)
        self.member_id = None if portal_pin is None else _pin(portal_pin, self.host)

    def __repr__(self) -> str:
        return f"<BitrixClient host={self.host!r}>"

    def _check(self, state):
        """Compare a token state with the configured portal and the fixed pin."""
        expected = self.origin + "/rest/"
        if (state["domain"] != self.host
                or self.member_id is not None and state["member_id"] != self.member_id
                or state.get("client_endpoint", expected) != expected):
            _fail("b24_portal_mismatch")

    def _state(self):
        state, _ = _load_token_envelope(self.token_path, expected_secret=self.client_secret)
        self._check(state)
        return state

    def _portal_identity(self) -> dict:
        state = self._state()
        return {"member_id": state["member_id"], "domain": state["domain"]}

    def refresh(self) -> None:
        self._refresh(self._state()["access_token"])

    def _refresh(self, stale):
        with _refresh_lock(self.token_path):
            tokens, envelope = _load_token_envelope(self.token_path,
                                                    expected_secret=self.client_secret)
            if tokens["access_token"] != stale:
                self._check(tokens)
                return  # A concurrent process already rotated the pair.
            if tokens.get("refresh_pending"):
                raise BridgeError("b24_reauthorization_required")
            self._check(tokens)
            # Persist before the one-use POST. Even a process crash leaves a
            # conservative reauthorization marker, preventing accidental replay.
            _write_tokens(self.token_path, {**tokens, "refresh_pending": True},
                          envelope=envelope)
            mismatch = False
            reauth = False
            try:
                rotated = _token_exchange(self.oauth_endpoint, {
                    "grant_type": "refresh_token", "client_id": self.client_id,
                    "client_secret": self.client_secret,
                    "refresh_token": tokens["refresh_token"],
                    "redirect_uri": self.redirect_uri}, self.transport)
                self._check(rotated)
                if rotated["member_id"] != tokens["member_id"]:
                    _fail("b24_portal_mismatch")
                _write_tokens(self.token_path, rotated, envelope=envelope)
            except BridgeError as error:
                if error.code == "b24_portal_mismatch":
                    mismatch = True
                else:
                    reauth = True
            if mismatch:
                raise BridgeError("b24_portal_mismatch") from None
            if reauth:
                # No source error bodies and no ambiguous POST retries. A new
                # trusted setup replaces this token file after reauthorization.
                raise BridgeError("b24_reauthorization_required") from None

    def _call(self, method, params):
        access = self._state()["access_token"]
        auth_retried, retries = False, 0
        while True:
            url = self.origin + "/rest/" + method
            query = urlencode(params, doseq=True)
            if query:
                url += "?" + query
            try:
                status, _, payload = _request(self.transport, "GET", url,
                                              {"Authorization": "Bearer " + access,
                                               "Accept": "application/json"})
            except BridgeError as error:
                if error.code != "b24_network_error" or retries >= MAX_GET_RETRIES:
                    raise
                time.sleep(0.25 * 2 ** retries)
                retries += 1
                continue
            self._received += len(payload)
            if self._received > MAX_TOTAL_BODY:
                raise BridgeError("b24_snapshot_too_large")
            unauthorized = status == 401
            if 300 <= status <= 399:
                raise BridgeError("b24_redirect_rejected")
            if status == 429 or 500 <= status <= 599:
                if retries < MAX_GET_RETRIES:
                    time.sleep(0.25 * 2 ** retries)
                    retries += 1
                    continue
                raise BridgeError("b24_temporarily_unavailable")
            # Problem bodies are never interpreted: the status carries the class.
            if status == 403:
                raise BridgeError("b24_access_denied")
            if status == 400:
                if payload:
                    try:
                        err_doc = _json(payload)
                        err_code = err_doc.get("error")
                        if type(err_code) is str and err_code.upper() in _AUTH_ERRORS:
                            unauthorized = True
                    except BridgeError:
                        pass
                if not unauthorized:
                    raise BridgeError("b24_api_error")
            if not unauthorized and status != 200:
                raise BridgeError("b24_http_error")
            if not unauthorized:
                document = _json(payload)
                error = document.get("error")
                if error is not None:
                    if type(error) is not str:
                        raise BridgeError("b24_invalid_response")
                    code = error.upper()
                    if code in _AUTH_ERRORS:
                        unauthorized = True
                    elif code in _DENIED_ERRORS:
                        raise BridgeError("b24_access_denied")
                    elif code in _LIMIT_ERRORS:
                        if retries < MAX_GET_RETRIES:
                            time.sleep(0.25 * 2 ** retries)
                            retries += 1
                            continue
                        raise BridgeError("b24_temporarily_unavailable")
                    else:
                        raise BridgeError("b24_api_error")
            if not unauthorized:
                return document
            if auth_retried:
                raise BridgeError("b24_authorization_failed")
            self._refresh(access)
            access = self._state()["access_token"]
            auth_retried = True


class BitrixWebhookClient(_BaseBitrixClient):
    """Bitrix24 Incoming Webhook client; webhook secret never enters errors/repr."""

    def __init__(self, portal: str, webhook_url: str, *, currency: str, timezone: str,
                 portal_pin=None, pagination: str = "keyset",
                 empty_opportunity_zero: bool = True, transport=None,
                 loopback_http: bool = False):
        if type(loopback_http) is not bool:
            _fail("b24_invalid_portal")
        plain = loopback_http or (transport is not None)
        self.origin, self.host = _portal(portal, plain_loopback=plain)
        user_id, canonical = _webhook(webhook_url, self.origin, self.host, plain_loopback=plain)
        self._init_common(currency=currency, timezone=timezone, pagination=pagination,
                          empty_opportunity_zero=empty_opportunity_zero, transport=transport)
        self.user_id = user_id
        self._webhook_base = canonical
        self.member_id = (f"webhook-{user_id}" if portal_pin is None
                          else _pin(portal_pin, self.host))

    def __repr__(self) -> str:
        return f"<BitrixWebhookClient host={self.host!r} user_id={self.user_id!r}>"

    def _portal_identity(self) -> dict:
        return {"member_id": self.member_id, "domain": self.host}

    def _call(self, method, params):
        retries = 0
        body = urlencode(params, doseq=True).encode("ascii")
        headers = {"Content-Type": "application/x-www-form-urlencoded",
                   "Accept": "application/json"}
        url = f"{self._webhook_base}{method}.json"
        while True:
            try:
                status, _, payload = _request(self.transport, "POST", url, headers, body)
            except BridgeError as error:
                if error.code != "b24_network_error" or retries >= MAX_GET_RETRIES:
                    raise
                time.sleep(0.25 * 2 ** retries)
                retries += 1
                continue
            self._received += len(payload)
            if self._received > MAX_TOTAL_BODY:
                raise BridgeError("b24_snapshot_too_large")
            if 300 <= status <= 399:
                raise BridgeError("b24_redirect_rejected")
            if status == 429 or 500 <= status <= 599:
                if retries < MAX_GET_RETRIES:
                    time.sleep(0.25 * 2 ** retries)
                    retries += 1
                    continue
                raise BridgeError("b24_temporarily_unavailable")
            if status == 401:
                raise BridgeError("b24_authorization_failed")
            if status == 403:
                raise BridgeError("b24_access_denied")
            if status == 400:
                code_400 = "b24_api_error"
                if payload:
                    try:
                        err_code = _json(payload).get("error")
                        if type(err_code) is str:
                            upper = err_code.upper()
                            if upper in _WEBHOOK_AUTH_ERRORS:
                                code_400 = "b24_authorization_failed"
                            elif upper in _DENIED_ERRORS:
                                code_400 = "b24_access_denied"
                    except BridgeError:
                        pass
                raise BridgeError(code_400)
            if status != 200:
                raise BridgeError("b24_http_error")
            document = _json(payload)
            error = document.get("error")
            if error is not None:
                if type(error) is not str:
                    raise BridgeError("b24_invalid_response")
                code = error.upper()
                if code in _WEBHOOK_AUTH_ERRORS:
                    raise BridgeError("b24_authorization_failed")
                if code in _DENIED_ERRORS:
                    raise BridgeError("b24_access_denied")
                if code in _LIMIT_ERRORS:
                    if retries < MAX_GET_RETRIES:
                        time.sleep(0.25 * 2 ** retries)
                        retries += 1
                        continue
                    raise BridgeError("b24_temporarily_unavailable")
                raise BridgeError("b24_api_error")
            return document


WebhookBitrixClient = BitrixWebhookClient


def fetch_stage_history(client: _BaseBitrixClient) -> list[dict]:
    """Fetch Deal (entityTypeId=2) stage transitions ready for money_spine.ingest_spine."""
    if not isinstance(client, _BaseBitrixClient):
        _fail("b24_settings_invalid")
    client._received = 0
    client._portal_identity()
    params = {
        "entityTypeId": 2,
        "order[ID]": "ASC",
        "select[]": list(STAGE_HISTORY_FIELDS),
    }
    history_pages = MAX_STAGE_HISTORY_PAGES if MAX_PAGES == 2002 else MAX_PAGES
    if client.pagination == "keyset":
        items = client._keyset_collection("crm.stagehistory.list", params,
                                          MAX_STAGE_HISTORY, allow_items_wrapper=True,
                                          max_pages=history_pages)
    else:
        items = client._collection("crm.stagehistory.list", params,
                                   MAX_STAGE_HISTORY, allow_items_wrapper=True,
                                   max_pages=history_pages)
    transitions: list[dict] = []
    last_id = None
    per_deal_state: dict[str, tuple[int, dict, int]] = {}
    for item in items:
        record_id = _integer(_reference(item.get("ID")), 1, MAX_INTEGER, "b24_invalid_response")
        if last_id is not None and record_id <= last_id:
            raise BridgeError("b24_invalid_pagination")
        last_id = record_id
        owner_id = _integer(_reference(item.get("OWNER_ID")), 1, MAX_INTEGER,
                            "b24_invalid_response")
        deal_id = str(owner_id)
        raw_cat = item.get("CATEGORY_ID")
        cat_id = 0 if raw_cat in (None, "") else _reference(raw_cat)
        stage_id = _stage_id(item.get("STAGE_ID"))
        changed_at = client._timestamp(item.get("CREATED_TIME"), True)
        to_stage = {"pipeline_id": str(cat_id), "stage_id": stage_id}
        previous = per_deal_state.get(deal_id)
        if previous is None:
            per_deal_state[deal_id] = (1, to_stage, changed_at)
            transitions.append({
                "deal": deal_id,
                "seq": 0,
                "from_stage": None,
                "to_stage": dict(to_stage),
                "changed_at": changed_at,
            })
        else:
            next_seq, prev_stage, prev_at = previous
            if changed_at < prev_at:
                raise BridgeError("b24_invalid_dates")
            if prev_stage == to_stage:
                # Bitrix24 occasionally logs redundant entries on the same stage;
                # skip no-op repeats so transitions strictly change stage.
                per_deal_state[deal_id] = (next_seq, prev_stage, changed_at)
                continue
            per_deal_state[deal_id] = (next_seq + 1, to_stage, changed_at)
            transitions.append({
                "deal": deal_id,
                "seq": next_seq,
                "from_stage": dict(prev_stage),
                "to_stage": dict(to_stage),
                "changed_at": changed_at,
            })
    return transitions


def load_b24_settings(value: dict, *, loopback_http: bool = False) -> dict:
    """Validate and normalize a private Bitrix24 binding document (`b24.json`)."""
    if type(loopback_http) is not bool or type(value) is not dict:
        _fail("b24_settings_invalid")
    version = value.get("version")
    auth_type = value.get("auth_type")
    if type(version) is not int or version != 1:
        _fail("b24_settings_invalid")
    if type(auth_type) is not str or auth_type not in AUTH_TYPES:
        _fail("b24_settings_invalid")
    keys = set(value)
    if auth_type == "webhook":
        required, optional = _WEBHOOK_SETTINGS_REQUIRED, _WEBHOOK_SETTINGS_OPTIONAL
    else:
        required, optional = _OAUTH_SETTINGS_REQUIRED, _OAUTH_SETTINGS_OPTIONAL
    if not required <= keys or not keys <= (required | optional):
        _fail("b24_settings_invalid")
    origin, host = _portal(value["portal"], plain_loopback=loopback_http)
    member_id = _pin(value["portal_pin"], host)
    currency = value["currency"]
    if type(currency) is not str or currency not in CURRENCIES:
        _fail("b24_unsupported_currency")
    zone = _timezone(value["source_timezone"])
    pagination = _pagination_mode(value.get("pagination", "keyset"), "b24_settings_invalid")
    normalized = {
        "version": 1,
        "portal": origin,
        "portal_pin": {"member_id": member_id, "domain": host},
        "auth_type": auth_type,
        "currency": currency,
        "source_timezone": zone.key,
        "pagination": pagination,
    }
    if auth_type == "oauth":
        client_id, redirect_uri = value["client_id"], value["redirect_uri"]
        _configuration(client_id, redirect_uri, plain_loopback=loopback_http)
        oauth_endpoint = _oauth(value.get("oauth_endpoint", OAUTH_ENDPOINT),
                                plain_loopback=loopback_http)
        normalized.update(client_id=client_id, redirect_uri=redirect_uri,
                          oauth_endpoint=oauth_endpoint)
    return normalized


def _normalize_oauth_tokens_input(raw_tokens):
    if type(raw_tokens) is not dict:
        _fail("b24_invalid_tokens")
    if "expires" in raw_tokens or "expires_in" in raw_tokens:
        return _normalized_tokens(raw_tokens)
    if "expires_at" in raw_tokens:
        return _stored_token_state(raw_tokens, error_code="b24_invalid_tokens",
                                   allow_pending=False)
    _fail("b24_invalid_tokens")


def _credential_document(credentials: dict, settings: dict, *, loopback_http: bool = False) -> dict:
    if type(credentials) is not dict:
        _fail("b24_invalid_credentials")
    version = credentials.get("version")
    auth_type = credentials.get("auth_type")
    if type(version) is not int or version != 1 or auth_type != settings["auth_type"]:
        _fail("b24_invalid_credentials")
    host = settings["portal_pin"]["domain"]
    if auth_type == "webhook":
        if set(credentials) != {"version", "auth_type", "webhook_url"}:
            _fail("b24_invalid_credentials")
        _, canonical = _webhook(credentials["webhook_url"], settings["portal"], host,
                                plain_loopback=loopback_http)
        return {"version": 1, "auth_type": "webhook", "webhook_url": canonical}
    if set(credentials) != {"version", "auth_type", "client_secret", "tokens"}:
        _fail("b24_invalid_credentials")
    secret = _credential(credentials["client_secret"], "b24_invalid_credentials")
    stored_tokens = _normalize_oauth_tokens_input(credentials["tokens"])
    expected_endpoint = settings["portal"] + "/rest/"
    if (stored_tokens["domain"] != host
            or stored_tokens["member_id"] != settings["portal_pin"]["member_id"]
            or stored_tokens.get("client_endpoint", expected_endpoint) != expected_endpoint):
        _fail("b24_portal_mismatch")
    return {"version": 1, "auth_type": "oauth", "client_secret": secret,
            "tokens": stored_tokens}


def _require_unused(root: Path, tenant: str, private: Path):
    if any((private / name).exists() or (private / name).is_symlink()
           for name in _FOREIGN_FILES):
        _fail("b24_tenant_in_use")
    runtime_file = private / "runtime.json"
    if runtime_file.exists() or runtime_file.is_symlink():
        mode = read_private_json(runtime_file).get("mode")
        if mode != SOURCE:
            _fail("b24_tenant_in_use")


def bind_bitrix24(root: Path, tenant: str, settings: dict, credentials: dict, *,
                  update: bool = False, loopback_http: bool = False) -> dict:
    """Trusted setup: pin one Bitrix24 portal and store private credentials (`0600`).

    A bound tenant is never re-pointed to another portal, member_id, currency,
    timezone, or auth_type. `update=True` permits updating mutable transport
    options (such as `pagination` or OAuth client coordinates) and credentials.
    """
    if type(update) is not bool or type(loopback_http) is not bool:
        _fail("b24_settings_invalid")
    invalid_tenant = False
    try:
        _tenant(tenant)
    except BridgeError:
        invalid_tenant = True
    if invalid_tenant:
        raise BridgeError("b24_invalid_tenant") from None
    prepared_settings = settings
    if (type(settings) is dict and settings.get("auth_type") == "webhook"
            and "portal_pin" not in settings):
        if "portal" not in settings:
            _fail("b24_settings_invalid")
        origin, host = _portal(settings["portal"], plain_loopback=loopback_http)
        if (type(credentials) is not dict
                or set(credentials) != {"version", "auth_type", "webhook_url"}
                or type(credentials.get("version")) is not int or credentials["version"] != 1
                or credentials.get("auth_type") != "webhook"):
            _fail("b24_invalid_credentials")
        user_id, _ = _webhook(credentials["webhook_url"], origin, host,
                              plain_loopback=loopback_http)
        prepared_settings = {
            **settings,
            "portal_pin": {"member_id": f"webhook-{user_id}", "domain": host},
        }
    normalized = load_b24_settings(prepared_settings, loopback_http=loopback_http)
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
                current = load_b24_settings(read_private_json(binding),
                                            loopback_http=loopback_http)
                if (any(current[key] != normalized[key] for key in _IDENTITY_FIELDS)
                        or not update and current != normalized):
                    _fail("b24_binding_mismatch")
            else:
                database = analytics_path(root, tenant)
                if (database.exists() or database.is_symlink()
                        or auth.exists() or auth.is_symlink()):
                    _fail("b24_tenant_in_use")
            if normalized["auth_type"] == "oauth":
                with _refresh_lock(auth):
                    write_private_json(auth, cred_doc)
            else:
                write_private_json(auth, cred_doc)
            write_private_json(binding, normalized)
    except BridgeError as error:
        failure = error.code
    if failure is not None:
        raise BridgeError(failure)
    return {
        "ok": True,
        "bound": True,
        "tenant": tenant,
        "auth_type": normalized["auth_type"],
        "pagination": normalized["pagination"],
    }


def sync_bitrix24(root: Path, tenant: str, *, transport=None,
                  loopback_http: bool = False) -> dict:
    """Fetch a complete snapshot for a bound Bitrix24 tenant and publish atomically.

    Does not acquire runtime._lock(private) so runtime.run_once can invoke
    sync_bitrix24 while holding the tenant runtime lock without deadlock.
    """
    if type(loopback_http) is not bool:
        _fail("b24_settings_invalid")
    invalid_tenant = False
    try:
        _tenant(tenant)
    except BridgeError:
        invalid_tenant = True
    if invalid_tenant:
        raise BridgeError("b24_invalid_tenant")
    from .runtime import _existing_private
    failure = None
    result = None
    try:
        private = _existing_private(root, tenant)
        binding = None if private is None else private / BINDING_FILE
        auth = None if private is None else private / CREDENTIALS_FILE
        if (private is None
                or (not binding.exists() and not binding.is_symlink())
                or (not auth.exists() and not auth.is_symlink())):
            _fail("b24_not_bound")
        plain = loopback_http or (transport is not None)
        settings = load_b24_settings(read_private_json(binding), loopback_http=plain)
        raw_auth = read_private_json(auth)
        if (type(raw_auth) is not dict or type(raw_auth.get("version")) is not int
                or raw_auth["version"] != 1 or raw_auth.get("auth_type") != settings["auth_type"]):
            _fail("b24_invalid_credentials")
        if settings["auth_type"] == "webhook":
            if set(raw_auth) != {"version", "auth_type", "webhook_url"}:
                _fail("b24_invalid_credentials")
            client: _BaseBitrixClient = BitrixWebhookClient(
                settings["portal"],
                raw_auth["webhook_url"],
                currency=settings["currency"],
                timezone=settings["source_timezone"],
                portal_pin=settings["portal_pin"],
                pagination=settings["pagination"],
                empty_opportunity_zero=True,
                transport=transport,
                loopback_http=loopback_http,
            )
        else:
            if set(raw_auth) != {"version", "auth_type", "client_secret", "tokens"}:
                _fail("b24_invalid_credentials")
            client = BitrixClient(
                settings["portal"],
                settings["client_id"],
                raw_auth["client_secret"],
                settings["redirect_uri"],
                auth,
                currency=settings["currency"],
                timezone=settings["source_timezone"],
                portal_pin=settings["portal_pin"],
                oauth_endpoint=settings["oauth_endpoint"],
                pagination=settings["pagination"],
                empty_opportunity_zero=True,
                transport=transport,
                loopback_http=loopback_http,
            )
        snapshot = client.fetch_snapshot()
        if snapshot["portal"] != settings["portal_pin"]:
            _fail("b24_portal_mismatch")
        result = publish_snapshot(root, tenant, snapshot)
    except BridgeError as error:
        failure = error.code
    if failure is not None:
        raise BridgeError(failure)
    return result


def _reference(value):
    if type(value) is int:
        number = value
    elif type(value) is str and _DIGITS.fullmatch(value):
        number = int(value)
    else:
        raise BridgeError("b24_invalid_response")
    return _integer(number, 0, MAX_INTEGER, "b24_invalid_response")


def _sort_order(value):
    return _integer(_reference(value), 0, 1_000_000_000, "b24_invalid_response")


def _stage_id(value, code="b24_invalid_response"):
    if type(value) is not str or not _STAGE.fullmatch(value):
        raise BridgeError(code)
    return value


def _system_outcome(identifier):
    base = identifier.rsplit(":", 1)[-1] if ":" in identifier else identifier
    return _FINAL.get(base, "open")


def _stage(item):
    identifier = item["STATUS_ID"] if type(item.get("STATUS_ID")) is str else item.get("ID")
    system = _system_outcome(_stage_id(identifier))
    order = _sort_order(item.get("SORT"))
    semantics = item.get("SEMANTICS")
    if semantics not in (None, "", "P", "S", "F"):
        raise BridgeError("b24_invalid_response")
    if semantics in ("P", "S", "F"):
        # Explicit semantics may only disagree with a non-terminal system id.
        if system != "open" and system != SEMANTICS[semantics]:
            raise BridgeError("b24_invalid_response")
        system = SEMANTICS[semantics]
    return {"id": identifier, "sort_order": order, "outcome": system}


def _consistent(item, outcome):
    semantics = item.get("STAGE_SEMANTIC_ID")
    if semantics not in (None, "", "P", "S", "F"):
        raise BridgeError("b24_invalid_response")
    if semantics in ("P", "S", "F") and SEMANTICS[semantics] != outcome:
        raise BridgeError("b24_invalid_response")
    closed = item.get("CLOSED")
    if closed not in (None, "", "Y", "N"):
        raise BridgeError("b24_invalid_response")
    if closed in ("Y", "N") and (closed == "Y") != (outcome != "open"):
        raise BridgeError("b24_invalid_response")


def _validated(snapshot):
    _object(snapshot, _ROOT_FIELDS)
    if snapshot["complete"] is not True:
        _fail("b24_incomplete_snapshot")
    if snapshot["source"] != SOURCE:
        _fail("b24_invalid_snapshot")
    portal = snapshot["portal"]
    _object(portal, _PORTAL_FIELDS)
    member = _member_id(portal["member_id"], "b24_invalid_snapshot")
    domain = _host(portal["domain"], "b24_invalid_snapshot")
    scope = portal_scope(member, domain)
    snapshot_at = snapshot["snapshot_at"]
    bad_date = False
    try:
        if type(snapshot_at) is not str or not _UTC_TIME.fullmatch(snapshot_at):
            raise ValueError
        snapshot_epoch = int(datetime.strptime(snapshot_at, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc).timestamp())
    except (ValueError, OverflowError, OSError):
        bad_date = True
    if bad_date:
        _fail("b24_invalid_dates")
    _range(snapshot_epoch)
    currency, source_timezone = snapshot["currency"], snapshot["timezone"]
    if type(currency) is not str or currency not in CURRENCIES:
        _fail("b24_unsupported_currency")
    if type(source_timezone) is not str or source_timezone not in _TIMEZONES:
        _fail("b24_invalid_timezone")
    pipelines, deals = snapshot["pipelines"], snapshot["deals"]
    if type(pipelines) is not list or type(deals) is not list:
        _fail("b24_invalid_snapshot")
    if len(pipelines) > MAX_PIPELINES or len(deals) > MAX_LEADS:
        _fail("b24_snapshot_too_large")
    safe_pipelines, safe_stages, safe_deals = [], [], []
    seen_pipelines, seen_stages, seen_deals, outcomes = set(), set(), set(), {}
    for pipeline in pipelines:
        _object(pipeline, _PIPELINE_FIELDS)
        pipeline_id = _number(pipeline["id"])
        if pipeline_id in seen_pipelines:
            _fail("b24_duplicate_id")
        seen_pipelines.add(pipeline_id)
        stages = pipeline["stages"]
        if type(stages) is not list or not 1 <= len(stages) <= MAX_STAGES_PER_PIPELINE:
            _fail("b24_invalid_snapshot")
        safe_pipelines.append(pipeline_id)
        for stage in stages:
            _object(stage, _STAGE_FIELDS)
            stage_id = _stage_id(stage["id"], "b24_invalid_snapshot")
            if (pipeline_id, stage_id) in seen_stages:
                _fail("b24_duplicate_id")
            seen_stages.add((pipeline_id, stage_id))
            order = _integer(stage["sort_order"], 0, 1_000_000_000, "b24_invalid_snapshot")
            outcome = stage["outcome"]
            if outcome not in ("open", "won", "lost"):
                _fail("b24_invalid_snapshot")
            outcomes[pipeline_id, stage_id] = outcome
            safe_stages.append((pipeline_id, stage_id, order, outcome))
    total, unknown = 0, 0
    for deal in deals:
        _object(deal, _DEAL_FIELDS)
        deal_id = _number(deal["id"])
        if deal_id in seen_deals:
            _fail("b24_duplicate_id")
        seen_deals.add(deal_id)
        pipeline_id = _number(deal["pipeline_id"])
        stage_id = _stage_id(deal["stage_id"], "b24_invalid_snapshot")
        if outcomes.get((pipeline_id, stage_id)) is None:
            _fail("b24_broken_reference")
        created = _range(deal["created_at"])
        updated = _range(deal["updated_at"])
        closed = deal["closed_at"]
        if closed is not None:
            closed = _range(closed)
        if updated < created or closed is not None and not created <= closed <= updated:
            _fail("b24_invalid_dates")
        minor = _integer(deal["budget_minor"], 0, MAX_INTEGER, "b24_invalid_money")
        total += minor
        if total > MAX_INTEGER:
            _fail("b24_invalid_money")
        unknown += closed is None and outcomes[pipeline_id, stage_id] != "open"
        safe_deals.append((deal_id, pipeline_id, stage_id, created, updated, closed, minor))
    return {"source": SOURCE, "scope": scope, "currency": currency,
            "source_timezone": source_timezone, "snapshot_at": snapshot_at,
            "pipelines": safe_pipelines, "stages": safe_stages, "deals": safe_deals,
            "unknown_close_dates": unknown}


def _number(value):
    if type(value) is not str or not _REFERENCE.fullmatch(value):
        _fail("b24_invalid_snapshot")
    return value


def _check_publication_target(root: Path, tenant: str, data: dict) -> None:
    root = Path(root)
    private = root / "private" / tenant
    if private.exists() or private.is_symlink():
        if private.is_symlink() or not private.is_dir():
            _fail("b24_publication_failed")
        _require_unused(root, tenant, private)
        binding = private / BINDING_FILE
        if binding.exists() or binding.is_symlink():
            cfg = load_b24_settings(read_private_json(binding), loopback_http=True)
            expected_scope = portal_scope(cfg["portal_pin"]["member_id"],
                                          cfg["portal_pin"]["domain"])
            if data["scope"] != expected_scope:
                _fail("b24_portal_mismatch")
            if data["currency"] != cfg["currency"]:
                _fail("b24_currency_mismatch")
            if data["source_timezone"] != cfg["source_timezone"]:
                _fail("b24_timezone_mismatch")
    existing_db = analytics_path(root, tenant)
    if existing_db.is_symlink():
        _fail("b24_publication_failed")
    if existing_db.is_file():
        with closing(sqlite3.connect(existing_db.absolute().as_uri() + "?mode=ro", uri=True, timeout=1)) as con:
            con.execute("PRAGMA query_only=ON")
            row = con.execute("SELECT source FROM snapshot_info LIMIT 1").fetchone()
        if row is not None and row[0] != SOURCE:
            _fail("b24_tenant_in_use")


def publish_snapshot(root: Path, tenant: str, snapshot: dict) -> dict:
    """Validate and atomically publish a complete Bitrix24 snapshot via core.

    Failures leave the last database, its keys and its timestamp intact. No raw
    payload cache is created; portal identifiers stay in private memory only.
    """
    invalid_tenant = False
    try:
        _tenant(tenant)
    except BridgeError:
        invalid_tenant = True
    if invalid_tenant:
        raise BridgeError("b24_invalid_tenant")
    data = _validated(snapshot)
    failure = None
    try:
        _check_publication_target(root, tenant, data)
        result = _publish_validated(root, tenant, data)
    except BridgeError as error:
        failure = error.code if error.code.startswith("b24_") else "b24_publication_failed"
    except (OSError, sqlite3.Error):
        failure = "b24_publication_failed"
    if failure is not None:
        # Raised outside the handler: neither __cause__ nor __context__ stays chained.
        raise BridgeError(failure)
    return {**result, "unknown_close_dates": data["unknown_close_dates"]}
