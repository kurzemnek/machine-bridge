"""Bounded 1C OData & file-export adapter. Only technical keys leave the source.

Every collection and property is declared by a profile and verified against the
live XML $metadata before any row is requested. Rows are read with an explicit
$select of technical fields; names, contacts, comments and error bodies are
never requested. Credentials and the infobase binding stay in private 0600 files.
"""
from __future__ import annotations

import base64
import contextlib
import copy
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
import hashlib
import json
import re
import sqlite3
import time
import xml.etree.ElementTree as ElementTree
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from . import package
from .core import (
    MAX_INTEGER, MAX_LEADS, MAX_PIPELINES, MAX_STAGES_PER_PIPELINE, MAX_TIMESTAMP,
    MIN_TIMESTAMP, _TIMEZONES, _UTC_TIME, _budget_minor, _publish_validated,
    _tenant, analytics_path, foreign_private_files, private_directory,
)
from .errors import BridgeError
from .private_files import read_private_json, write_private_json

TIMEOUT = 20
MAX_BODY = 8 * 1024 * 1024
MAX_TOTAL_BODY = 64 * 1024 * 1024
PAGE_SIZE = 250
MAX_PAGES = 1000
MAX_GET_RETRIES = 2
MAX_CURRENCIES = 10_000
MAX_RAW_PAYMENTS = 500_000
CURRENCIES = frozenset({"RUB", "USD", "EUR"})
SOURCE = "onec"
EMPTY_REF = "00000000-0000-0000-0000-000000000000"
EMPTY_DATE = "0001-01-01T00:00:00"
DEFAULT_PIPELINE_ID = "default"
AUTO_STAGES = (
    ("stage_open", 10, "open"),
    ("stage_won", 20, "won"),
    ("stage_lost", 30, "lost"),
)
BINDING_FILE = "onec.json"
CREDENTIALS_FILE = "onec-auth.json"
PAGINATION = frozenset({"skip", "keyset"})

_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z")
_NAME = re.compile(r"\w{1,128}\Z")
_MARKER_IDENT = re.compile(r"\w{1,64}\Z")
_PROFILE_NAME = re.compile(r"[a-z0-9][a-z0-9_]{0,31}\Z")
_LOCAL_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.0+)?\Z")
_NETLOC = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*"
                     r"(?::[0-9]{1,5})?\Z")
_PATH = re.compile(r"/[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*/odata/standard\.odata\Z")
_CODE = re.compile(r"[A-Z]{3}\Z")
_OPAQUE = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
_ONEC_PIN = re.compile(r"[A-Za-z0-9._-]{1,128}\Z")
_OKV_CODES = {"643": "RUB", "810": "RUB", "840": "USD", "978": "EUR"}

PRESETS = {
    "1c_crm_31": {
        "version": 1, "name": "1c_crm_31",
        "deals": {"collection": "Document_Интерес", "document": True, "pipeline": "Сценарий_Key",
                  "stage": "Этап_Key", "created": "Date", "updated": None,
                  "closed": "ДатаЗакрытия", "amount": "Сумма", "currency": "Валюта_Key", "outcome": None},
        "pipelines": {"collection": "Catalog_СценарииПродаж"},
        "stages": {"collection": "Catalog_ЭтапыПродаж", "pipeline": "Сценарий_Key", "order": "Порядок",
                   "outcome": "ТипЭтапа"},
        "currencies": {"collection": "Catalog_Валюты", "code": "Code"},
    },
    "1c_ut_11": {
        "version": 1, "name": "1c_ut_11",
        "deals": {"collection": "Catalog_СделкиСКлиентами", "document": False, "pipeline": "ВидСделки_Key",
                  "stage": "Этап_Key", "created": "ДатаНачала", "updated": None,
                  "closed": "ДатаЗакрытия", "amount": "Потенциал", "currency": "Валюта_Key", "outcome": "Статус"},
        "pipelines": {"collection": "Catalog_ВидыСделокСКлиентами"},
        "stages": {"collection": "Catalog_ЭтапыСделокСКлиентами", "pipeline": "ВидСделки_Key",
                   "order": "Порядок", "outcome": None},
        "currencies": {"collection": "Catalog_Валюты", "code": "Code"},
    },
    "1c_unf_30": {
        "version": 1, "name": "1c_unf_30",
        "deals": {"collection": "Document_ЗаказПокупателя", "document": True, "pipeline": None,
                  "stage": "СостояниеЗаказа_Key", "created": "Date", "updated": None,
                  "closed": "ДатаОтгрузки", "amount": "СуммаДокумента",
                  "currency": "ВалютаДокумента_Key", "outcome": None},
        "pipelines": None,
        "stages": {"collection": "Catalog_СостоянияЗаказовПокупателей", "pipeline": None,
                   "order": "Порядок", "outcome": None},
        "currencies": {"collection": "Catalog_Валюты", "code": "Code"},
    },
    "1c_bp_30": {
        "version": 1, "name": "1c_bp_30",
        "deals": {"collection": "Document_СчетНаОплатуПокупателю", "document": True, "pipeline": None,
                  "stage": None, "created": "Date", "updated": None, "closed": None,
                  "amount": "СуммаДокумента", "currency": "ВалютаДокумента_Key",
                  "outcome": "СтатусОплаты"},
        "pipelines": None,
        "stages": None,
        "currencies": {"collection": "Catalog_Валюты", "code": "Code"},
    },
}

PAYMENT_PRESETS = {
    "1c_bp_30": {
        "receipts": ("Document_ПоступлениеНаРасчетныйСчет", "Document_ПриходныйКассовыйОрдер",
                     "Document_ОперацияПоПлатежнойКарте"),
        "refunds": ("Document_СписаниеСРасчетногоСчета", "Document_РасходныйКассовыйОрдер"),
        "operation": "ВидОперации",
        "amount": "СуммаДокумента",
        "vat_rate": "СтавкаНДС",
        "vat_amount": "СуммаНДС",
        "link_fields": ("СчетНаОплатуПокупателю_Key", "СчетНаОплату_Key", "ДокументОснование_Key"),
    },
    "1c_unf_30": {
        "receipts": ("Document_ПоступлениеНаСчет", "Document_ПоступлениеВКассу",
                     "Document_ОперацияПоПлатежнымКартам"),
        "refunds": ("Document_РасходСоСчета", "Document_РасходИзКассы"),
        "operation": "ВидОперации",
        "amount": "СуммаДокумента",
        "vat_rate": "СтавкаНДС",
        "vat_amount": "СуммаНДС",
        "link_fields": ("ЗаказПокупателя_Key", "СчетНаОплату_Key", "ДокументОснование_Key"),
    },
    "1c_ut_11": {
        "receipts": ("Document_ПоступлениеБезналичныхДенежныхСредств", "Document_ПриходныйКассовыйОрдер",
                     "Document_ЭквайринговаяОперация"),
        "refunds": ("Document_СписаниеБезналичныхДенежныхСредств", "Document_РасходныйКассовыйОрдер"),
        "operation": "ВидОперации",
        "amount": "СуммаДокумента",
        "vat_rate": "СтавкаНДС",
        "vat_amount": "СуммаНДС",
        "link_fields": ("ЗаказКлиента_Key", "СделкаСКлиентом_Key", "ОснованиеПлатежа_Key"),
    },
}

VAT_MAP = {
    "": "none",
    "БезНДС": "none",
    "НеОблагается": "none",
    "НДС0": "none",
    "0%": "none",
    "НДС5_105": "incl",
    "НДС7_107": "incl",
    "НДС10_110": "incl",
    "НДС18_118": "incl",
    "НДС20_120": "incl",
    "НДС22_122": "incl",
    "5/105": "incl",
    "7/107": "incl",
    "10/110": "incl",
    "18/118": "incl",
    "20/120": "incl",
    "22/122": "incl",
    "НДС5": "standard",
    "НДС7": "standard",
    "НДС10": "standard",
    "НДС18": "standard",
    "НДС20": "standard",
    "НДС22": "standard",
    "5%": "standard",
    "7%": "standard",
    "10%": "standard",
    "18%": "standard",
    "20%": "standard",
    "22%": "standard",
}

_PAYMENT_OPERATIONS = frozenset({
    "ОплатаОтПокупателя",
    "ПоступлениеОплатыОтКлиента",
    "ПоступлениеОплатыПоПлатежнойКарте",
    "ОплатаПлатежнойКартой",
    "ПоступлениеОтПродажПоПлатежнымКартамИБанковскимКредитам",
    "РозничнаяВыручка",
    "payment",
})
_REFUND_OPERATIONS = frozenset({
    "ВозвратПокупателю",
    "ВозвратОплатыКлиенту",
    "ВозвратДенежныхСредствПокупателю",
    "ВозвратОплатыПоПлатежнойКарте",
    "refund",
})
_PAYMENT_LINK_FIELDS = (
    "link_key",
    "СчетНаОплату_Key",
    "СчетНаОплатуПокупателю_Key",
    "ЗаказКлиента_Key",
    "ЗаказПокупателя_Key",
    "СделкаСКлиентом_Key",
    "ДокументОснование_Key",
    "ОснованиеПлатежа_Key",
    "ДокументОснование",
    "НомерСчета",
)

_ROOT_KEYS = {"version", "name", "deals", "pipelines", "stages", "currencies"}
_DEAL_KEYS = {"collection", "document", "pipeline", "stage", "created", "updated", "closed",
              "amount", "currency", "outcome"}
_STAGE_KEYS = {"collection", "pipeline", "order", "outcome"}
_CURRENCY_KEYS = {"collection", "code"}
_SETTINGS_KEYS = {"version", "base_url", "profile", "currency", "source_timezone", "outcomes", "pagination"}
_IDENTITY = ("base_url", "currency", "source_timezone")
_IMPORT_KEYS = {"source", "complete", "ib_pin", "base_url", "profile", "fetched_at", "snapshot_at",
                "pipelines", "stages", "deals", "currencies", "excluded"}


def _fail(code: str):
    raise BridgeError(code)


def _read_json(path) -> dict:
    failure = None
    try:
        return read_private_json(path)
    except BridgeError as error:
        failure = error.code
    _fail(failure)


def _write_json(path, value: dict, *, replace: bool = True) -> None:
    failure = None
    try:
        write_private_json(path, value, replace=replace)
    except BridgeError as error:
        failure = error.code
    if failure is not None:
        _fail(failure)


def _guid(value) -> str:
    """Canonical (lowercase) UUID; anything else is an invalid source response."""
    if type(value) is not str or not _UUID.fullmatch(value):
        _fail("onec_invalid_response")
    return value.lower()


def _ref(value):
    """The all-zero GUID is the empty 1C reference, not an object."""
    return None if value == EMPTY_REF else value


def _currency_code(value, code_error="onec_invalid_response") -> str:
    if type(value) is not str:
        _fail(code_error)
    normalized = value.strip().upper()
    if normalized in _OKV_CODES:
        return _OKV_CODES[normalized]
    if not _CODE.fullmatch(normalized):
        _fail(code_error)
    return normalized


def _idrref_key(guid: str) -> bytes:
    # Real 1C:Enterprise 8.3 _IDRRef byte order (MS SQL binary(16) / PostgreSQL bytea / .1CD):
    # groups 4 & 5 (clock_seq + node), then group 3 (time_hi), group 2 (time_mid), group 1 (time_low).
    raw = bytes.fromhex(guid.replace("-", ""))
    return raw[8:16] + raw[6:8] + raw[4:6] + raw[0:4]


def _bytes_le_key(guid: str) -> bytes:
    raw = bytes.fromhex(guid.replace("-", ""))
    return raw[3::-1] + raw[5:3:-1] + raw[7:5:-1] + raw[8:]


def _base_url(value, *, loopback_http=False) -> str:
    if (type(value) is not str or not 1 <= len(value) <= 2048
            or any(ord(c) < 33 or ord(c) > 126 for c in value)):
        _fail("onec_invalid_base_url")
    failure = None
    try:
        parsed = urlsplit(value)
        host = parsed.hostname
        if (parsed.query or parsed.fragment or parsed.username is not None
                or parsed.password is not None or "%" in value or host is None):
            raise ValueError
        if not (parsed.scheme == "https" or loopback_http and parsed.scheme == "http"
                and host == "127.0.0.1"):
            raise ValueError
        netloc, path = parsed.netloc.lower(), parsed.path.rstrip("/")
        if not _NETLOC.fullmatch(netloc) or not _PATH.fullmatch(path):
            raise ValueError
        parsed.port
    except (ValueError, UnicodeError):
        failure = "onec_invalid_base_url"
    if failure is not None:
        _fail(failure)
    return parsed.scheme + "://" + netloc + path


def _ascii_token(value, maximum) -> bool:
    return (type(value) is str and 1 <= len(value) <= maximum
            and all(33 <= ord(c) <= 126 for c in value))


def _utf8_text(value, maximum, *, colon=True, nonblank=False) -> bool:
    if type(value) is not str or not 1 <= len(value) <= maximum:
        return False
    if nonblank and value.strip() == "":
        return False
    if not colon and ":" in value:
        return False
    if any(ord(c) < 32 or 0x7f <= ord(c) <= 0x9f or 0xd800 <= ord(c) <= 0xdfff
           or not c.isprintable() for c in value):
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _credential_document(value, base_url, *, loopback_http=False) -> dict:
    """Validate credentials for one base (basic UTF-8, bearer, or file_export)."""
    code = "onec_credentials_invalid"
    if value is None:
        return {"version": 1, "base_url": base_url, "auth": {"type": "file_export"}}
    if type(value) is not dict or set(value) != {"version", "base_url", "auth"}:
        _fail(code)
    auth = value["auth"]
    if type(value["version"]) is not int or value["version"] != 1 or type(auth) is not dict:
        _fail(code)
    if set(auth) == {"type", "username", "password"} and auth["type"] == "basic":
        if not (_utf8_text(auth["username"], 256, colon=False, nonblank=True)
                and _utf8_text(auth["password"], 1024)):
            _fail(code)
    elif set(auth) == {"type", "token"} and auth["type"] == "bearer":
        if not _ascii_token(auth["token"], 4096):
            _fail(code)
    elif set(auth) == {"type"} and auth["type"] == "file_export":
        pass
    else:
        _fail(code)
    raw_base = value["base_url"]
    if type(raw_base) is not str:
        _fail(code)
    if raw_base != base_url:
        failure = None
        try:
            normalized_base = _base_url(raw_base, loopback_http=loopback_http)
        except BridgeError:
            failure = code
        if failure is not None:
            _fail(failure)
        if normalized_base != base_url:
            _fail("onec_credentials_mismatch")
    return {"version": 1, "base_url": base_url, "auth": {**auth}}


def _authorization(document: dict) -> str:
    auth = document["auth"]
    if auth["type"] == "file_export":
        _fail("onec_file_import_required")
    if auth["type"] == "basic":
        pair = (auth["username"] + ":" + auth["password"]).encode("utf-8")
        return "Basic " + base64.b64encode(pair).decode("ascii")
    return "Bearer " + auth["token"]


def _property(value, *, optional=False):
    if value is None and optional:
        return None
    if type(value) is not str or not _NAME.fullmatch(value):
        _fail("onec_profile_invalid")
    return value


def _fields(value, keys):
    if type(value) is not dict or set(value) != keys:
        _fail("onec_profile_invalid")


@dataclass(frozen=True)
class OneCProfile:
    """Explicit mapping of one configuration; nothing is guessed from names."""

    name: str
    deals: str
    document: bool
    pipeline: str | None
    stage: str | None
    created: str
    updated: str | None
    closed: str | None
    amount: str
    currency: str | None
    outcome: str | None
    pipelines: str | None
    stages: str | None
    stage_pipeline: str | None
    stage_order: str | None
    stage_outcome: str | None
    currencies: str | None
    currency_code: str | None

    def mapping(self) -> dict:
        return {
            "version": 1, "name": self.name,
            "deals": {"collection": self.deals, "document": self.document, "pipeline": self.pipeline,
                      "stage": self.stage, "created": self.created, "updated": self.updated,
                      "closed": self.closed, "amount": self.amount, "currency": self.currency,
                      "outcome": self.outcome},
            "pipelines": None if self.pipelines is None else {"collection": self.pipelines},
            "stages": None if self.stages is None else {
                "collection": self.stages, "pipeline": self.stage_pipeline,
                "order": self.stage_order, "outcome": self.stage_outcome},
            "currencies": None if self.currencies is None else {
                "collection": self.currencies, "code": self.currency_code},
        }


def resolve_profile(value) -> OneCProfile:
    """Return a preset or a strict custom mapping; unknown names are rejected."""
    if type(value) is str:
        if value not in PRESETS:
            _fail("onec_profile_invalid")
        value = copy.deepcopy(PRESETS[value])
    _fields(value, _ROOT_KEYS)
    if type(value["version"]) is not int or value["version"] != 1:
        _fail("onec_profile_invalid")
    name = value["name"]
    if type(name) is not str or not _PROFILE_NAME.fullmatch(name):
        _fail("onec_profile_invalid")
    deals, pipelines, stages, currencies = (value[key] for key in ("deals", "pipelines", "stages", "currencies"))
    _fields(deals, _DEAL_KEYS)
    if pipelines is not None:
        _fields(pipelines, {"collection"})
    if stages is not None:
        _fields(stages, _STAGE_KEYS)
    if currencies is not None:
        _fields(currencies, _CURRENCY_KEYS)
    if deals["document"] is not True and deals["document"] is not False:
        _fail("onec_profile_invalid")
    if currencies is not None and deals["currency"] is None:
        _fail("onec_profile_invalid")
    if (pipelines is None) != (deals["pipeline"] is None):
        _fail("onec_profile_invalid")
    if stages is None:
        if pipelines is not None or deals["stage"] is not None or deals["outcome"] is None:
            _fail("onec_profile_invalid")
    else:
        if deals["stage"] is None or (pipelines is None) != (stages["pipeline"] is None):
            _fail("onec_profile_invalid")
        if deals["outcome"] is not None and stages["outcome"] is not None:
            _fail("onec_profile_invalid")
    failure = None
    try:
        return OneCProfile(
            name,
            _property(deals["collection"]),
            deals["document"] is True,
            _property(deals["pipeline"], optional=True),
            _property(deals["stage"], optional=True),
            _property(deals["created"]),
            _property(deals["updated"], optional=True),
            _property(deals["closed"], optional=True),
            _property(deals["amount"]),
            _property(deals["currency"], optional=True),
            _property(deals["outcome"], optional=True),
            None if pipelines is None else _property(pipelines["collection"]),
            None if stages is None else _property(stages["collection"]),
            None if stages is None else _property(stages["pipeline"], optional=True),
            None if stages is None else _property(stages["order"], optional=True),
            None if stages is None else _property(stages["outcome"], optional=True),
            None if currencies is None else _property(currencies["collection"]),
            None if currencies is None else _property(currencies["code"]),
        )
    except BridgeError as error:
        failure = error.code
    except TypeError:
        failure = "onec_profile_invalid"
    _fail(failure)


@dataclass(frozen=True)
class OneCSettings:
    base_url: str
    profile: OneCProfile
    currency: str
    source_timezone: str
    outcomes: dict
    pagination: str
    ib_pin: str
    zone: ZoneInfo


def _marker(value) -> str:
    if type(value) is bool:
        return "true" if value else "false"
    if type(value) is int:
        return str(value)
    if type(value) is Decimal and value.is_finite():
        if value == value.to_integral_value():
            return str(int(value))
        return str(value)
    if type(value) is str:
        if _UUID.fullmatch(value):
            return value.lower()
        if _MARKER_IDENT.fullmatch(value):
            return value
    _fail("onec_invalid_response")


def _outcomes(value) -> dict:
    if type(value) is not dict or set(value) != {"won", "lost", "open"}:
        _fail("onec_settings_invalid")
    result, seen = {}, set()
    for outcome in ("won", "lost", "open"):
        items = value[outcome]
        if type(items) is not list or len(items) > 1000:
            _fail("onec_settings_invalid")
        markers = set()
        for item in items:
            failure = None
            try:
                marker = _marker(item)
            except BridgeError:
                failure = "onec_settings_invalid"
            if failure is not None:
                _fail(failure)
            if marker in seen:
                _fail("onec_settings_invalid")
            seen.add(marker)
            markers.add(marker)
        result[outcome] = frozenset(markers)
    return result


def load_settings(value, *, loopback_http: bool = False) -> OneCSettings:
    """Validate the binding document; identity is the publication URL plus profile name."""
    code = "onec_settings_invalid"
    if (type(value) is not dict or set(value) != _SETTINGS_KEYS
            or type(value["version"]) is not int or value["version"] != 1):
        _fail(code)
    base_url = _base_url(value["base_url"], loopback_http=loopback_http)
    profile = resolve_profile(value["profile"])
    currency, zone_name, pagination = value["currency"], value["source_timezone"], value["pagination"]
    if (type(currency) is not str or currency not in CURRENCIES or type(pagination) is not str
            or pagination not in PAGINATION):
        _fail(code)
    if type(zone_name) is not str or zone_name not in _TIMEZONES:
        _fail("invalid_timezone")
    failure = None
    try:
        zone = ZoneInfo(zone_name)
    except (ValueError, UnicodeError, ZoneInfoNotFoundError):
        failure = "invalid_timezone"
    if failure is not None:
        _fail(failure)
    pin = "onec." + profile.name + "." + hashlib.sha256(base_url.encode("ascii")).hexdigest()[:32]
    return OneCSettings(base_url, profile, currency, zone_name, _outcomes(value["outcomes"]),
                        pagination, pin, zone)


def _document(settings: OneCSettings) -> dict:
    profile = settings.profile
    name = (profile.name if profile.name in PRESETS and profile == resolve_profile(profile.name)
            else profile.mapping())
    return {"version": 1, "base_url": settings.base_url, "profile": name,
            "currency": settings.currency, "source_timezone": settings.source_timezone,
            "outcomes": {key: sorted(values) for key, values in settings.outcomes.items()},
            "pagination": settings.pagination}


def settings_document(settings: OneCSettings) -> dict:
    """Return the canonical normalized binding document (`onec.json`)."""
    if type(settings) is not OneCSettings:
        _fail("onec_settings_invalid")
    return _document(settings)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _stdlib_transport(method, url, headers, body, timeout, max_body):
    # Ambient proxies are ignored so credentials never travel through them.
    parsed = urlsplit(url)
    if parsed.scheme != "https" and not (parsed.scheme == "http" and parsed.hostname == "127.0.0.1"):
        _fail("onec_invalid_base_url")
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    request = Request(url, data=body, headers=headers, method=method)
    try:
        response = opener.open(request, timeout=timeout)
    except HTTPError as exc:
        # 1C error pages can contain server paths, names and request text. They
        # are never read; only the status code is needed for a safe error.
        status, response_headers = exc.code, dict(exc.headers)
        exc.close()
        return status, response_headers, b""
    with response:
        payload = response.read(max_body + 1)
        return response.status, dict(response.headers), payload


def _request(transport, method, url, headers, body=None):
    failure = None
    try:
        status, response_headers, payload = transport(method, url, headers, body, TIMEOUT, MAX_BODY)
        if (type(status) is not int or not isinstance(response_headers, dict)
                or not isinstance(payload, bytes)):
            raise ValueError
        if len(payload) > MAX_BODY:
            failure = "onec_response_too_large"
    except BridgeError as error:
        failure = error.code
    except Exception:
        failure = "onec_network_error"
    if failure is not None:
        _fail(failure)
    return status, response_headers, payload


def _pairs(items):
    result = {}
    for key, item in items:
        if key in result:
            raise ValueError
        result[key] = item
    return result


def _constant(_):
    raise ValueError


def _json(payload):
    failure = None
    try:
        value = json.loads(payload, parse_float=Decimal, object_pairs_hook=_pairs, parse_constant=_constant)
        if type(value) is not dict:
            raise ValueError
    except (ValueError, UnicodeError, RecursionError):
        failure = "onec_invalid_response"
    if failure is not None:
        _fail(failure)
    return value


def _need(item, field):
    if field not in item:
        _fail("onec_invalid_response")
    return item[field]


def _dedup(fields: list[str]) -> list[str]:
    seen, ordered = set(), []
    for field in fields:
        if field and field not in seen:
            seen.add(field)
            ordered.append(field)
    return ordered


def _requirements(profile: OneCProfile) -> dict:
    deal = ["Ref_Key", "DeletionMark", profile.pipeline, profile.stage, profile.created,
            profile.updated, profile.closed, profile.amount, profile.currency, profile.outcome]
    if profile.document:
        deal.append("Posted")
    pipelines_req = None if profile.pipelines is None else (profile.pipelines, ["Ref_Key", "DeletionMark"])
    if profile.stages is None:
        stages_req = None
    else:
        stage_fields = _dedup(["Ref_Key", "DeletionMark", profile.stage_pipeline,
                               profile.stage_order, profile.stage_outcome])
        stages_req = (profile.stages, stage_fields)
    currencies_req = (None if profile.currencies is None
                      else (profile.currencies, _dedup(["Ref_Key", "DeletionMark", profile.currency_code])))
    return {
        "deals": (profile.deals, _dedup(deal)),
        "pipelines": pipelines_req,
        "stages": stages_req,
        "currencies": currencies_req,
    }


def _increasing(chain, key=None):
    key = key or (lambda item: item)
    return all(key(a) < key(b) for a, b in zip(chain, chain[1:]))


class OneCClient:
    """Reads one pinned publication. Callers never supply URLs, tenants or fields."""

    def __init__(self, settings: OneCSettings, credentials: dict, *, transport=None, loopback_http: bool = False):
        if type(settings) is not OneCSettings:
            _fail("onec_settings_invalid")
        # A plain-HTTP loopback base needs the explicit opt-in of the trusted caller.
        self._base = _base_url(settings.base_url, loopback_http=loopback_http)
        self._settings = settings
        self._authorization = _authorization(
            _credential_document(credentials, settings.base_url, loopback_http=loopback_http))
        self._transport = transport or _stdlib_transport
        self._received = 0

    def _get(self, target, accept="application/json"):
        retries = 0
        while True:
            failure = None
            transient = False
            try:
                status, _, payload = _request(self._transport, "GET", self._base + target,
                                              {"Authorization": self._authorization, "Accept": accept})
            except BridgeError as error:
                if error.code == "onec_network_error" and retries < MAX_GET_RETRIES:
                    transient = True
                else:
                    failure = error.code
            if failure is not None:
                _fail(failure)
            if not transient:
                if 300 <= status <= 399:
                    _fail("onec_redirect_rejected")
                if status in (401, 403):
                    _fail("onec_authorization_failed")
                if status == 429 or 500 <= status <= 599:
                    if retries >= MAX_GET_RETRIES:
                        _fail("onec_temporarily_unavailable")
                elif status != 200:
                    _fail("onec_http_error")
                else:
                    self._received += len(payload)
                    if self._received > MAX_TOTAL_BODY:
                        _fail("onec_snapshot_too_large")
                    return payload
            time.sleep(0.25 * 2 ** retries)
            retries += 1

    def _metadata(self) -> dict:
        payload = self._get("/$metadata", "application/xml")
        if b"<!DOCTYPE" in payload or b"<!ENTITY" in payload:
            _fail("onec_invalid_response")
        failure = None
        try:
            root = ElementTree.fromstring(payload)
        except ElementTree.ParseError:
            failure = "onec_invalid_response"
        if failure is not None:
            _fail(failure)

        def tag(element):
            return element.tag.rsplit("}", 1)[-1] if isinstance(element.tag, str) else ""

        types, sets = {}, {}
        for element in root.iter():
            name = element.get("Name")
            if tag(element) == "EntityType" and name:
                types[name] = {child.get("Name") for child in element
                               if tag(child) in ("Property", "NavigationProperty")}
            elif tag(element) == "EntitySet" and name:
                sets[name] = element.get("EntityType")
        # The 1C document has one Schema and one EntityContainer per object.
        return {name: types[kind.rsplit(".", 1)[-1]] for name, kind in sets.items()
                if kind and kind.rsplit(".", 1)[-1] in types}

    def check_metadata(self) -> dict:
        """Operator diagnostic: role-level flags only, never source object names."""
        self._received = 0
        available = self._metadata()
        result = {"entity_sets": len(available)}
        for role, requirement in _requirements(self._settings.profile).items():
            result[role] = None if requirement is None else (
                requirement[0] in available
                and all(field in available[requirement[0]] for field in requirement[1]))
        return result

    def _collection(self, name, fields, document, limit) -> list:
        rows, seen, active, offset, last = [], set(), 0, 0, None
        lexicographic = idrref = bytes_le = True
        final = False
        for _ in range(MAX_PAGES + 1):
            params = [("format", "json"), ("select", ",".join(fields)),
                      ("orderby", "Ref_Key asc"), ("top", str(PAGE_SIZE))]
            if self._settings.pagination == "skip":
                params.append(("skip", str(offset)))
            elif last is not None:
                params.append(("filter", "Ref_Key gt guid'" + last + "'"))
            batch = _json(self._get("/" + quote(name, safe="") + "?" + _query(params))).get("value")
            if type(batch) is not list or len(batch) > PAGE_SIZE or not all(type(r) is dict for r in batch):
                _fail("onec_invalid_response")
            if final or not batch:
                if batch:
                    _fail("onec_invalid_pagination")
                return rows
            keys = []
            for item in batch:
                key = _guid(item.get("Ref_Key"))
                if key in seen:
                    _fail("onec_invalid_pagination")
                seen.add(key)
                item["Ref_Key"] = key
                if type(item.get("DeletionMark")) is not bool:
                    _fail("onec_invalid_response")
                if item["DeletionMark"] is False and (not document or item.get("Posted") is True):
                    active += 1
                if document and item["DeletionMark"] is False and type(item.get("Posted")) is not bool:
                    _fail("onec_invalid_response")
                if active > limit:
                    _fail("onec_snapshot_too_large")
                rows.append(item)
                keys.append(key)
            chain = ([last] if last is not None else []) + keys
            # Pages must be ascending under one consistent order across the whole traversal.
            lexicographic = lexicographic and _increasing(chain)
            idrref = idrref and _increasing(chain, _idrref_key)
            bytes_le = bytes_le and _increasing(chain, _bytes_le_key)
            if not (lexicographic or idrref or bytes_le):
                _fail("onec_invalid_pagination")
            last, offset = keys[-1], offset + len(batch)
            if len(batch) < PAGE_SIZE:
                final = True
        _fail("onec_page_limit")

    def fetch_snapshot(self) -> dict:
        """Full traversal of the declared collections; technical fields only."""
        self._received = 0
        profile = self._settings.profile
        available = self._metadata()
        requirements = _requirements(profile)
        for requirement in requirements.values():
            if requirement is not None and (requirement[0] not in available or any(
                    field not in available[requirement[0]] for field in requirement[1])):
                _fail("onec_metadata_mismatch")
        excluded = {"deletion_marked": 0, "unposted": 0}

        def dropped(item, document=False):
            if item["DeletionMark"] is True:
                excluded["deletion_marked"] += 1
                return True
            if document and item["Posted"] is not True:
                excluded["unposted"] += 1
                return True
            return False

        if requirements["pipelines"] is None:
            pipelines = [{"id": DEFAULT_PIPELINE_ID}]
        else:
            pipelines = [{"id": row["Ref_Key"]} for row in self._collection(
                requirements["pipelines"][0], requirements["pipelines"][1], False, MAX_PIPELINES)
                if not dropped(row)]
        if requirements["stages"] is None:
            stages = []
        else:
            stages = [{
                "id": row["Ref_Key"],
                "pipeline": (DEFAULT_PIPELINE_ID if profile.stage_pipeline is None
                             else _guid(_need(row, profile.stage_pipeline))),
                "order": _need(row, profile.stage_order) if profile.stage_order else None,
                "marker": _need(row, profile.stage_outcome) if profile.stage_outcome else None,
            } for row in self._collection(requirements["stages"][0], requirements["stages"][1],
                                          False, MAX_PIPELINES * MAX_STAGES_PER_PIPELINE)
              if not dropped(row)]
        currencies = {}
        if profile.currencies:
            for row in self._collection(requirements["currencies"][0], requirements["currencies"][1],
                                        False, MAX_CURRENCIES):
                if not dropped(row):
                    if row["Ref_Key"] in currencies:
                        _fail("onec_invalid_response")
                    currencies[row["Ref_Key"]] = _currency_code(_need(row, profile.currency_code))
        deals = [{
            "id": row["Ref_Key"],
            "pipeline": (DEFAULT_PIPELINE_ID if profile.pipeline is None
                         else _guid(_need(row, profile.pipeline))),
            "stage": None if profile.stage is None else _guid(_need(row, profile.stage)),
            "created": _need(row, profile.created),
            "updated": None if profile.updated is None else _need(row, profile.updated),
            "closed": None if profile.closed is None else _need(row, profile.closed),
            "amount": _need(row, profile.amount),
            "currency": _guid(_need(row, profile.currency)) if profile.currency else None,
            "marker": _need(row, profile.outcome) if profile.outcome else None,
        } for row in self._collection(requirements["deals"][0], requirements["deals"][1],
                                     profile.document, MAX_LEADS)
          if not dropped(row, profile.document)]
        return {"source": SOURCE, "complete": True, "ib_pin": self._settings.ib_pin,
                "profile": profile.name,
                "fetched_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "pipelines": pipelines, "stages": stages, "deals": deals,
                "currencies": currencies, "excluded": excluded}


def _query(params) -> str:
    return "&".join("$" + key + "=" + quote(value, safe="") for key, value in params)


def _order(value) -> int:
    if type(value) is int and 0 <= value <= 1_000_000_000:
        return value
    if (type(value) is Decimal and value.is_finite() and value == value.to_integral_value()
            and 0 <= value <= 1_000_000_000):
        return int(value)
    _fail("onec_invalid_response")


def _time(value, zone):
    code = "onec_invalid_dates"
    if type(value) is not str or not _LOCAL_TIME.fullmatch(value):
        _fail(code)
    if value == EMPTY_DATE:
        return None
    failure = None
    try:
        naive = datetime(int(value[:4]), int(value[5:7]), int(value[8:10]),
                         int(value[11:13]), int(value[14:16]), int(value[17:19]))
        possible = set()
        for fold in (0, 1):
            utc = naive.replace(tzinfo=zone, fold=fold).astimezone(timezone.utc)
            if utc.astimezone(zone).replace(tzinfo=None) == naive:
                possible.add(int(utc.timestamp()))
    except (ValueError, OverflowError, OSError):
        failure = code
    if failure is not None:
        _fail(failure)
    if len(possible) != 1:
        _fail(code)  # Local time does not exist or is repeated at a clock change.
    result = possible.pop()
    if not MIN_TIMESTAMP <= result < MAX_TIMESTAMP:
        _fail(code)
    return result


def validated_data(snapshot, settings: OneCSettings) -> dict:
    """Pure whitelisted-snapshot -> canonical data transform; performs no I/O."""
    profile = settings.profile
    if (type(snapshot) is not dict or snapshot.get("source") != SOURCE
            or snapshot.get("complete") is not True or snapshot.get("ib_pin") != settings.ib_pin
            or snapshot.get("profile") != profile.name):
        _fail("onec_snapshot_invalid")
    rows = [snapshot.get(key) for key in ("pipelines", "stages", "deals", "currencies")]
    if not all(type(part) is list for part in rows[:3]) or type(rows[3]) is not dict:
        _fail("onec_snapshot_invalid")
    pipelines = set()
    if profile.pipelines is None:
        if rows[0] not in ([], [{"id": DEFAULT_PIPELINE_ID}]):
            _fail("onec_snapshot_invalid")
        pipelines.add(DEFAULT_PIPELINE_ID)
    else:
        for row in rows[0]:
            if type(row) is not dict or set(row) != {"id"}:
                _fail("onec_snapshot_invalid")
            pid = _guid(row["id"])
            if pid in pipelines:
                _fail("onec_snapshot_invalid")
            pipelines.add(pid)
        if not pipelines:
            _fail("onec_empty_source")
    known = {marker: outcome for outcome, markers in settings.outcomes.items() for marker in markers}

    def outcome_of(marker):
        if marker not in known:
            _fail("onec_outcome_unmapped")
        return known[marker]

    stages = {}
    if profile.stages is None:
        if rows[1] != []:
            _fail("onec_snapshot_invalid")
        published = {(DEFAULT_PIPELINE_ID, sid): (order, outcome)
                     for sid, order, outcome in AUTO_STAGES}
    else:
        for row in rows[1]:
            if type(row) is not dict or set(row) != {"id", "pipeline", "order", "marker"}:
                _fail("onec_snapshot_invalid")
            sid = _guid(row["id"])
            if profile.stage_pipeline is None:
                if row["pipeline"] not in (None, DEFAULT_PIPELINE_ID):
                    _fail("onec_snapshot_invalid")
                pid = DEFAULT_PIPELINE_ID
            else:
                pid = _ref(_guid(row["pipeline"]))
            if pid is None or pid not in pipelines or sid in stages:
                _fail("onec_broken_reference")
            order = 0 if (profile.stage_order is None and row["order"] is None) else _order(row["order"])
            stages[sid] = (pid, order, None if profile.outcome else outcome_of(
                _marker(row["marker"]) if profile.stage_outcome else sid))
        published = {(pid, sid): (order, outcome or "open")
                     for sid, (pid, order, outcome) in sorted(stages.items())}
    codes = {}
    for cid, code in rows[3].items():
        codes[_guid(cid)] = _currency_code(code, code_error="onec_snapshot_invalid")
    deals, shared = [], None
    for row in rows[2]:
        if type(row) is not dict or set(row) != {"id", "pipeline", "stage", "created", "updated",
                                                 "closed", "amount", "currency", "marker"}:
            _fail("onec_snapshot_invalid")
        did = _guid(row["id"])
        if profile.pipeline is None:
            if row["pipeline"] not in (None, DEFAULT_PIPELINE_ID):
                _fail("onec_snapshot_invalid")
            pid = DEFAULT_PIPELINE_ID
        else:
            pid = _ref(_guid(row["pipeline"]))
        if profile.stages is None:
            if row["stage"] is not None:
                _fail("onec_snapshot_invalid")
            outcome = outcome_of(_marker(row["marker"]))
            key = (DEFAULT_PIPELINE_ID, "stage_" + outcome)
        else:
            sid = _ref(_guid(row["stage"]))
            stage = stages.get(sid)
            if pid is None or stage is None or stage[0] != pid:
                _fail("onec_broken_reference")
            if profile.outcome:
                outcome = outcome_of(_marker(row["marker"]))
                key = pid, sid if outcome == "open" else sid + "_" + outcome
                published.setdefault(key, (stage[1], outcome))
            else:
                outcome, key = stage[2], (pid, sid)
        created = _time(row["created"], settings.zone)
        if created is None:
            _fail("onec_invalid_dates")
        if profile.closed is None:
            if row["closed"] not in (None, EMPTY_DATE):
                _fail("onec_snapshot_invalid")
            closed = None
        else:
            closed = _time(row["closed"], settings.zone)
        if profile.updated is None:
            if row["updated"] not in (None, EMPTY_DATE):
                _fail("onec_snapshot_invalid")
            if closed is not None and closed < created:
                _fail("onec_invalid_dates")
            if outcome == "open":
                closed = None
            updated = max(created, closed) if closed is not None else created
        else:
            updated = _time(row["updated"], settings.zone)
            if updated is None or updated < created or (
                    closed is not None and not created <= closed <= updated):
                _fail("onec_invalid_dates")
            if outcome == "open":
                closed = None  # A stale close date never describes an open deal.
        failure = None
        try:
            minor = _budget_minor(row["amount"])
        except BridgeError:
            failure = "onec_invalid_money"
        if failure is not None:
            _fail(failure)
        if profile.currency:
            if row["currency"] is None:
                _fail("onec_currency_mismatch")
            currency = _ref(_guid(row["currency"]))
            if currency is None or (profile.currencies is None and shared not in (None, currency)):
                _fail("onec_currency_mismatch")
            if profile.currencies is not None:
                if currency not in codes:
                    _fail("onec_broken_reference")
                if codes[currency] != settings.currency:
                    _fail("onec_currency_mismatch")
            shared = currency
        deals.append({"id": did, "pipeline_id": pid, "stage_id": key[1], "created_at": created,
                      "updated_at": updated, "closed_at": closed, "budget_minor": minor})
    grouped = {}
    for (pid, sid), (order, outcome) in published.items():
        stages_of = grouped.setdefault(pid, [])
        if len(stages_of) >= MAX_STAGES_PER_PIPELINE:
            _fail("onec_snapshot_too_large")
        stages_of.append({"id": sid, "sort_order": order, "outcome": outcome})
    if any(pid not in grouped or not grouped[pid] for pid in pipelines):
        _fail("onec_snapshot_rejected")  # A scenario without any active stage.
    neutral = {"format": package.FORMAT, "version": package.VERSION, "source": "manual",
               "complete": True, "snapshot_at": snapshot.get("fetched_at"), "scope": SOURCE,
               "currency": settings.currency, "timezone": settings.source_timezone,
               "pipelines": [{"id": pid, "stages": sorted(grouped[pid], key=lambda s: (s["sort_order"], s["id"]))}
                             for pid in sorted(pipelines)],
               "deals": sorted(deals, key=lambda deal: deal["id"])}
    failure = None
    try:
        data = package._validated(neutral)
    except BridgeError as error:
        failure = "onec_snapshot_rejected" if error.code == "package_invalid" else error.code
    if failure is not None:
        _fail(failure)
    return {**data, "source": SOURCE, "scope": settings.ib_pin}


def unmapped_markers(snapshot, settings: OneCSettings) -> list:
    """Operator diagnostic: outcome marker values missing from the explicit map."""
    known = set().union(*settings.outcomes.values())
    profile = settings.profile
    rows = snapshot.get("deals" if profile.outcome else "stages") if type(snapshot) is dict else None
    found = set()
    for row in rows if type(rows) is list else []:
        if type(row) is not dict:
            continue
        try:
            if profile.outcome:
                raw = row["marker"] if "marker" in row else row.get(profile.outcome)
                marker = _marker(raw)
            elif profile.stage_outcome:
                raw = row["marker"] if "marker" in row else row.get(profile.stage_outcome)
                marker = _marker(raw)
            else:
                raw = row["id"] if "id" in row else row.get("Ref_Key")
                marker = _guid(raw)
        except BridgeError:
            continue
        if marker not in known:
            found.add(marker)
    return sorted(found)


def _require_unused(root, tenant, private, *, bound: bool = False):
    names = foreign_private_files(SOURCE)
    if any((private / name).exists() or (private / name).is_symlink() for name in names):
        _fail("onec_tenant_in_use")
    runtime_file = private / "runtime.json"
    if runtime_file.exists() or runtime_file.is_symlink():
        failure = None
        try:
            doc = _read_json(runtime_file)
            if type(doc) is not dict or doc.get("mode") != SOURCE:
                failure = "onec_tenant_in_use"
        except BridgeError as error:
            failure = error.code
        except (AttributeError, TypeError):
            failure = "onec_tenant_in_use"
        if failure is not None:
            _fail(failure)
    if not bound:
        database = analytics_path(root, tenant)
        auth = private / CREDENTIALS_FILE
        if database.exists() or database.is_symlink() or auth.exists() or auth.is_symlink():
            _fail("onec_tenant_in_use")


def _check_existing_onec_db(root, tenant) -> None:
    existing_db = analytics_path(root, tenant)
    if existing_db.is_symlink():
        _fail("unsafe_state_path")
    if existing_db.is_file():
        failed = False
        row = None
        try:
            with contextlib.closing(
                sqlite3.connect(existing_db.absolute().as_uri() + "?mode=ro", uri=True, timeout=1)
            ) as con:
                con.execute("PRAGMA query_only=ON")
                row = con.execute("SELECT source FROM snapshot_info LIMIT 1").fetchone()
        except sqlite3.Error:
            failed = True
        if failed:
            _fail("publication_failed")
        if row is not None and row[0] != SOURCE:
            _fail("onec_tenant_in_use")


def bind_onec(root, tenant, settings, credentials=None, *, update: bool = False,
              loopback_http: bool = False) -> dict:
    """Trusted setup: pin one publication and store its credentials privately.

    A tenant is never re-pointed to another base, profile, currency or timezone.
    `update` changes only the mapping details, the outcome map and pagination.
    Passing `credentials=None` binds the tenant in `file_export` mode.
    """
    if type(update) is not bool or type(loopback_http) is not bool:
        _fail("onec_settings_invalid")
    desired = load_settings(settings, loopback_http=loopback_http)
    document = _credential_document(credentials, desired.base_url, loopback_http=loopback_http)
    _tenant(tenant)
    # runtime imports the amoCRM worker; import its shared lock lazily like worker.py.
    from .runtime import _existing_private, _lock
    failure = None
    try:
        _existing_private(root, tenant)
        private = private_directory(root, tenant)
        with _lock(private):
            binding, auth = private / BINDING_FILE, private / CREDENTIALS_FILE
            has_binding = binding.exists() or binding.is_symlink()
            _require_unused(root, tenant, private, bound=has_binding)
            if has_binding:
                current = load_settings(_read_json(binding), loopback_http=loopback_http)
                if (any(getattr(current, key) != getattr(desired, key) for key in _IDENTITY)
                        or current.profile.name != desired.profile.name
                        or not update and current != desired):
                    _fail("onec_binding_mismatch")
            _write_json(auth, document)
            _write_json(binding, _document(desired))
    except BridgeError as error:
        failure = error.code
    if failure is not None:
        _fail(failure)
    return {"ok": True, "bound": True, "tenant": tenant, "profile": desired.profile.name}


def sync_onec(root, tenant, *, transport=None, loopback_http: bool = False,
              _locked: bool = False) -> dict:
    """One complete traversal and atomic publication; failures keep the last DB."""
    if type(loopback_http) is not bool or type(_locked) is not bool:
        _fail("onec_settings_invalid")
    _tenant(tenant)
    from .runtime import _existing_private, _lock
    failure = None
    try:
        private = _existing_private(root, tenant)
        if private is None or not (private / BINDING_FILE).exists():
            _fail("onec_not_bound")
        guard = contextlib.nullcontext() if _locked else _lock(private)
        with guard:
            _require_unused(root, tenant, private, bound=True)
            _check_existing_onec_db(root, tenant)
            settings = load_settings(_read_json(private / BINDING_FILE), loopback_http=loopback_http)
            credentials = _credential_document(
                _read_json(private / CREDENTIALS_FILE), settings.base_url, loopback_http=loopback_http)
            if credentials["auth"]["type"] == "file_export":
                _fail("onec_file_import_required")
            client = OneCClient(settings, credentials, transport=transport, loopback_http=loopback_http)
            snapshot = client.fetch_snapshot()
            result = _publish_validated(root, tenant, validated_data(snapshot, settings))
    except BridgeError as error:
        failure = error.code
    if failure is not None:
        _fail(failure)
    return {**result, "profile": settings.profile.name, "excluded": snapshot["excluded"]}


def _normalize_imported_snapshot(snapshot: dict, settings: OneCSettings, *, loopback_http: bool) -> dict:
    if type(snapshot) is not dict or not set(snapshot) <= _IMPORT_KEYS:
        _fail("onec_snapshot_invalid")
    if snapshot.get("source") != SOURCE or snapshot.get("complete") is not True:
        _fail("onec_snapshot_invalid")
    if "ib_pin" not in snapshot and "base_url" not in snapshot:
        _fail("onec_snapshot_invalid")
    if "ib_pin" in snapshot:
        if type(snapshot["ib_pin"]) is not str:
            _fail("onec_snapshot_invalid")
        if snapshot["ib_pin"] != settings.ib_pin:
            _fail("onec_binding_mismatch")
    if "base_url" in snapshot:
        if type(snapshot["base_url"]) is not str:
            _fail("onec_snapshot_invalid")
        if _base_url(snapshot["base_url"], loopback_http=loopback_http) != settings.base_url:
            _fail("onec_binding_mismatch")
    if "profile" in snapshot:
        if type(snapshot["profile"]) is not str:
            _fail("onec_snapshot_invalid")
        if snapshot["profile"] != settings.profile.name:
            _fail("onec_binding_mismatch")
    fetched_at = snapshot.get("fetched_at")
    snapshot_at = snapshot.get("snapshot_at")
    if fetched_at is not None and snapshot_at is not None and fetched_at != snapshot_at:
        _fail("onec_snapshot_invalid")
    timestamp = fetched_at if fetched_at is not None else snapshot_at
    if type(timestamp) is not str:
        _fail("onec_snapshot_invalid")

    profile = settings.profile
    excluded = {"deletion_marked": 0, "unposted": 0}
    has_raw = False

    def filter_odata_rows(items, *, document: bool, limit: int):
        nonlocal has_raw
        if type(items) is not list:
            _fail("onec_snapshot_invalid")
        kept, seen = [], set()
        for row in items:
            if type(row) is not dict:
                _fail("onec_snapshot_invalid")
            if "Ref_Key" in row:
                has_raw = True
                key = _guid(row.get("Ref_Key"))
                if key in seen:
                    _fail("onec_snapshot_invalid")
                seen.add(key)
                if type(row.get("DeletionMark")) is not bool:
                    _fail("onec_invalid_response")
                if row["DeletionMark"] is True:
                    excluded["deletion_marked"] += 1
                    continue
                if document:
                    if type(row.get("Posted")) is not bool:
                        _fail("onec_invalid_response")
                    if row["Posted"] is not True:
                        excluded["unposted"] += 1
                        continue
                if len(kept) >= limit:
                    _fail("onec_snapshot_too_large")
                kept.append((True, key, row))
            else:
                if len(kept) >= limit:
                    _fail("onec_snapshot_too_large")
                kept.append((False, None, row))
        return kept

    if profile.pipelines is None and "pipelines" not in snapshot:
        pipelines = [{"id": DEFAULT_PIPELINE_ID}]
    else:
        raw_pipelines = snapshot.get("pipelines")
        pipelines = [
            {"id": key} if is_raw else row
            for is_raw, key, row in filter_odata_rows(raw_pipelines, document=False, limit=MAX_PIPELINES)
        ]

    if profile.stages is None and "stages" not in snapshot:
        stages = []
    else:
        raw_stages = snapshot.get("stages")
        stages = []
        for is_raw, key, row in filter_odata_rows(
                raw_stages, document=False, limit=MAX_PIPELINES * MAX_STAGES_PER_PIPELINE):
            if is_raw:
                if profile.stages is None:
                    _fail("onec_snapshot_invalid")
                stages.append({
                    "id": key,
                    "pipeline": (DEFAULT_PIPELINE_ID if profile.stage_pipeline is None
                                 else _guid(_need(row, profile.stage_pipeline))),
                    "order": _need(row, profile.stage_order) if profile.stage_order else None,
                    "marker": _need(row, profile.stage_outcome) if profile.stage_outcome else None,
                })
            else:
                if not {"id"} <= set(row) <= {"id", "pipeline", "order", "marker"}:
                    _fail("onec_snapshot_invalid")
                stages.append({
                    "id": row["id"],
                    "pipeline": row.get("pipeline", DEFAULT_PIPELINE_ID if profile.stage_pipeline is None else None),
                    "order": row.get("order"),
                    "marker": row.get("marker"),
                })

    if profile.currencies is None and "currencies" not in snapshot:
        currencies = {}
    else:
        raw_currencies = snapshot.get("currencies")
        if type(raw_currencies) is dict:
            currencies = raw_currencies
        elif type(raw_currencies) is list and profile.currencies is not None:
            currencies = {}
            for is_raw, key, row in filter_odata_rows(raw_currencies, document=False, limit=MAX_CURRENCIES):
                if not is_raw or key in currencies:
                    _fail("onec_snapshot_invalid")
                currencies[key] = _currency_code(_need(row, profile.currency_code))
        else:
            _fail("onec_snapshot_invalid")

    if "deals" not in snapshot:
        _fail("onec_snapshot_invalid")
    deals = []
    for is_raw, key, row in filter_odata_rows(snapshot["deals"], document=profile.document, limit=MAX_LEADS):
        if is_raw:
            deals.append({
                "id": key,
                "pipeline": (DEFAULT_PIPELINE_ID if profile.pipeline is None
                             else _guid(_need(row, profile.pipeline))),
                "stage": None if profile.stage is None else _guid(_need(row, profile.stage)),
                "created": _need(row, profile.created),
                "updated": None if profile.updated is None else _need(row, profile.updated),
                "closed": None if profile.closed is None else _need(row, profile.closed),
                "amount": _need(row, profile.amount),
                "currency": _guid(_need(row, profile.currency)) if profile.currency else None,
                "marker": _need(row, profile.outcome) if profile.outcome else None,
            })
        else:
            allowed_keys = {"id", "pipeline", "stage", "created", "updated", "closed",
                            "amount", "currency", "marker"}
            if not {"id", "created", "amount"} <= set(row) <= allowed_keys:
                _fail("onec_snapshot_invalid")
            deals.append({
                "id": row["id"],
                "pipeline": row.get("pipeline", DEFAULT_PIPELINE_ID if profile.pipeline is None else None),
                "stage": row.get("stage"),
                "created": row["created"],
                "updated": row.get("updated"),
                "closed": row.get("closed"),
                "amount": row["amount"],
                "currency": row.get("currency"),
                "marker": row.get("marker"),
            })

    if not has_raw and "excluded" in snapshot:
        raw_excl = snapshot["excluded"]
        if (type(raw_excl) is not dict or set(raw_excl) != {"deletion_marked", "unposted"}
                or any(type(v) is not int or v < 0 for v in raw_excl.values())):
            _fail("onec_snapshot_invalid")
        excluded = dict(raw_excl)

    return {
        "source": SOURCE,
        "complete": True,
        "ib_pin": settings.ib_pin,
        "profile": profile.name,
        "fetched_at": timestamp,
        "pipelines": pipelines,
        "stages": stages,
        "deals": deals,
        "currencies": currencies,
        "excluded": excluded,
    }


def import_onec_snapshot(root, tenant, snapshot: dict, *, loopback_http: bool = False,
                         _locked: bool = False) -> dict:
    """Validate and atomically publish a 1C file-export or extracted snapshot."""
    if type(loopback_http) is not bool or type(_locked) is not bool:
        _fail("onec_settings_invalid")
    _tenant(tenant)
    from .runtime import _existing_private, _lock
    failure = None
    try:
        private = _existing_private(root, tenant)
        if private is None or not (private / BINDING_FILE).exists():
            _fail("onec_not_bound")
        guard = contextlib.nullcontext() if _locked else _lock(private)
        with guard:
            _require_unused(root, tenant, private, bound=True)
            _check_existing_onec_db(root, tenant)
            settings = load_settings(_read_json(private / BINDING_FILE), loopback_http=loopback_http)
            _credential_document(
                _read_json(private / CREDENTIALS_FILE), settings.base_url, loopback_http=loopback_http)
            normalized = _normalize_imported_snapshot(snapshot, settings, loopback_http=loopback_http)
            result = _publish_validated(root, tenant, validated_data(normalized, settings))
    except BridgeError as error:
        failure = error.code
    if failure is not None:
        _fail(failure)
    return {**result, "profile": settings.profile.name, "excluded": normalized["excluded"]}


def normalize_vat_mode(vat_rate, *, includes_vat: bool | None = None) -> str:
    """Map 1C VAT enum / string representations (including 2025-2026 USN rates) to Money Spine vat_mode."""
    if includes_vat is not None and type(includes_vat) is not bool:
        _fail("onec_invalid_vat")
    if vat_rate is None:
        return "none"
    if type(vat_rate) is not str or vat_rate not in VAT_MAP:
        _fail("onec_invalid_vat")
    mapped = VAT_MAP[vat_rate]
    if mapped == "standard":
        return "incl" if includes_vat is not False else "excl"
    return mapped


def _normalize_link_key(value) -> str | None:
    if value is None:
        return None
    if type(value) is int:
        return str(value)
    if type(value) is str:
        cleaned = value.strip()
        if not cleaned or cleaned.lower() == EMPTY_REF:
            return None
        if len(cleaned) > 256:
            _fail("onec_invalid_response")
        return cleaned.lower() if _UUID.fullmatch(cleaned) else cleaned
    _fail("onec_invalid_response")


def _target_spine_header(target_source: str, target_binding: str | int | dict) -> dict:
    if target_source == "amocrm":
        raw = target_binding.get("account_id") if type(target_binding) is dict and set(target_binding) == {"account_id"} else target_binding
        if type(raw) is not int or not 1 <= raw <= MAX_INTEGER:
            _fail("onec_settings_invalid")
        return {"source": "amocrm", "account_id": raw}
    if target_source == "manual":
        raw = target_binding.get("scope") if type(target_binding) is dict and set(target_binding) == {"scope"} else target_binding
        if type(raw) is not str or not _OPAQUE.fullmatch(raw):
            _fail("onec_settings_invalid")
        return {"source": "manual", "scope": raw}
    if target_source == "bitrix24":
        if type(target_binding) is dict:
            portal = (target_binding["portal"]
                      if set(target_binding) == {"portal"} and type(target_binding["portal"]) is dict
                      else target_binding)
            if set(portal) != {"member_id", "domain"}:
                _fail("onec_settings_invalid")
            return {"source": "bitrix24", "portal": {"member_id": portal["member_id"], "domain": portal["domain"]}}
        if type(target_binding) is str:
            return {"source": "bitrix24", "scope": target_binding}
        _fail("onec_settings_invalid")
    if target_source == "onec":
        if type(target_binding) is dict:
            if set(target_binding) == {"ib_pin"}:
                raw = target_binding["ib_pin"]
            elif set(target_binding) == {"scope"}:
                raw = target_binding["scope"]
            else:
                _fail("onec_settings_invalid")
        else:
            raw = target_binding
        if type(raw) is not str or not _ONEC_PIN.fullmatch(raw):
            _fail("onec_settings_invalid")
        return {"source": "onec", "ib_pin": raw}
    if target_source in {"getcourse", "moysklad", "retailcrm", "yclients", "megaplan"}:
        raw = target_binding.get("scope") if type(target_binding) is dict else target_binding
        if (type(raw) is not str or not 1 <= len(raw) <= 253 or not raw.isascii()
                or any(not 33 <= ord(c) <= 126 for c in raw)):
            _fail("onec_settings_invalid")
        return {"source": target_source, "scope": raw}
    _fail("onec_settings_invalid")


def _normalize_target_deal(deal_ref, target_source: str) -> str | int:
    if target_source == "amocrm":
        if type(deal_ref) is not int or not 1 <= deal_ref <= MAX_INTEGER:
            _fail("onec_settings_invalid")
        return deal_ref
    if target_source == "bitrix24":
        if type(deal_ref) is int and 0 <= deal_ref <= MAX_INTEGER:
            return str(deal_ref)
        if type(deal_ref) is str and _OPAQUE.fullmatch(deal_ref):
            return deal_ref
        _fail("onec_settings_invalid")
    if target_source == "onec":
        if type(deal_ref) is str:
            if _UUID.fullmatch(deal_ref):
                return deal_ref.lower()
            if _OPAQUE.fullmatch(deal_ref):
                return deal_ref
        _fail("onec_settings_invalid")
    if target_source in {"getcourse", "moysklad", "retailcrm", "yclients", "megaplan"}:
        if type(deal_ref) is int and 0 <= deal_ref <= MAX_INTEGER:
            return str(deal_ref)
        if (type(deal_ref) is str and 1 <= len(deal_ref) <= 128 and deal_ref.isascii()
                and all(33 <= ord(c) <= 126 for c in deal_ref)):
            return deal_ref
        _fail("onec_settings_invalid")
    if type(deal_ref) is str and _OPAQUE.fullmatch(deal_ref):
        return deal_ref
    _fail("onec_settings_invalid")


def normalize_onec_payments(raw_documents: list[dict], *, deal_links: dict[str, str | int],
                            currency: str, source_timezone: str, snapshot_at: str,
                            target_source: str, target_binding: str | int | dict,
                            currencies: dict[str, str] | None = None) -> dict:
    """Normalize 1C bank/cash/acquiring documents into a pure Money Spine v1 package.

    All invoice numbers, 1C order keys and unlinked customer advances are resolved
    or filtered out in private memory before returning; no raw link_key or 1C text
    ever enters the resulting Money Spine package.
    """
    if type(raw_documents) is not list:
        _fail("onec_invalid_response")
    if len(raw_documents) > MAX_RAW_PAYMENTS:
        _fail("onec_snapshot_too_large")
    if type(deal_links) is not dict:
        _fail("onec_settings_invalid")
    if type(currency) is not str or currency not in CURRENCIES:
        _fail("unsupported_currency")
    if type(source_timezone) is not str or source_timezone not in _TIMEZONES:
        _fail("invalid_timezone")
    failure = None
    try:
        zone = ZoneInfo(source_timezone)
    except (ValueError, UnicodeError, ZoneInfoNotFoundError):
        failure = "invalid_timezone"
    if failure is not None:
        _fail(failure)
    if type(snapshot_at) is not str or not _UTC_TIME.fullmatch(snapshot_at):
        _fail("onec_invalid_dates")
    try:
        snapshot_ts = int(datetime.strptime(snapshot_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
    except (ValueError, OverflowError, OSError):
        failure = "onec_invalid_dates"
    if failure is not None:
        _fail(failure)
    if not MIN_TIMESTAMP <= snapshot_ts < MAX_TIMESTAMP:
        _fail("onec_invalid_dates")

    resolved_currencies = None
    if currencies is not None:
        if type(currencies) is not dict:
            _fail("onec_settings_invalid")
        if len(currencies) > MAX_CURRENCIES:
            _fail("onec_snapshot_too_large")
        resolved_currencies = {}
        for raw_cid, raw_code in currencies.items():
            if type(raw_cid) is not str or not _UUID.fullmatch(raw_cid):
                _fail("onec_settings_invalid")
            cid = raw_cid.lower()
            if cid == EMPTY_REF or cid in resolved_currencies:
                _fail("onec_settings_invalid")
            resolved_currencies[cid] = _currency_code(raw_code, code_error="onec_settings_invalid")

    header = _target_spine_header(target_source, target_binding)
    resolved_links = {}
    for raw_key, raw_deal in deal_links.items():
        if type(raw_key) not in (str, int):
            _fail("onec_settings_invalid")
        failure = None
        try:
            norm_key = _normalize_link_key(raw_key)
        except BridgeError:
            failure = "onec_settings_invalid"
        if failure is not None:
            _fail(failure)
        if norm_key is None or norm_key in resolved_links:
            _fail("onec_settings_invalid")
        resolved_links[norm_key] = _normalize_target_deal(raw_deal, target_source)

    excluded = {"deletion_marked": 0, "unposted": 0, "non_customer_operation": 0, "unlinked": 0}
    seen_ids = set()
    shared_currency_guid = None
    payments = []

    for doc in raw_documents:
        if type(doc) is not dict:
            _fail("onec_invalid_response")
        doc_id = _guid(doc.get("Ref_Key"))
        if doc_id in seen_ids:
            _fail("duplicate_id")
        seen_ids.add(doc_id)
        if type(doc.get("DeletionMark")) is not bool:
            _fail("onec_invalid_response")
        if doc["DeletionMark"] is True:
            excluded["deletion_marked"] += 1
            continue
        if type(doc.get("Posted")) is not bool:
            _fail("onec_invalid_response")
        if doc["Posted"] is not True:
            excluded["unposted"] += 1
            continue

        raw_op = doc.get("kind") if doc.get("kind") is not None else doc.get("ВидОперации")
        if type(raw_op) is not str or not raw_op:
            _fail("onec_invalid_response")
        if raw_op in _PAYMENT_OPERATIONS:
            kind = "payment"
        elif raw_op in _REFUND_OPERATIONS:
            kind = "refund"
        else:
            excluded["non_customer_operation"] += 1
            continue

        for cur_field in ("ВалютаДокумента_Key", "Валюта_Key"):
            if cur_field in doc and doc[cur_field] is not None:
                cur_guid = _ref(_guid(doc[cur_field]))
                if cur_guid is not None:
                    if resolved_currencies is not None:
                        if cur_guid not in resolved_currencies:
                            _fail("onec_broken_reference")
                        if resolved_currencies[cur_guid] != currency:
                            _fail("onec_currency_mismatch")
                    else:
                        if shared_currency_guid is not None and cur_guid != shared_currency_guid:
                            _fail("onec_currency_mismatch")
                        shared_currency_guid = cur_guid
        for code_field in ("КодВалюты", "currency"):
            if code_field in doc and doc[code_field] is not None:
                if _currency_code(doc[code_field]) != currency:
                    _fail("onec_currency_mismatch")

        matched_deals = []
        for field in _PAYMENT_LINK_FIELDS:
            if field in doc:
                candidate = _normalize_link_key(doc[field])
                if candidate is not None and candidate in resolved_links:
                    mapped = resolved_links[candidate]
                    if mapped not in matched_deals:
                        matched_deals.append(mapped)
        if not matched_deals:
            excluded["unlinked"] += 1
            continue
        if len(matched_deals) > 1:
            _fail("onec_ambiguous_payment_link")
        deal_ref = matched_deals[0]

        paid_at = _time(doc.get("Date"), zone)
        if paid_at is None or paid_at > snapshot_ts:
            _fail("onec_invalid_dates")

        raw_amount = doc["СуммаДокумента"] if "СуммаДокумента" in doc else doc.get("amount")
        failure = None
        try:
            minor = _budget_minor(raw_amount)
        except BridgeError:
            failure = "onec_invalid_money"
        if failure is not None or minor <= 0:
            _fail("onec_invalid_money")

        includes_vat = doc.get("СуммаВключаетНДС")
        if includes_vat is not None and type(includes_vat) is not bool:
            _fail("onec_invalid_vat")
        has_rate = "СтавкаНДС" in doc and doc["СтавкаНДС"] is not None
        has_vat_sum = "СуммаНДС" in doc and doc["СуммаНДС"] is not None
        vat_minor = None
        if has_vat_sum:
            failure = None
            try:
                vat_minor = _budget_minor(doc["СуммаНДС"])
            except BridgeError:
                failure = "onec_invalid_money"
            if failure is not None:
                _fail(failure)
            if vat_minor > minor:
                _fail("onec_invalid_vat")
        if has_rate:
            vat_mode = normalize_vat_mode(doc["СтавкаНДС"], includes_vat=includes_vat)
            if vat_mode == "none" and vat_minor is not None and vat_minor > 0:
                _fail("onec_invalid_vat")
        elif vat_minor is not None:
            vat_mode = "none" if vat_minor == 0 else ("incl" if includes_vat is not False else "excl")
        else:
            vat_mode = "none"

        payments.append({
            "id": doc_id,
            "deal": deal_ref,
            "kind": kind,
            "amount": f"{minor // 100}.{minor % 100:02d}",
            "vat_mode": vat_mode,
            "paid_at": paid_at,
        })

    spine_payload = {
        "format": "machine-bridge.money-spine",
        "version": 1,
        "complete": True,
        **header,
        "snapshot_at": snapshot_at,
        "currency": currency,
        "payments": payments,
        "transitions": [],
    }
    from .money_spine import validate_spine
    failure = None
    try:
        validate_spine(spine_payload)
    except BridgeError as error:
        failure = error.code
    if failure is not None:
        _fail(failure)
    return {"package": spine_payload, "excluded": excluded}
