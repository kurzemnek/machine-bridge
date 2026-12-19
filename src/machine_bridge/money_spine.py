"""Money Spine v1.1: deal payments and stage-transition history for the analyst.

The v1 vitrine (``pipelines``, ``stages``, ``deals``, ``snapshot_info`` inside
``analytics/<tenant>.sqlite3``) is never modified. The extension is published as
a second database beside it, ``analytics/<tenant>.spine.sqlite3``: the strict v1
readers (share, backup, hosted gateway) keep accepting the vitrine byte for byte,
and the extension survives every regular CRM re-sync. Both databases are joined
read-only through the tenant-scoped HMAC ``deal_key`` and ``stage_key`` that
``core.py`` generates across all four vitrine sources (``amocrm``, ``manual``,
``bitrix24``, ``onec``); no raw source identifier is ever stored.

A database that already carries the extension tables (a future unified layout)
is read as well; its own tables then take precedence over a sidecar.

These pseudonyms are a technical separation, not a claim of irreversible
anonymity. Payments come from an external registry: they are registry money,
not revenue or profit proven by the CRM.
"""
from __future__ import annotations

import contextlib
from datetime import datetime, timezone
import fcntl
import itertools
import os
from pathlib import Path
import re
import sqlite3
import stat
import tempfile
import time

from .analyst import _safe_number
from .core import (ALLOWED_SOURCES, MAX_INTEGER, MAX_TIMESTAMP, MIN_TIMESTAMP, RUNTIME_MODES,
                   SCHEMA_VERSION, SOURCE_PRIVATE_MARKERS, _SCHEMA, _UTC_TIME, _budget_minor,
                   _tenant, analytics_path, pseudonym_key)
from .errors import BridgeError
from .private_files import read_private_json

SPINE_VERSION = "1.1"
FORMAT = "machine-bridge.money-spine"
VERSION = 1
SPINE_SUFFIX = ".spine.sqlite3"
MAX_PAYMENTS = 200_000
MAX_TRANSITIONS = 500_000
MAX_LISTED_KEYS = 200
CURRENCIES = ("RUB", "USD", "EUR")
VAT_MODES = ("excl", "incl", "none")
KINDS = ("payment", "refund")
SPINE_SCHEMA = """
PRAGMA journal_mode=MEMORY;
PRAGMA temp_store=MEMORY;
PRAGMA synchronous=FULL;
CREATE TABLE payments (
 payment_key TEXT PRIMARY KEY, deal_key TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('payment','refund')),
 amount_minor INTEGER NOT NULL CHECK(amount_minor > 0),
 currency TEXT NOT NULL CHECK(currency IN ('RUB','USD','EUR')),
 vat_mode TEXT NOT NULL CHECK(vat_mode IN ('excl','incl','none')),
 paid_at INTEGER NOT NULL
);
CREATE INDEX payments_deal_idx ON payments(deal_key);
CREATE TABLE stage_transitions (
 event_key TEXT PRIMARY KEY, deal_key TEXT NOT NULL,
 from_stage_id TEXT, to_stage_id TEXT NOT NULL, changed_at INTEGER NOT NULL,
 seq INTEGER NOT NULL CHECK(seq >= 0),
 UNIQUE(deal_key, seq)
);
CREATE TABLE spine_info (
 spine_version TEXT NOT NULL, snapshot_at TEXT NOT NULL, loaded_at TEXT NOT NULL,
 payment_count INTEGER NOT NULL, transition_count INTEGER NOT NULL
);
"""
TABLES = {
    "payments": {
        "payment_key": "tenant-scoped pseudonymous string key of the registry record",
        "deal_key": "the same deals.deal_key the vitrine publishes",
        "kind": "payment | refund; refunds are positive amounts that reduce the net",
        "amount_minor": "integer minor units; 100 = 1 RUB/USD/EUR; registry money, not revenue",
        "currency": "RUB | USD | EUR; one tenant spine carries one currency; never add unlike currencies",
        "vat_mode": "excl | incl | none; never add unlike VAT modes",
        "paid_at": "Unix seconds UTC",
    },
    "stage_transitions": {
        "event_key": "tenant-scoped pseudonymous string key",
        "deal_key": "the same deals.deal_key the vitrine publishes",
        "from_stage_id": "stages.stage_key left by the deal; NULL for the deal creation",
        "to_stage_id": "stages.stage_key entered by the deal",
        "changed_at": "Unix seconds UTC",
        "seq": "0-based order inside the deal's chain since creation",
    },
    "spine_info": {
        "spine_version": "analytics contract version of the extension",
        "snapshot_at": "registry/history snapshot timestamp, ISO 8601 UTC; history is complete until it",
        "loaded_at": "successful publication timestamp, ISO 8601 UTC",
        "payment_count": "payments and refunds in the published spine",
        "transition_count": "transitions in the published spine",
    },
}
RULES = [
    "A won stage is a CRM status; a payment is a registry fact. Compare them, never merge them.",
    "Net payment = payments - refunds per deal; a deal is paid only when this net is positive.",
    "Payment and vitrine snapshots have different timestamps; disclose both.",
    "An unclosed stage interval is observed only until spine snapshot_at: it is a lower bound.",
    "Never add different currencies or different vat_mode values; choose one vat_mode explicitly.",
]
_OPAQUE = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
_ONEC_PIN = re.compile(r"[A-Za-z0-9._-]{1,128}\Z")
_ONEC_UUID_REF = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?:_(?:open|won|lost))?\Z"
)
_B24_STAGE = re.compile(r"[\x21-\x7e]{1,64}\Z")
_PRINTABLE_REF = re.compile(r"[\x21-\x7e]{1,128}\Z")
_SCOPE_BINDING = re.compile(r"[\x21-\x7e]{1,253}\Z")
_B24_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_B24_IPV4 = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}\Z")
_PIPELINE_KEY = re.compile(r"p_[0-9a-f]{64}\Z")
_ROOT_FIELDS = {"format", "version", "complete", "snapshot_at", "currency", "payments", "transitions"}
_STAGE_FIELDS = {"pipeline_id", "stage_id"}
_PAYMENT_FIELDS = {"id", "deal", "kind", "amount", "vat_mode", "paid_at"}
_TRANSITION_FIELDS = {"deal", "seq", "from_stage", "to_stage", "changed_at"}
_BUCKETS = (("under_1h", 3600), ("1h_to_1d", 86400), ("1d_to_7d", 604800), ("7d_to_30d", 2592000),
            ("over_30d", None))
_NEW_SCOPE_SOURCES = frozenset({"getcourse", "moysklad", "retailcrm", "yclients", "megaplan"})
_SOURCE_MARKERS = SOURCE_PRIVATE_MARKERS
_SOURCE_MODES = {
    "amocrm": frozenset({"live", "demo"}),
    "manual": frozenset({"manual"}),
    "bitrix24": frozenset({"bitrix24"}),
    "onec": frozenset({"onec"}),
    "getcourse": frozenset({"getcourse"}),
    "moysklad": frozenset({"moysklad"}),
    "retailcrm": frozenset({"retailcrm"}),
    "yclients": frozenset({"yclients"}),
    "megaplan": frozenset({"megaplan"}),
}


def _fail(code="spine_invalid"):
    raise BridgeError(code)


def _introspect(script):
    with contextlib.closing(sqlite3.connect(":memory:")) as connection:
        connection.executescript(script)
        objects = frozenset(connection.execute("SELECT type, name, tbl_name FROM sqlite_schema").fetchall())
        columns = {table: [row[1] for row in connection.execute(f"PRAGMA table_info({table})")]
                   for kind, table, _ in sorted(objects) if kind == "table"}
    return objects, columns


V1_OBJECTS, V1_COLUMNS = _introspect(_SCHEMA)
SPINE_OBJECTS, SPINE_COLUMNS = _introspect(SPINE_SCHEMA)


def spine_path(root: Path, tenant: str) -> Path:
    """Return the extension database path of a tenant, without creating state."""
    return analytics_path(root, tenant).with_name(_tenant(tenant) + SPINE_SUFFIX)


def _object(value, fields):
    if type(value) is not dict or set(value) != fields:
        _fail()


def _opaque(value):
    if type(value) is not str or not _OPAQUE.fullmatch(value):
        _fail()
    return value


def _b24_stage(value) -> str:
    if type(value) is not str or not _B24_STAGE.fullmatch(value):
        _fail()
    return value


def _b24_domain(value) -> str:
    if (type(value) is not str or not 1 <= len(value) <= 253 or not value.isascii()
            or any(not 33 <= ord(c) <= 126 for c in value)):
        _fail()
    host = value.lower()
    if host.endswith("."):
        host = host[:-1]
    if _B24_IPV4.fullmatch(host):
        if any(int(part) > 255 for part in host.split(".")):
            _fail()
        return host
    labels = host.split(".")
    if len(labels) < 2 or not all(_B24_LABEL.fullmatch(label) for label in labels):
        _fail()
    return host


def _printable_ref(value) -> str:
    if type(value) is not str or not _PRINTABLE_REF.fullmatch(value):
        _fail()
    return value


def _scope_binding(value) -> str:
    if type(value) is not str or not _SCOPE_BINDING.fullmatch(value):
        _fail()
    return value


def _onec_ref(value) -> str:
    if type(value) is not str:
        _fail()
    if _ONEC_UUID_REF.fullmatch(value):
        return value.lower()
    return _opaque(value)


def _integer(value, lower, upper, code):
    if type(value) is not int or not lower <= value <= upper:
        _fail(code)
    return value


def _timestamp(value, code="invalid_dates"):
    return _integer(value, MIN_TIMESTAMP, MAX_TIMESTAMP - 1, code)


def _iso_timestamp(value, code="invalid_dates"):
    if type(value) is not str or not _UTC_TIME.fullmatch(value):
        _fail(code)
    failure = None
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        result = _timestamp(int(parsed.timestamp()), code)
    except BridgeError as error:
        failure = error.code
    except (ValueError, OverflowError, OSError):
        failure = code
    if failure is not None:
        _fail(failure)
    return result


def _resolve_source_and_fields(payload: dict) -> tuple[str, set[str]]:
    if "source" not in payload:
        if "account_id" in payload:
            return "amocrm", _ROOT_FIELDS | {"account_id"}
        if "scope" in payload:
            return "manual", _ROOT_FIELDS | {"scope"}
        _fail()
    source = payload["source"]
    if type(source) is not str or source not in ALLOWED_SOURCES:
        _fail()
    if source == "amocrm":
        return source, _ROOT_FIELDS | {"source", "account_id"}
    if source == "manual":
        return source, _ROOT_FIELDS | {"source", "scope"}
    if source == "bitrix24":
        if "portal" in payload and "scope" not in payload:
            return source, _ROOT_FIELDS | {"source", "portal"}
        if "scope" in payload and "portal" not in payload:
            return source, _ROOT_FIELDS | {"source", "scope"}
        _fail()
    if source == "onec":
        if "ib_pin" in payload and "scope" not in payload:
            return source, _ROOT_FIELDS | {"source", "ib_pin"}
        if "scope" in payload and "ib_pin" not in payload:
            return source, _ROOT_FIELDS | {"source", "scope"}
        _fail()
    if source in _NEW_SCOPE_SOURCES:
        return source, _ROOT_FIELDS | {"source", "scope"}
    _fail()


def _extract_binding(source: str, payload: dict) -> str:
    if source == "amocrm":
        return str(_integer(payload["account_id"], 1, MAX_INTEGER, "spine_invalid"))
    if source == "manual":
        return _opaque(payload["scope"])
    if source == "bitrix24":
        if "portal" in payload:
            portal = payload["portal"]
            _object(portal, {"member_id", "domain"})
            return f"{_opaque(portal['member_id'])}\0{_b24_domain(portal['domain'])}"
        raw_scope = payload["scope"]
        if type(raw_scope) is not str or raw_scope.count("\0") != 1:
            _fail()
        member_id, domain = raw_scope.split("\0", 1)
        return f"{_opaque(member_id)}\0{_b24_domain(domain)}"
    if source == "onec":
        raw_pin = payload["ib_pin"] if "ib_pin" in payload else payload["scope"]
        if type(raw_pin) is not str or not _ONEC_PIN.fullmatch(raw_pin):
            _fail()
        return raw_pin
    return _scope_binding(payload["scope"])


def _validated(payload):
    if type(payload) is not dict:
        _fail()
    source, fields = _resolve_source_and_fields(payload)
    _object(payload, fields)
    if payload["format"] != FORMAT or type(payload["version"]) is not int:
        _fail()
    if payload["version"] != VERSION:
        _fail("spine_version_unsupported")
    if payload["complete"] is not True:
        _fail("incomplete_snapshot")
    binding = _extract_binding(source, payload)
    snapshot_ts = _iso_timestamp(payload["snapshot_at"])
    currency = payload["currency"]
    if type(currency) is not str or currency not in CURRENCIES:
        _fail("unsupported_currency")
    payments, transitions = payload["payments"], payload["transitions"]
    if type(payments) is not list or type(transitions) is not list:
        _fail()
    if len(payments) > MAX_PAYMENTS or len(transitions) > MAX_TRANSITIONS:
        _fail("spine_too_large")

    def ref(value):
        if source == "amocrm":
            return str(_integer(value, 1, MAX_INTEGER, "spine_invalid"))
        if source == "onec":
            return _onec_ref(value)
        if source in _NEW_SCOPE_SOURCES:
            return _printable_ref(value)
        return _opaque(value)

    def stage_ref(value):
        _object(value, _STAGE_FIELDS)
        if source == "bitrix24":
            return _opaque(value["pipeline_id"]), _b24_stage(value["stage_id"])
        if source in _NEW_SCOPE_SOURCES:
            return _printable_ref(value["pipeline_id"]), _printable_ref(value["stage_id"])
        return ref(value["pipeline_id"]), ref(value["stage_id"])

    safe_payments, seen, total = [], set(), 0
    for payment in payments:
        _object(payment, _PAYMENT_FIELDS)
        if type(payment["id"]) is int:
            identifier = str(_integer(payment["id"], 1, MAX_INTEGER, "spine_invalid"))
        elif source in _NEW_SCOPE_SOURCES:
            identifier = _printable_ref(payment["id"])
        else:
            identifier = _opaque(payment["id"])
        if identifier in seen:
            _fail("duplicate_id")
        seen.add(identifier)
        kind, vat = payment["kind"], payment["vat_mode"]
        if kind not in KINDS or vat not in VAT_MODES:
            _fail()
        paid_at = _timestamp(payment["paid_at"])
        if paid_at > snapshot_ts:
            _fail("invalid_dates")
        failure = None
        try:
            minor = _budget_minor(payment["amount"])
        except BridgeError as error:
            failure = error.code
        if failure is not None:
            _fail(failure)
        if minor <= 0:
            _fail("invalid_money")
        total += minor
        if total > MAX_INTEGER:
            _fail("invalid_money")
        safe_payments.append((identifier, ref(payment["deal"]), kind, minor, vat, paid_at))
    chains = {}
    for item in transitions:
        _object(item, _TRANSITION_FIELDS)
        deal = ref(item["deal"])
        seq = _integer(item["seq"], 0, MAX_TRANSITIONS - 1, "invalid_transitions")
        changed_at = _timestamp(item["changed_at"])
        if changed_at > snapshot_ts:
            _fail("invalid_dates")
        to_ref = stage_ref(item["to_stage"])
        from_ref = None if item["from_stage"] is None else stage_ref(item["from_stage"])
        if from_ref == to_ref:
            _fail("invalid_transitions")
        chain = chains.setdefault(deal, {})
        if seq in chain:
            _fail("invalid_transitions")
        chain[seq] = (from_ref, to_ref, changed_at)
    safe_transitions = []
    for deal, chain in chains.items():
        if sorted(chain) != list(range(len(chain))):
            _fail("invalid_transitions")
        previous_to = previous_at = None
        for seq in range(len(chain)):
            from_ref, to_ref, changed_at = chain[seq]
            if seq == 0:
                if from_ref is not None:
                    _fail("invalid_transitions")
            elif from_ref != previous_to or changed_at < previous_at:
                _fail("invalid_transitions")
            previous_to, previous_at = to_ref, changed_at
            safe_transitions.append((deal, seq, from_ref, to_ref, changed_at))
    return {"source": source, "binding": binding, "snapshot_at": payload["snapshot_at"], "currency": currency,
            "payments": safe_payments, "transitions": safe_transitions}


def validate_spine(payload) -> dict:
    """Validate entirely in memory; return no source references."""
    data = _validated(payload)
    return {"format": FORMAT, "version": VERSION, "currency": data["currency"],
            "snapshot_at": data["snapshot_at"], "payment_count": len(data["payments"]),
            "transition_count": len(data["transitions"])}


def _directory(path):
    failure = None
    try:
        info = path.lstat()
    except FileNotFoundError:
        failure = "snapshot_missing"
    except OSError:
        failure = "publication_failed"
    if failure is not None:
        _fail(failure)
    if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077:
        _fail("unsafe_state_path")


def _identity_key(path):
    failure = None
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            key = stream.read(33)
    except FileNotFoundError:
        failure = "invalid_private_state"
    except OSError:
        failure = "publication_failed"
    if failure is not None:
        _fail(failure)
    if not stat.S_ISREG(info.st_mode) or len(key) != 32:
        _fail("invalid_private_state")
    return key


def _read_private_binding(path: Path) -> dict:
    failure = None
    try:
        return read_private_json(path)
    except BridgeError:
        failure = "invalid_private_state"
    _fail(failure)


def _verify_private_binding(private: Path, tenant: str, data: dict, vitrine: dict) -> None:
    source, binding, currency = data["source"], data["binding"], data["currency"]
    if vitrine["source"] != source:
        _fail("binding_mismatch")
    for other_source, names in _SOURCE_MARKERS.items():
        if other_source != source and any(
                (private / name).exists() or (private / name).is_symlink() for name in names):
            _fail("binding_mismatch")
    runtime_file = private / "runtime.json"
    if runtime_file.exists() or runtime_file.is_symlink():
        runtime_doc = _read_private_binding(runtime_file)
        if (set(runtime_doc) != {"schema_version", "tenant", "mode", "interval_seconds"}
                or type(runtime_doc["schema_version"]) is not int or runtime_doc["schema_version"] != 1
                or runtime_doc["mode"] not in RUNTIME_MODES):
            _fail("invalid_private_state")
        if runtime_doc["tenant"] != tenant or runtime_doc["mode"] not in _SOURCE_MODES[source]:
            _fail("binding_mismatch")
    if source == "amocrm":
        worker_file = private / "worker.json"
        if worker_file.exists() or worker_file.is_symlink():
            from .worker import _installed
            failure = None
            try:
                installed = _installed(worker_file)
            except BridgeError:
                failure = "invalid_private_state"
            if failure is not None:
                _fail(failure)
            if (installed["tenant"] != tenant
                    or str(installed["account_id"]) != binding
                    or installed["currency"] != vitrine["currency"]):
                _fail("binding_mismatch")
            if currency != installed["currency"]:
                _fail("currency_mismatch")
    elif source == "manual":
        manual_file = private / "manual.json"
        if manual_file.exists() or manual_file.is_symlink():
            doc = _read_private_binding(manual_file)
            if (set(doc) != {"version", "scope", "currency", "timezone"}
                    or type(doc["version"]) is not int or doc["version"] != 1
                    or type(doc["scope"]) is not str or not _OPAQUE.fullmatch(doc["scope"])
                    or type(doc["currency"]) is not str or doc["currency"] not in CURRENCIES):
                _fail("invalid_private_state")
            if doc["scope"] != binding or doc["currency"] != vitrine["currency"]:
                _fail("binding_mismatch")
            if currency != doc["currency"]:
                _fail("currency_mismatch")
    elif source == "bitrix24":
        b24_file = private / "b24.json"
        if b24_file.exists() or b24_file.is_symlink():
            from .bitrix24 import load_b24_settings
            raw_b24 = _read_private_binding(b24_file)
            failure = None
            try:
                b24_cfg = load_b24_settings(raw_b24, loopback_http=True)
            except BridgeError:
                failure = "invalid_private_state"
            if failure is not None:
                _fail(failure)
            pin = b24_cfg["portal_pin"]
            expected_binding = f"{pin['member_id']}\0{pin['domain']}"
            if expected_binding != binding or b24_cfg["currency"] != vitrine["currency"]:
                _fail("binding_mismatch")
            if currency != b24_cfg["currency"]:
                _fail("currency_mismatch")
    elif source == "onec":
        onec_file = private / "onec.json"
        if onec_file.exists() or onec_file.is_symlink():
            from .onec import load_settings
            raw_onec = _read_private_binding(onec_file)
            failure = None
            try:
                onec_cfg = load_settings(raw_onec, loopback_http=True)
            except BridgeError:
                failure = "invalid_private_state"
            if failure is not None:
                _fail(failure)
            if onec_cfg.ib_pin != binding or onec_cfg.currency != vitrine["currency"]:
                _fail("binding_mismatch")
            if currency != onec_cfg.currency:
                _fail("currency_mismatch")
    elif source in _NEW_SCOPE_SOURCES:
        binding_file = private / f"{source}.json"
        if binding_file.exists() or binding_file.is_symlink():
            raw_cfg = _read_private_binding(binding_file)
            failure = None
            try:
                if source == "getcourse":
                    from .getcourse import load_getcourse_settings as _loader
                elif source == "moysklad":
                    from .moysklad import load_moysklad_settings as _loader
                elif source == "retailcrm":
                    from .retailcrm import load_retailcrm_settings as _loader
                elif source == "yclients":
                    from .yclients import load_yclients_settings as _loader
                else:
                    from .megaplan import load_megaplan_settings as _loader
                cfg = _loader(raw_cfg, loopback_http=True)
            except BridgeError:
                failure = "invalid_private_state"
            if failure is not None:
                _fail(failure)
            if cfg["scope"] != binding or cfg["currency"] != vitrine["currency"]:
                _fail("binding_mismatch")
            if currency != cfg["currency"]:
                _fail("currency_mismatch")


def _verify(connection, schema, objects, columns):
    found = connection.execute(f"SELECT type, name, tbl_name FROM {schema}.sqlite_schema").fetchall()
    if set(found) != set(objects):
        _fail("snapshot_invalid")
    for table, expected in columns.items():
        cursor = connection.execute(f"SELECT * FROM {schema}.{table} LIMIT 0")
        if [item[0] for item in cursor.description] != expected:
            _fail("snapshot_invalid")


def _rows(data, vitrine, key, tenant):
    source, binding = data["source"], data["binding"]
    if vitrine["source"] != source:
        _fail("binding_mismatch")
    if data["currency"] != vitrine["currency"]:
        _fail("currency_mismatch")
    deals, stages = {}, {}

    def sign(kind, *ids):
        return pseudonym_key(key, source, tenant, binding, kind, *ids)

    def deal_key(ref):
        if ref not in deals:
            value = sign("d", ref)
            if value not in vitrine["deals"]:
                _fail("broken_reference")
            deals[ref] = value
        return deals[ref]

    def stage_key(ref):
        if ref not in stages:
            value = sign("s", *ref)
            if value not in vitrine["stages"]:
                _fail("broken_reference")
            stages[ref] = value
        return stages[ref]

    payments = []
    for identifier, deal, kind, minor, vat, paid_at in data["payments"]:
        payments.append((sign("m", identifier), deal_key(deal), kind, minor,
                         data["currency"], vat, paid_at))
    if len({row[0] for row in payments}) != len(payments):
        _fail("duplicate_id")
    transitions = []
    for deal_ref, seq, from_ref, to_ref, changed_at in data["transitions"]:
        deal = deal_key(deal_ref)
        if seq == 0 and changed_at != vitrine["deals"][deal]:
            _fail("invalid_transitions")
        transitions.append((sign("e", deal_ref, str(seq)), deal,
                            None if from_ref is None else stage_key(from_ref), stage_key(to_ref),
                            changed_at, seq))
    return payments, transitions


def _write_sidecar(path, rows, info):
    payments, transitions = rows
    with contextlib.closing(sqlite3.connect(path)) as connection:
        connection.executescript(SPINE_SCHEMA)
        connection.executemany("INSERT INTO payments VALUES (?, ?, ?, ?, ?, ?, ?)", payments)
        connection.executemany("INSERT INTO stage_transitions VALUES (?, ?, ?, ?, ?, ?)", transitions)
        connection.execute("INSERT INTO spine_info VALUES (?, ?, ?, ?, ?)", info)
        connection.commit()
        if connection.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
            _fail("publication_failed")


def ingest_spine(root: Path, tenant: str, payload: dict) -> dict:
    """Publish a complete validated spine beside the existing v1 vitrine.

    A failure leaves the previous extension and the vitrine untouched. Source
    references, the account binding and raw amounts never reach the database.
    """
    _tenant(tenant)
    data = _validated(payload)
    root = Path(root).absolute()
    private = root / "private" / tenant
    temporary = None
    loaded_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    failure = None
    try:
        for directory in (root, root / "private", private, root / "analytics"):
            _directory(directory)
        vitrine_path = analytics_path(root, tenant)
        if vitrine_path.is_symlink() or not vitrine_path.is_file():
            _fail("snapshot_missing")
        lock_handle = os.open(private / ".publish.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(lock_handle, "r+b") as lock:
            if not stat.S_ISREG(os.fstat(lock.fileno()).st_mode):
                _fail("unsafe_state_path")
            os.fchmod(lock.fileno(), 0o600)
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            key = _identity_key(private / "identity.key")
            with contextlib.closing(sqlite3.connect(vitrine_path.as_uri() + "?mode=ro", uri=True, timeout=1)) as connection:
                connection.execute("PRAGMA query_only=ON")
                found = connection.execute("SELECT type, name, tbl_name FROM main.sqlite_schema").fetchall()
                if set(found) & SPINE_OBJECTS:
                    _fail("spine_layout_conflict")
                _verify(connection, "main", V1_OBJECTS, V1_COLUMNS)
                info = connection.execute("SELECT source, currency FROM snapshot_info").fetchall()
                if len(info) != 1:
                    _fail("snapshot_invalid")
                vitrine = {"source": info[0][0], "currency": info[0][1],
                           "deals": dict(connection.execute("SELECT deal_key, created_at FROM deals")),
                           "stages": {row[0] for row in connection.execute("SELECT stage_key FROM stages")}}
            _verify_private_binding(private, tenant, data, vitrine)
            rows = _rows(data, vitrine, key, tenant)
            handle, filename = tempfile.mkstemp(prefix=f".{tenant}.spine.", suffix=".sqlite3",
                                                dir=root / "analytics")
            os.close(handle)
            temporary = Path(filename)
            _write_sidecar(temporary, rows, (SPINE_VERSION, data["snapshot_at"], loaded_at,
                                             len(rows[0]), len(rows[1])))
            with temporary.open("rb") as stream:
                os.fsync(stream.fileno())
            os.replace(temporary, spine_path(root, tenant))
            temporary = None
            try:
                directory_fd = os.open(root / "analytics", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
            except OSError:
                pass
    except BridgeError as error:
        failure = error.code
    except (OSError, sqlite3.Error, ValueError, TypeError, OverflowError, MemoryError):
        failure = "publication_failed"
    finally:
        if temporary is not None:
            for suffix in ("", "-journal", "-wal", "-shm"):
                try:
                    Path(str(temporary) + suffix).unlink(missing_ok=True)
                except OSError:
                    pass
    if failure is not None:
        _fail(failure)
    return {"status": "published", "spine_version": SPINE_VERSION, "source": data["source"],
            "snapshot_at": data["snapshot_at"], "loaded_at": loaded_at, "currency": data["currency"],
            "payment_count": len(data["payments"]), "transition_count": len(data["transitions"])}


_MAIN_TABLES = frozenset(V1_COLUMNS) | frozenset(SPINE_COLUMNS)


def _authorize(action, arg1, arg2, database, trigger):
    if action in {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_RECURSIVE}:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_READ:
        if database == "main" and arg1 in _MAIN_TABLES:
            return sqlite3.SQLITE_OK
        if database == "spine" and arg1 in SPINE_COLUMNS:
            return sqlite3.SQLITE_OK
        if arg1 in {"sqlite_master", "sqlite_schema"} and database in {"main", "spine", None}:
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_FUNCTION and (arg2 or "").lower() in {"count", "sum"}:
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


class _View:
    def __init__(self, connection, prefix):
        self.connection = connection
        self.prefix = prefix

    def snapshot(self):
        row = self.connection.execute("SELECT * FROM snapshot_info").fetchall()
        if len(row) != 1:
            _fail("snapshot_invalid")
        row = dict(zip(V1_COLUMNS["snapshot_info"], row[0]))
        _iso_timestamp(row["snapshot_at"])
        _iso_timestamp(row["loaded_at"])
        if (row["schema_version"] != SCHEMA_VERSION or row["source"] not in ALLOWED_SOURCES
                or row["currency"] not in CURRENCIES or type(row["deal_count"]) is not int or row["deal_count"] < 0):
            _fail("snapshot_invalid")
        return row

    def spine_info(self):
        rows = self.connection.execute(
            f"SELECT spine_version, snapshot_at, loaded_at, payment_count, transition_count FROM {self.prefix}spine_info"
        ).fetchall()
        if len(rows) != 1 or rows[0][0] != SPINE_VERSION:
            _fail("spine_invalid")
        if any(type(value) is not int or value < 0 for value in rows[0][3:]):
            _fail("spine_invalid")
        return {"snapshot_ts": _iso_timestamp(rows[0][1]), "snapshot_at": rows[0][1],
                "loaded_at": rows[0][2], "payment_count": rows[0][3], "transition_count": rows[0][4]}


@contextlib.contextmanager
def _open_view(db_path):
    main = Path(db_path).absolute()
    if main.is_symlink() or not main.is_file():
        _fail("snapshot_missing")
    connection = None
    failure = None
    try:
        connection = sqlite3.connect(main.as_uri() + "?mode=ro", uri=True, timeout=1)
        connection.execute("PRAGMA query_only=ON")
        connection.execute("PRAGMA trusted_schema=OFF")
        if hasattr(connection, "enable_load_extension"):
            connection.enable_load_extension(False)
        for name, value in (("LENGTH", 65_536), ("SQL_LENGTH", 20_000), ("COLUMN", 32), ("EXPR_DEPTH", 64)):
            connection.setlimit(getattr(sqlite3, "SQLITE_LIMIT_" + name), value)
        found = connection.execute("SELECT type, name, tbl_name FROM main.sqlite_schema").fetchall()
        if set(found) & SPINE_OBJECTS:
            _verify(connection, "main", V1_OBJECTS | SPINE_OBJECTS, {**V1_COLUMNS, **SPINE_COLUMNS})
            prefix = ""
        else:
            _verify(connection, "main", V1_OBJECTS, V1_COLUMNS)
            sidecar = main.with_name(main.stem + SPINE_SUFFIX)
            if sidecar.is_symlink() or not sidecar.is_file():
                _fail("spine_missing")
            connection.execute("ATTACH DATABASE ? AS spine", (sidecar.as_uri() + "?mode=ro",))
            _verify(connection, "spine", SPINE_OBJECTS, SPINE_COLUMNS)
            prefix = "spine."
        connection.set_authorizer(_authorize)
        deadline = time.monotonic() + 5.0
        remaining = 20_000_000

        def stop():
            nonlocal remaining
            remaining -= 1000
            return int(remaining <= 0 or time.monotonic() >= deadline)

        connection.set_progress_handler(stop, 1000)
    except BridgeError as error:
        failure = error.code
    except (sqlite3.Error, OSError, ValueError, TypeError, MemoryError, OverflowError):
        failure = "snapshot_unavailable"
    if failure is not None:
        if connection is not None:
            connection.close()
        _fail(failure)
    try:
        yield _View(connection, prefix)
    finally:
        connection.close()


def _listing(keys):
    ordered = sorted(keys)
    return {"count": len(ordered), "deal_keys": ordered[:MAX_LISTED_KEYS], "truncated": len(ordered) > MAX_LISTED_KEYS}


def reconcile_won_vs_paid(db_path, *, start_ts=None, end_ts=None, paid_until_ts=None, vat_mode=None) -> dict:
    """Compare CRM wins with confirmed registry money for one creation cohort.

    The cohort is every deal created in ``[start_ts, end_ts)`` (defaulting to
    the full valid timestamp window when omitted). ``won`` is the current
    vitrine stage outcome; ``paid`` means payments minus refunds of that deal
    are strictly positive. ``paid_until_ts`` cuts payments to
    ``paid_at < paid_until_ts``. The money sum refuses mixed currencies, a
    currency other than the vitrine's, and mixed ``vat_mode`` values: name the
    mode explicitly when the registry carries several.
    """
    start = MIN_TIMESTAMP if start_ts is None else _integer(start_ts, MIN_TIMESTAMP, MAX_TIMESTAMP, "invalid_period")
    end = MAX_TIMESTAMP if end_ts is None else _integer(end_ts, MIN_TIMESTAMP, MAX_TIMESTAMP, "invalid_period")
    if start >= end:
        _fail("invalid_period")
    until = None if paid_until_ts is None else _timestamp(paid_until_ts, "invalid_period")
    if vat_mode is not None and (type(vat_mode) is not str or vat_mode not in VAT_MODES):
        _fail("invalid_filter")
    failure = None
    try:
        with _open_view(db_path) as view:
            snapshot = view.snapshot()
            spine = view.spine_info()
            outcomes = dict(view.connection.execute(
                "SELECT d.deal_key, s.outcome FROM deals d JOIN stages s ON s.stage_key = d.stage_key "
                "WHERE d.created_at >= ? AND d.created_at < ?", (start, end)))
            sql, parameters = f"SELECT deal_key, kind, amount_minor, currency, vat_mode FROM {view.prefix}payments", []
            for clause, value in (("paid_at < ?", until), ("vat_mode = ?", vat_mode)):
                if value is not None:
                    sql += (" WHERE " if not parameters else " AND ") + clause
                    parameters.append(value)
            net, gross, refunded, currencies, modes = {}, 0, 0, set(), set()
            for deal_key, kind, amount, currency, mode in view.connection.execute(sql, parameters):
                if deal_key not in outcomes:
                    continue
                currencies.add(currency)
                modes.add(mode)
                if kind == "payment":
                    gross += amount
                    net[deal_key] = net.get(deal_key, 0) + amount
                else:
                    refunded += amount
                    net[deal_key] = net.get(deal_key, 0) - amount
            if len(currencies) > 1:
                _fail("mixed_currency")
            if currencies and currencies != {snapshot["currency"]}:
                _fail("currency_mismatch")
            if len(modes) > 1:
                _fail("mixed_vat_mode")
            orphans = view.connection.execute(
                f"SELECT COUNT(*) FROM {view.prefix}payments p "
                "WHERE NOT EXISTS (SELECT 1 FROM deals d WHERE d.deal_key = p.deal_key)").fetchone()[0]
            won = {key for key, outcome in outcomes.items() if outcome == "won"}
            paid = {key for key, value in net.items() if value > 0}
            settled = won & paid
            foreign = sorted(paid - won)
            return {
                "spine_version": SPINE_VERSION, "period": {"start_ts": start, "end_ts": end, "paid_until_ts": until},
                "vat_mode": next(iter(modes)) if modes else vat_mode, "currency": snapshot["currency"],
                "snapshot": snapshot, "spine_snapshot_at": spine["snapshot_at"], "spine_snapshot_ts": spine["snapshot_ts"],
                "created": len(outcomes),
                "outcomes": {name: sum(1 for outcome in outcomes.values() if outcome == name)
                             for name in ("open", "won", "lost")},
                "won": len(won), "paid": len(paid), "won_and_paid": len(settled),
                "won_deals_total": len(won), "paid_deals_total": len(paid),
                "won_and_paid_count": len(settled), "won_unpaid_count": len(won - paid),
                "paid_not_won_count": len(foreign),
                "won_unpaid": _listing(won - paid),
                "paid_not_won": {**_listing(foreign),
                                 "open": sum(1 for key in foreign if outcomes[key] == "open"),
                                 "lost": sum(1 for key in foreign if outcomes[key] == "lost")},
                "gross_paid_minor": _safe_number(gross), "refunded_minor": _safe_number(refunded),
                "net_paid_minor": _safe_number(gross - refunded),
                "orphan_payments": orphans, "payment_count": spine["payment_count"],
                "definitions": {
                    "won": "deals of the cohort whose current vitrine stage outcome is won",
                    "paid": "cohort deals with payments minus refunds > 0 in the selected vat_mode",
                    "net_paid_minor": "registry payments minus refunds of cohort deals; not revenue or profit",
                    "paid_until_ts": "only payments with paid_at < paid_until_ts are counted; None means all",
                },
            }
    except BridgeError as error:
        failure = error.code
    except (sqlite3.Error, OSError, ValueError, TypeError, MemoryError, OverflowError):
        failure = "snapshot_unavailable"
    _fail(failure)


def _rank(values, numerator, denominator):
    if not values:
        return None
    return values[(numerator * len(values) + denominator - 1) // denominator - 1]


def _spread(values):
    if not values:
        return None
    ordered = sorted(values)
    histogram = {name: 0 for name, _ in _BUCKETS}
    for value in values:
        for name, edge in _BUCKETS:
            if edge is None or value < edge:
                histogram[name] += 1
                break
    return {"count": len(ordered), "total_sec": _safe_number(sum(ordered)), "min_sec": ordered[0],
            "p25_sec": _rank(ordered, 1, 4), "median_sec": _rank(ordered, 1, 2), "p75_sec": _rank(ordered, 3, 4),
            "p90_sec": _rank(ordered, 9, 10), "max_sec": ordered[-1], "histogram": histogram}


def _open_spread(values):
    if not values:
        return None
    ordered = sorted(values)
    return {"count": len(ordered), "censored": True, "lower_bound": True, "total_sec": _safe_number(sum(ordered)),
            "min_sec": ordered[0], "median_sec": _rank(ordered, 1, 2), "max_sec": ordered[-1]}


def compute_stage_durations(db_path, *, pipeline_id=None) -> dict:
    """Median and spread of the time deals spend on each stage.

    A closed interval lies between two recorded transitions of a deal. The last
    interval of every deal is still open: it is observed only until the spine
    ``snapshot_at`` and reported separately as a censored lower bound, never
    mixed into the closed statistics. ``pipeline_id`` is the published
    ``pipeline_key`` of the vitrine.
    """
    if pipeline_id is not None and (type(pipeline_id) is not str or not _PIPELINE_KEY.fullmatch(pipeline_id)):
        _fail("invalid_filter")
    failure = None
    try:
        with _open_view(db_path) as view:
            snapshot = view.snapshot()
            spine = view.spine_info()
            as_of = spine["snapshot_ts"]
            if pipeline_id is not None and view.connection.execute(
                    "SELECT 1 FROM pipelines WHERE pipeline_key = ?", (pipeline_id,)).fetchone() is None:
                _fail("unknown_pipeline")
            stages = {key: (pipeline, outcome, order) for key, pipeline, outcome, order in view.connection.execute(
                "SELECT stage_key, pipeline_key, outcome, sort_order FROM stages"
                + ("" if pipeline_id is None else " WHERE pipeline_key = ?"), [] if pipeline_id is None else [pipeline_id])}
            deals = dict(view.connection.execute(
                "SELECT deal_key, stage_key FROM deals" + ("" if pipeline_id is None else " WHERE pipeline_key = ?"),
                [] if pipeline_id is None else [pipeline_id]))
            intervals = {key: {"closed": [], "open": []} for key in stages}
            covered = orphans = mismatches = foreign = 0
            rows = view.connection.execute(
                f"SELECT deal_key, seq, from_stage_id, to_stage_id, changed_at FROM {view.prefix}stage_transitions "
                "ORDER BY deal_key, seq")
            for deal_key, group in itertools.groupby(rows, key=lambda row: row[0]):
                chain = list(group)
                if deal_key not in deals:
                    orphans += 1
                    continue
                covered += 1
                if deals[deal_key] != chain[-1][3]:
                    mismatches += 1
                for index, (_, _, _, to_stage, changed_at) in enumerate(chain):
                    if changed_at > as_of:
                        _fail("spine_invalid")
                    end = chain[index + 1][4] if index + 1 < len(chain) else None
                    if to_stage not in stages:
                        foreign += 1
                    elif end is None:
                        intervals[to_stage]["open"].append(as_of - changed_at)
                    else:
                        intervals[to_stage]["closed"].append(end - changed_at)
            return {
                "spine_version": SPINE_VERSION, "as_of_ts": as_of, "spine_snapshot_at": spine["snapshot_at"],
                "snapshot": snapshot,
                "pipeline_id": pipeline_id, "deals_total": len(deals), "deals_with_history": covered,
                "deals_without_history": len(deals) - covered, "orphan_deals": orphans,
                "orphan_stage_intervals": foreign, "stage_mismatches": mismatches,
                "percentile_method": "nearest-rank",
                "stages": [{"stage_key": key, "pipeline_key": pipeline, "outcome": outcome, "sort_order": order,
                            "closed": _spread(intervals[key]["closed"]), "open": _open_spread(intervals[key]["open"])}
                           for key, (pipeline, outcome, order) in sorted(
                               stages.items(), key=lambda item: (item[1][0], item[1][2], item[0]))],
                "definitions": {
                    "closed": "seconds between two recorded transitions of a deal through this stage",
                    "open": "the deal's latest interval, observed only until spine snapshot_at (a lower bound)",
                    "deals_without_history": "vitrine deals of the selection with no recorded transition",
                },
            }
    except BridgeError as error:
        failure = error.code
    except (sqlite3.Error, OSError, ValueError, TypeError, MemoryError, OverflowError):
        failure = "snapshot_unavailable"
    _fail(failure)
