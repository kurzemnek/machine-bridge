"""Validate a complete CRM snapshot and atomically publish allowlisted analytics.

The private identity key is deliberately outside the published database. These
pseudonyms are a technical separation, not a claim of irreversible anonymity.
"""
from __future__ import annotations

import contextlib
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import fcntl
import hashlib
import hmac
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import tempfile
from zoneinfo import available_timezones

from .errors import BridgeError

SCHEMA_VERSION = "1"
ALLOWED_SOURCES = frozenset({
    "amocrm", "manual", "bitrix24", "onec",
    "getcourse", "moysklad", "retailcrm", "yclients", "megaplan",
})
RUNTIME_MODES = frozenset({
    "live", "demo", "manual", "bitrix24", "onec",
    "getcourse", "moysklad", "retailcrm", "yclients", "megaplan",
})
SOURCE_PRIVATE_MARKERS = {
    "amocrm": ("worker.json", "tokens.json", "claim-pending.json"),
    "manual": ("manual.json",),
    "bitrix24": ("b24.json", "b24-auth.json", "b24-tokens.json"),
    "onec": ("onec.json", "onec-auth.json"),
    "getcourse": ("getcourse.json", "getcourse-auth.json", "getcourse-budget.json"),
    "moysklad": ("moysklad.json", "moysklad-auth.json"),
    "retailcrm": ("retailcrm.json", "retailcrm-auth.json"),
    "yclients": ("yclients.json", "yclients-auth.json"),
    "megaplan": ("megaplan.json", "megaplan-auth.json"),
}
_NUL_FRAMED_SOURCES = frozenset({
    "bitrix24", "onec", "getcourse", "moysklad", "retailcrm", "yclients", "megaplan",
})
MAX_LEADS = 100_000


def foreign_private_files(source: str) -> tuple[str, ...]:
    """Return all private marker filenames belonging to sources other than `source`."""
    files: list[str] = []
    for other, names in SOURCE_PRIVATE_MARKERS.items():
        if other != source:
            files.extend(names)
    return tuple(files)
MAX_PIPELINES = 100
MAX_STAGES_PER_PIPELINE = 200
MAX_INTEGER = (1 << 63) - 1
MIN_TIMESTAMP = 946684800  # 2000-01-01 UTC; the pilot accepts dates through 2100.
MAX_TIMESTAMP = 4133980800
_TENANT = re.compile(r"[a-z][a-z0-9_-]{0,47}\Z")
_DECIMAL = re.compile(r"[0-9]+(?:\.[0-9]+)?\Z")
_UTC_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
_TIMEZONES = frozenset(available_timezones())


def _fail(code: str = "invalid_snapshot"):
    raise BridgeError(code)


def _tenant(tenant: str) -> str:
    if type(tenant) is not str or not _TENANT.fullmatch(tenant):
        _fail("invalid_tenant")
    return tenant


def analytics_path(root: Path, tenant: str) -> Path:
    """Return the configured tenant's publication path, without creating state."""
    return Path(root) / "analytics" / f"{_tenant(tenant)}.sqlite3"


def _integer(value, *, lower=1, upper=MAX_INTEGER) -> int:
    if type(value) is not int or not lower <= value <= upper:
        _fail()
    return value


def _timestamp(value) -> int:
    return _integer(value, lower=MIN_TIMESTAMP, upper=MAX_TIMESTAMP - 1)


def _budget_minor(value) -> int:
    """Convert an exact decimal value without rounding or Decimal context loss."""
    if type(value) is int:
        if value < 0 or value > MAX_INTEGER // 100:
            _fail("invalid_money")
        return value * 100
    if type(value) is str:
        if len(value) > 40 or not _DECIMAL.fullmatch(value):
            _fail("invalid_money")
        bad_money = False
        try:
            value = Decimal(value)
        except InvalidOperation:
            bad_money = True
        if bad_money:
            _fail("invalid_money")
    if type(value) is not Decimal or not value.is_finite():
        _fail("invalid_money")
    sign, digits, exponent = value.as_tuple()
    if len(digits) > 40 or exponent > 20 or exponent < -40:
        _fail("invalid_money")
    coefficient = int("".join(str(digit) for digit in digits))
    if sign and coefficient:
        _fail("invalid_money")
    if exponent >= -2:
        result = coefficient * 10 ** (exponent + 2)
    else:
        divisor = 10 ** (-exponent - 2)
        result, remainder = divmod(coefficient, divisor)
        if remainder:
            _fail("invalid_money")
    if result > MAX_INTEGER:
        _fail("invalid_money")
    return result


def _validated(snapshot: dict) -> dict:
    if type(snapshot) is not dict:
        _fail()
    if snapshot.get("complete") is not True:
        _fail("incomplete_snapshot")
    if snapshot.get("source") != "amocrm":
        _fail()
    fetched_at = snapshot.get("fetched_at")
    if type(fetched_at) is not str or not _UTC_TIME.fullmatch(fetched_at):
        _fail()
    fetched = None
    bad_date = False
    try:
        fetched = datetime.strptime(fetched_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        bad_date = True
    if bad_date or fetched is None:
        _fail()
    _timestamp(int(fetched.timestamp()))
    account = snapshot.get("account")
    if type(account) is not dict:
        _fail()
    account_id = _integer(account.get("id"))
    currency, source_timezone = account.get("currency"), account.get("timezone")
    if type(currency) is not str or currency not in {"RUB", "USD", "EUR"}:
        _fail("unsupported_currency")
    if type(source_timezone) is not str or source_timezone not in _TIMEZONES:
        _fail("invalid_timezone")
    pipelines, leads = snapshot.get("pipelines"), snapshot.get("leads")
    if type(pipelines) is not list or len(pipelines) > MAX_PIPELINES:
        _fail()
    if type(leads) is not list or len(leads) > MAX_LEADS:
        _fail("snapshot_too_large")
    safe_pipelines, safe_stages, safe_deals = [], [], []
    seen_pipelines, seen_stages, seen_deals = set(), set(), set()
    for pipeline in pipelines:
        if type(pipeline) is not dict:
            _fail()
        pipeline_id = _integer(pipeline.get("id"))
        if pipeline_id in seen_pipelines:
            _fail("duplicate_id")
        seen_pipelines.add(pipeline_id)
        embedded = pipeline.get("_embedded")
        if type(embedded) is not dict:
            _fail()
        stages = embedded.get("statuses")
        if type(stages) is not list or not 1 <= len(stages) <= MAX_STAGES_PER_PIPELINE:
            _fail()
        safe_pipelines.append(pipeline_id)
        for stage in stages:
            if type(stage) is not dict:
                _fail()
            stage_id = _integer(stage.get("id"))
            if (pipeline_id, stage_id) in seen_stages:
                _fail("duplicate_id")
            seen_stages.add((pipeline_id, stage_id))
            sort_order = _integer(stage.get("sort"), lower=0, upper=1_000_000_000)
            outcome = "won" if stage_id == 142 else "lost" if stage_id == 143 else "open"
            safe_stages.append((pipeline_id, stage_id, sort_order, outcome))
    total_minor = 0
    for deal in leads:
        if type(deal) is not dict:
            _fail()
        deal_id = _integer(deal.get("id"))
        if deal_id in seen_deals:
            _fail("duplicate_id")
        seen_deals.add(deal_id)
        pipeline_id, stage_id = _integer(deal.get("pipeline_id")), _integer(deal.get("status_id"))
        if pipeline_id not in seen_pipelines or (pipeline_id, stage_id) not in seen_stages:
            _fail("broken_reference")
        created, updated = _timestamp(deal.get("created_at")), _timestamp(deal.get("updated_at"))
        closed = deal.get("closed_at")
        if closed is not None:
            closed = _timestamp(closed)
        if updated < created or (closed is not None and not created <= closed <= updated):
            _fail("invalid_dates")
        minor = _budget_minor(deal.get("price"))
        total_minor += minor
        if total_minor > MAX_INTEGER:
            _fail("invalid_money")
        safe_deals.append((deal_id, pipeline_id, stage_id, created, updated, closed, minor))
    return {"account_id": account_id, "currency": currency, "source_timezone": source_timezone,
            "snapshot_at": fetched_at, "pipelines": safe_pipelines,
            "stages": safe_stages, "deals": safe_deals}


def _private_dir(path: Path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or not path.is_dir():
        _fail("unsafe_state_path")
    path.chmod(0o700)


def private_directory(root: Path, tenant: str) -> Path:
    """Prepare private tenant state without permitting symlinked directories."""
    _tenant(tenant)
    root = Path(root)
    try:
        _private_dir(root)
        _private_dir(root / "private")
        private = root / "private" / tenant
        _private_dir(private)
        return private
    except BridgeError:
        raise
    except OSError:
        raise BridgeError("private_state_failed") from None


def _open_private(path: Path, flags: int) -> int:
    fd = os.open(path, flags | getattr(os, "O_NOFOLLOW", 0), 0o600)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        _fail("unsafe_state_path")
    os.fchmod(fd, 0o600)
    return fd


def _identity_key(path: Path) -> bytes:
    exists = False
    try:
        fd = _open_private(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    except FileExistsError:
        exists = True
    if exists:
        fd = _open_private(path, os.O_RDONLY)
        with os.fdopen(fd, "rb") as stream:
            key = stream.read(33)
        if len(key) != 32:
            _fail("invalid_private_state")
        return key
    key = secrets.token_bytes(32)
    with os.fdopen(fd, "wb") as stream:
        stream.write(key)
        stream.flush()
        os.fsync(stream.fileno())
    return key


_SCHEMA = """
PRAGMA foreign_keys=ON;
PRAGMA journal_mode=MEMORY;
PRAGMA temp_store=MEMORY;
PRAGMA synchronous=FULL;
CREATE TABLE pipelines (
 pipeline_key TEXT PRIMARY KEY, pipeline_label TEXT NOT NULL
);
CREATE TABLE stages (
 stage_key TEXT PRIMARY KEY, pipeline_key TEXT NOT NULL REFERENCES pipelines,
 stage_label TEXT NOT NULL, sort_order INTEGER NOT NULL,
 outcome TEXT NOT NULL CHECK(outcome IN ('open','won','lost')),
 UNIQUE(stage_key, pipeline_key)
);
CREATE TABLE deals (
 deal_key TEXT PRIMARY KEY, pipeline_key TEXT NOT NULL REFERENCES pipelines,
 stage_key TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
 closed_at INTEGER, budget_minor INTEGER NOT NULL CHECK(budget_minor >= 0),
 currency TEXT NOT NULL CHECK(currency IN ('RUB','USD','EUR')),
 FOREIGN KEY(stage_key, pipeline_key) REFERENCES stages(stage_key, pipeline_key)
);
CREATE INDEX deals_created_idx ON deals(created_at);
CREATE INDEX deals_stage_idx ON deals(stage_key);
CREATE TABLE snapshot_info (
 schema_version TEXT NOT NULL, source TEXT NOT NULL, snapshot_at TEXT NOT NULL,
 loaded_at TEXT NOT NULL, source_timezone TEXT NOT NULL, currency TEXT NOT NULL,
 deal_count INTEGER NOT NULL
);
"""


def pseudonym_key(key: bytes, source: str, tenant: str, binding: str | int, kind: str, *ids) -> str:
    """Compute a tenant-scoped, source-separated HMAC pseudonym key.

    Existing amocrm and manual encodings stay byte-for-byte compatible with v0.1..v0.6.
    All v0.7+ native sources use NUL framing so identifiers containing ':' (such as
    'C1:NEW' or 'Program_4:State_12') can never collide across argument boundaries.
    """
    if source == "amocrm":
        message = ":".join(("machine-bridge-v1", tenant, str(binding), kind,
                            *(str(item) for item in ids)))
    elif source == "manual":
        message = ":".join(("machine-bridge-manual-v1", tenant, str(binding), kind,
                            *(str(item) for item in ids)))
    elif source in _NUL_FRAMED_SOURCES:
        message = "\0".join((f"machine-bridge-{source}-v1", tenant, str(binding), kind,
                             *(str(item) for item in ids)))
    else:
        _fail("invalid_snapshot")
    return kind + "_" + hmac.new(key, message.encode("ascii"), hashlib.sha256).hexdigest()


def _source_binding(data: dict) -> tuple[str, str | int]:
    source = data.get("source", "amocrm")
    if source not in ALLOWED_SOURCES:
        _fail("invalid_snapshot")
    if source == "amocrm":
        return source, data["account_id"]
    return source, data["scope"]


def _write_database(path: Path, data: dict, key: bytes, tenant: str):
    source, binding = _source_binding(data)

    def pseudonym(kind: str, *ids) -> str:
        return pseudonym_key(key, source, tenant, binding, kind, *ids)

    with contextlib.closing(sqlite3.connect(path)) as connection:
        connection.executescript(_SCHEMA)
        connection.executemany("INSERT INTO pipelines VALUES (?, ?)", (
            (pseudonym("p", pid), "Pipeline " + pseudonym("p", pid)[2:14])
            for pid in data["pipelines"]))
        connection.executemany("INSERT INTO stages VALUES (?, ?, ?, ?, ?)", (
            (pseudonym("s", pid, sid), pseudonym("p", pid),
             "Stage " + pseudonym("s", pid, sid)[2:14], order, outcome)
            for pid, sid, order, outcome in data["stages"]))
        connection.executemany("INSERT INTO deals VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (
            (pseudonym("d", did), pseudonym("p", pid), pseudonym("s", pid, sid),
             created, updated, closed, minor, data["currency"])
            for did, pid, sid, created, updated, closed, minor in data["deals"]))
        loaded_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        connection.execute("INSERT INTO snapshot_info VALUES (?, ?, ?, ?, ?, ?, ?)",
                           (SCHEMA_VERSION, data.get("source", "amocrm"), data["snapshot_at"], loaded_at,
                            data["source_timezone"], data["currency"], len(data["deals"])))
        connection.commit()
        if connection.execute("PRAGMA foreign_key_check").fetchone():
            _fail("publication_failed")


def _check_source_isolation(
    root: Path,
    tenant: str,
    *,
    forbidden_modes: tuple[str, ...],
    forbidden_files: tuple[str, ...],
) -> None:
    """Prevent direct publication from overwriting a tenant bound to another source."""
    from .private_files import read_private_json
    root = Path(root)
    private = root / "private" / tenant
    if private.exists() or private.is_symlink():
        if private.is_symlink() or not private.is_dir():
            _fail("unsafe_state_path")
        if any((private / name).exists() or (private / name).is_symlink()
               for name in forbidden_files):
            _fail("tenant_in_use")
        runtime_file = private / "runtime.json"
        if runtime_file.exists() or runtime_file.is_symlink():
            cfg = read_private_json(runtime_file)
            if cfg.get("mode") in forbidden_modes:
                _fail("tenant_in_use")
    existing_db = analytics_path(root, tenant)
    if existing_db.is_symlink():
        _fail("unsafe_state_path")
    if existing_db.is_file():
        row = None
        try:
            with contextlib.closing(sqlite3.connect(existing_db.absolute().as_uri() + "?mode=ro", uri=True, timeout=1)) as con:
                con.execute("PRAGMA query_only=ON")
                row = con.execute("SELECT source FROM snapshot_info LIMIT 1").fetchone()
        except sqlite3.Error:
            row = None
        if row is not None and row[0] in _NUL_FRAMED_SOURCES:
            _fail("tenant_in_use")


def ingest_snapshot(root: Path, tenant: str, snapshot: dict) -> dict:
    """Publish a complete validated snapshot. Failures leave the last DB intact.

    All source strings outside the explicit technical enums/date fields are
    discarded before any disk writes. No raw payload cache is created.
    """
    _tenant(tenant)
    data = _validated(snapshot)
    _check_source_isolation(
        root, tenant,
        forbidden_modes=tuple(_NUL_FRAMED_SOURCES),
        forbidden_files=foreign_private_files("amocrm"),
    )
    return _publish_validated(root, tenant, data)


def _publish_validated(root: Path, tenant: str, data: dict) -> dict:
    """Internal common publication path; callers must fully validate data first."""
    _tenant(tenant)
    root = Path(root)
    temporary = None
    failure = None
    try:
        private = private_directory(root, tenant)
        _private_dir(root / "analytics")
        lock_fd = _open_private(private / ".publish.lock", os.O_RDWR | os.O_CREAT)
        with os.fdopen(lock_fd, "rb") as lock:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            key = _identity_key(private / "identity.key")
            destination = analytics_path(root, tenant)
            if destination.is_symlink():
                _fail("unsafe_state_path")
            fd, filename = tempfile.mkstemp(prefix=f".{tenant}.", suffix=".sqlite3", dir=root / "analytics")
            os.close(fd)
            temporary = Path(filename)
            _write_database(temporary, data, key, tenant)
            with temporary.open("rb") as stream:
                os.fsync(stream.fileno())
            os.replace(temporary, destination)
            temporary = None
            # Rename is the commit point. Directory fsync improves crash
            # durability; an unsupported fsync must not report a false rollback.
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
    except (OSError, sqlite3.Error):
        failure = "publication_failed"
    finally:
        if temporary is not None:
            for suffix in ("", "-journal", "-wal", "-shm"):
                try:
                    Path(str(temporary) + suffix).unlink(missing_ok=True)
                except OSError:
                    pass
    if failure is not None:
        raise BridgeError(failure)
    return {"status": "published", "schema_version": SCHEMA_VERSION, "source": data.get("source", "amocrm"),
            "snapshot_at": data["snapshot_at"], "currency": data["currency"],
            "deal_count": len(data["deals"]), "pipeline_count": len(data["pipelines"]),
            "stage_count": len(data["stages"])}
