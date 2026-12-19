"""Read-only diagnostics of one Machine Bridge installation.

``run_doctor`` inspects a state root (``private/<tenant>``, the published
``analytics/<tenant>.sqlite3`` and its optional ``.spine.sqlite3`` extension)
and, when present, the ``hosted.sqlite3`` grant store. Every database is read
through a bounded ``O_NOFOLLOW`` descriptor into an in-memory ``query_only``
SQLite connection: nothing is written, chmodded, locked or repaired.
The report carries fixed codes, counts, modes and tenant names only. File
contents, keys, tokens, database values and arbitrary names never enter it.

``ok`` is false when at least one check failed. Expired grants, stale manual,
demo or 1C file-export snapshots and leftovers are warnings; stale live,
Bitrix24 or OData 1C snapshots fail.
"""
from __future__ import annotations

import contextlib
from datetime import datetime, timezone
import errno
import hashlib
import math
import os
from pathlib import Path
import re
import sqlite3
import stat
import time

from .core import ALLOWED_SOURCES, RUNTIME_MODES, SOURCE_PRIVATE_MARKERS, _TENANT, _UTC_TIME, foreign_private_files
from .errors import BridgeError
from .hosted import _status
from .money_spine import SPINE_COLUMNS, SPINE_OBJECTS, SPINE_SUFFIX, SPINE_VERSION, V1_COLUMNS, V1_OBJECTS
from .private_files import read_private_json
from .runtime import _ERRORS, _PHASES, runtime_status

OK, WARNING, FAIL, SKIPPED = "ok", "warning", "fail", "skipped"
MAX_DATABASE_BYTES = 128 * 1024 * 1024
_ALLOWED_MODES = RUNTIME_MODES
_DATABASE_NAME = re.compile(r"([a-z][a-z0-9_-]{0,47})\.sqlite3\Z")
_SIDECARS = ("-journal", "-wal", "-shm")
_PRIVATE_FILES = frozenset({
    "identity.key", "tokens.json", "tokens.json.lock", "worker.json", "claim-pending.json",
    "pairing-attempt.json", "invitation.json", "runtime.json", "runtime-status.json", "manual.json",
    "setup-link.json", ".publish.lock", ".runtime.lock", ".worker-service.lock",
    "b24.json", "b24-auth.json", "b24-auth.json.lock", "b24-tokens.json", "b24-tokens.json.lock",
    "onec.json", "onec-auth.json",
    "getcourse.json", "getcourse-auth.json", "getcourse-budget.json", ".getcourse-export.lock",
    "moysklad.json", "moysklad-auth.json",
    "retailcrm.json", "retailcrm-auth.json",
    "yclients.json", "yclients-auth.json",
    "megaplan.json", "megaplan-auth.json",
})
_PII_WORDS = frozenset({
    "name", "phone", "email", "mail", "url", "token", "secret", "password", "contact", "address", "inn",
    "passport", "note", "notes", "comment", "text", "custom", "client", "user", "manager", "owner",
    "company", "account", "field", "fields", "proof", "code",
})
_PII_PARTS = ("phone", "email", "token", "secret", "password", "contact", "passport", "name")
_SECRET_WORDS = frozenset({"access", "refresh", "secret", "password", "proof", "client", "private", "key"})
_SECRET_PARTS = ("secret", "password", "access_token", "refresh_token", "client_secret")
_HOSTED_TABLE = "hosted_grants"
_HOSTED_REQUIRED = ("grant_id", "token_hash", "token_prefix", "tenant", "created_at", "expires_at", "revoked_at",
                    "connected_at")
_HOSTED_KNOWN = frozenset({
    "grant_id", "token_hash", "token_prefix", "tenant", "account_id", "subdomain", "currency", "created_at",
    "expires_at", "revoked_at", "connected_at", "last_used_at", "query_count", "max_queries_per_minute", "label",
})
_RAW_TOKEN = re.compile(r"mbh_[A-Za-z0-9_-]{43}\Z")
_RAW_JWT = re.compile(rb"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_TOKEN_HASH = re.compile(r"[0-9a-f]{64}\Z")
_TOKEN_PREFIX = re.compile(r"mbh_[A-Za-z0-9_-]{6}\Z")
_KEYS = {kind: re.compile(kind + r"_[0-9a-f]{64}\Z") for kind in ("p", "s", "d", "m", "e")}
_ABSENT = object()
_KNOWN_PHASES = _PHASES | {"unconfigured"}
_CONFIG_KEYS = {"schema_version", "tenant", "mode", "interval_seconds"}
_STATUS_KEYS = {"schema_version", "phase", "last_attempt", "last_success", "next_attempt", "last_error"}


def _hash_label(value) -> str:
    return "sha256:" + hashlib.sha256(os.fsencode(value)).hexdigest()[:12]


def _tenant_label(value) -> str:
    if type(value) is str and _TENANT.fullmatch(value):
        return value
    return _hash_label(value)


def _entry_label(value) -> str:
    if type(value) is str and value in _PRIVATE_FILES:
        return value
    return _hash_label(value)


def _mode(info):
    return format(stat.S_IMODE(info.st_mode), "04o")


def _moment(value):
    if type(value) is not str or not _UTC_TIME.fullmatch(value):
        return None
    try:
        return int(datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
    except (ValueError, OverflowError, OSError):
        return None


def _key_ok(value, kind):
    return type(value) is str and _KEYS[kind].fullmatch(value) is not None


def _marker(column, words, parts):
    lowered = str(column).lower()
    for word in sorted(set(re.findall(r"[a-z0-9]+", lowered)) & words):
        return word
    return next((part for part in parts if part in lowered), None)


def _pii(database):
    for table, columns in sorted(database.columns.items()):
        for item in (table, *columns):
            marker = _marker(item, _PII_WORDS, _PII_PARTS)
            if marker:
                return marker
    return None


class _Report:
    def __init__(self):
        self.checks = []
        self.facts = {"tenants": 0, "snapshots": 0, "stale": 0, "spines": 0, "hosted": None}

    def add(self, name, status, code, **details):
        self.checks.append({"name": name, "status": status, "code": code, **details})

    def finish(self, name, problems, ok_code, facts):
        """Emit every problem, or a single healthy entry when there is none."""
        if problems:
            for severity, code, details in problems:
                self.add(name, severity, code, **details)
            return False
        self.add(name, OK, ok_code, **facts)
        return True


def _read_database_bytes(path: Path, prefix: str = "database") -> bytearray:
    descriptor = None
    failure = None
    raw = None
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            failure = prefix + "_not_regular"
        elif info.st_size <= 0:
            failure = "database_corrupt"
        elif info.st_size > MAX_DATABASE_BYTES:
            failure = "database_too_large"
        else:
            raw = bytearray(info.st_size)
            offset = 0
            while offset < info.st_size:
                block = os.pread(descriptor, min(1024 * 1024, info.st_size - offset), offset)
                if not block:
                    failure = "database_corrupt"
                    break
                raw[offset:offset + len(block)] = block
                offset += len(block)
            if failure is None:
                after = os.fstat(descriptor)
                if after.st_size != info.st_size or after.st_mtime_ns != info.st_mtime_ns:
                    failure = prefix + "_unreadable"
    except OSError as error:
        failure = prefix + "_symlink" if error.errno == errno.ELOOP else prefix + "_unreadable"
    finally:
        if descriptor is not None:
            os.close(descriptor)
    if failure is not None:
        raise BridgeError(failure)
    return raw


class _Database:
    """A pinned in-memory read-only image of one SQLite file; never writes or locks."""

    def __init__(self, source, *, prefix: str = "database"):
        raw = _read_database_bytes(Path(source), prefix=prefix) if isinstance(source, (str, os.PathLike)) else source
        if len(raw) < 16 or bytes(raw[:16]) != b"SQLite format 3\x00":
            raise BridgeError("database_corrupt")
        self.connection = sqlite3.connect(":memory:", timeout=1)
        failure = None
        try:
            self.connection.execute("PRAGMA trusted_schema=OFF")
            self.connection.execute("PRAGMA query_only=ON")
            self.connection.execute("PRAGMA temp_store=MEMORY")
            self.connection.execute("PRAGMA cache_size=-8192")
            if hasattr(self.connection, "enable_load_extension"):
                self.connection.enable_load_extension(False)
            self.connection.deserialize(raw)
            self.connection.execute("PRAGMA trusted_schema=OFF")
            self.connection.execute("PRAGMA query_only=ON")
            self.connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 65_536)
            deadline, remaining = time.monotonic() + 10.0, [30_000_000]

            def stop():
                remaining[0] -= 1000
                return int(remaining[0] <= 0 or time.monotonic() >= deadline)

            self.connection.set_progress_handler(stop, 1000)
            if self.connection.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                failure = "database_corrupt"
            else:
                self.objects = set(self.connection.execute("SELECT type, name, tbl_name FROM sqlite_schema").fetchall())
                self.columns = {}
                for kind, name, _ in sorted(self.objects):
                    if kind in ("table", "view"):
                        quoted = '"' + name.replace('"', '""') + '"'
                        self.columns[name] = [row[1] for row in self.connection.execute(f"PRAGMA table_info({quoted})")]
        except sqlite3.OperationalError as error:
            failure = "database_check_timeout" if "interrupted" in str(error).lower() else "database_corrupt"
        except (sqlite3.Error, ValueError, TypeError, OverflowError, MemoryError):
            failure = "database_corrupt"
        except BaseException:
            self.close()
            raise
        if failure is not None:
            self.close()
            raise BridgeError(failure)

    def close(self):
        self.connection.close()

    def rows(self, sql):
        return self.connection.execute(sql).fetchall()

    def tables(self):
        return {name for kind, name, _ in self.objects if kind == "table"}


def _file_problems(path, prefix, modes):
    try:
        info = path.lstat()
    except OSError:
        return [(FAIL, prefix + "_unreadable", {})], True
    if stat.S_ISLNK(info.st_mode):
        return [(FAIL, prefix + "_symlink", {})], True
    if not stat.S_ISREG(info.st_mode):
        return [(FAIL, prefix + "_not_regular", {})], True
    problems = []
    if stat.S_IMODE(info.st_mode) not in modes:
        problems.append((FAIL, prefix + "_permissions", {"mode": _mode(info)}))
    if info.st_nlink != 1:
        problems.append((FAIL, prefix + "_hardlink", {}))
    return problems, False


def _sidecar_problems(path):
    found = []
    for suffix in _SIDECARS:
        sidecar = Path(str(path) + suffix)
        if sidecar.exists() or sidecar.is_symlink():
            found.append((WARNING, "database_sidecar", {"sidecar": suffix.lstrip("-")}))
    return found


def _directory(report, name, path, missing):
    try:
        info = path.lstat()
    except FileNotFoundError:
        report.add(name, FAIL, missing)
        return False
    if stat.S_ISLNK(info.st_mode):
        report.add(name, FAIL, name + "_symlink")
        return False
    if not stat.S_ISDIR(info.st_mode):
        report.add(name, FAIL, name + "_not_directory")
        return False
    if info.st_mode & 0o077:
        report.add(name, FAIL, name + "_permissions", mode=_mode(info))
    else:
        report.add(name, OK, name + "_ok", mode=_mode(info))
    return True


def _fallback_adapter_runtime(root: Path, tenant: str) -> dict | None:
    """Read-only inspection for bitrix24/onec runtime.json files."""
    private = root / "private" / tenant
    config_path = private / "runtime.json"
    if not config_path.is_file() or config_path.is_symlink():
        return None
    try:
        config = read_private_json(config_path)
    except Exception:
        return None
    if (type(config) is not dict or set(config) != _CONFIG_KEYS
            or type(config["schema_version"]) is not int or config["schema_version"] != 1
            or config["tenant"] != tenant
            or config["mode"] not in (RUNTIME_MODES - {"live", "demo", "manual"})
            or type(config["interval_seconds"]) is not int
            or not 60 <= config["interval_seconds"] <= 86400):
        return None
    mode = config["mode"]
    forbidden = foreign_private_files(mode)
    if any((private / item).exists() or (private / item).is_symlink() for item in forbidden):
        return {"mode": mode, "phase": "error", "error": "configuration_invalid", "attempted": True}

    status_path = private / "runtime-status.json"
    saved = {"schema_version": 1, "phase": "waiting_authorization", "last_attempt": None,
             "last_success": None, "next_attempt": None, "last_error": None}
    if status_path.exists() or status_path.is_symlink():
        try:
            loaded = read_private_json(status_path)
            if (type(loaded) is not dict or set(loaded) != _STATUS_KEYS
                    or type(loaded["schema_version"]) is not int or loaded["schema_version"] != 1
                    or loaded["phase"] not in _PHASES
                    or (loaded["last_error"] is not None and loaded["last_error"] not in _ERRORS)
                    or any(loaded[k] is not None and _moment(loaded[k]) is None
                           for k in ("last_attempt", "last_success", "next_attempt"))):
                return {"mode": mode, "phase": "error", "error": "configuration_invalid", "attempted": True}
            saved = loaded
        except Exception:
            return {"mode": mode, "phase": "error", "error": "configuration_invalid", "attempted": True}

    if mode == "onec":
        bound = (private / "onec.json").is_file() and (private / "onec-auth.json").is_file()
    elif mode == "bitrix24":
        bound = (private / "b24.json").is_file() and (private / "b24-auth.json").is_file()
    else:
        bound = (private / f"{mode}.json").is_file() and (private / f"{mode}-auth.json").is_file()

    phase = saved["phase"]
    error = saved["last_error"]
    if not bound and phase != "error":
        phase = "waiting_authorization"
    elif bound and phase == "waiting_authorization" and (root / "analytics" / f"{tenant}.sqlite3").is_file():
        phase = "ready"
    return {
        "mode": mode,
        "phase": phase,
        "error": error if error in _ERRORS else None,
        "attempted": saved["last_attempt"] is not None or saved["last_success"] is not None,
    }


def _runtime(root, tenant):
    try:
        value = runtime_status(root, tenant)
    except Exception:
        return None
    mode = value.get("mode")
    if mode is not None and mode not in _ALLOWED_MODES:
        return {"mode": None, "phase": "error", "error": "configuration_invalid", "attempted": True}
    if mode is None and value.get("phase") == "error" and value.get("last_error") == "configuration_invalid":
        fallback = _fallback_adapter_runtime(root, tenant)
        if fallback is not None:
            return fallback
    phase, error = value.get("phase"), value.get("last_error")
    return {"mode": mode, "phase": phase if phase in _KNOWN_PHASES else "unknown",
            "error": error if error in _ERRORS else None,
            "attempted": value.get("last_attempt") is not None or value.get("last_success") is not None}


def _is_file_export_tenant(root: Path, tenant: str, mode: str) -> bool:
    if mode not in {"onec", "getcourse"}:
        return False
    auth_path = root / "private" / tenant / f"{mode}-auth.json"
    try:
        doc = read_private_json(auth_path)
    except Exception:
        return False
    auth = doc.get("auth") if type(doc) is dict else None
    return type(auth) is dict and auth.get("type") == "file_export"


def _stale_severity(root: Path, tenant: str, runtime: dict | None) -> str:
    mode = None if runtime is None else runtime.get("mode")
    if mode in {"demo", "manual", None}:
        return WARNING
    if _is_file_export_tenant(root, tenant, mode):
        return WARNING
    return FAIL


def _tenant_state(report, root, tenant, secure):
    """Report one tenant's private directory; ``secure`` means its parents are closed."""
    directory, name = root / "private" / tenant, "tenant:" + _tenant_label(tenant)
    try:
        state = directory.lstat()
    except FileNotFoundError:
        report.add(name, FAIL, "tenant_private_missing")
        return None
    if stat.S_ISLNK(state.st_mode):
        report.add(name, FAIL, "private_symlink")
        return None
    if not stat.S_ISDIR(state.st_mode):
        report.add(name, FAIL, "private_not_directory")
        return None
    problems = [(FAIL, "private_permissions", {"mode": _mode(state)})] if state.st_mode & 0o077 else []
    for entry in sorted(os.listdir(directory)):
        path, label = directory / entry, _entry_label(entry)
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            problems.append((FAIL, "private_symlink", {"entry": label}))
        elif not stat.S_ISREG(info.st_mode):
            problems.append((FAIL, "private_unexpected_entry", {"entry": label}))
        else:
            if info.st_mode & 0o077:
                problems.append((FAIL, "private_permissions", {"entry": label, "mode": _mode(info)}))
            if info.st_nlink != 1:
                problems.append((FAIL, "private_hardlink", {"entry": label}))
            if entry not in _PRIVATE_FILES:
                problems.append((WARNING, "private_unexpected_file", {"entry": label}))
    key = directory / "identity.key"
    try:
        valid = not key.is_symlink() and key.is_file() and key.stat().st_size == 32
    except OSError:
        valid = False
    if key.exists() and not key.is_symlink() and not valid:
        problems.append((FAIL, "identity_invalid", {}))
    runtime = _runtime(root, tenant) if secure and not state.st_mode & 0o077 else None
    facts = {"mode": None, "phase": None}
    if runtime is not None:
        facts = {"mode": runtime["mode"], "phase": runtime["phase"]}
        if runtime["phase"] == "error":
            problems.append((FAIL, "runtime_error", {"last_error": runtime["error"] or "unknown"}))
        elif runtime["phase"] == "waiting_authorization":
            problems.append((WARNING, "authorization_required", {}))
    report.finish(name, problems, "tenant_ok", facts)
    return runtime


def _snapshot_state(report, root, tenant, path, now, max_stale, runtime):
    name, problems = "snapshot:" + _tenant_label(tenant), []
    files, blocked = _file_problems(path, "analytics", {0o600})
    problems += files + _sidecar_problems(path)
    if blocked:
        report.finish(name, problems, "snapshot_ok", {})
        return _ABSENT
    try:
        raw = _read_database_bytes(path, prefix="analytics")
        if _RAW_JWT.search(raw):
            problems.append((FAIL, "analytics_raw_secret", {}))
        database = _Database(raw, prefix="analytics")
        del raw
    except (BridgeError, OSError) as error:
        problems.append((FAIL, getattr(error, "code", "database_unreadable"), {}))
        report.finish(name, problems, "snapshot_ok", {})
        return None
    facts, keys = {"mode": None, "phase": None}, None
    with contextlib.closing(database):
        if database.objects != V1_OBJECTS | (SPINE_OBJECTS if database.tables() & set(SPINE_COLUMNS) else set()):
            problems.append((FAIL, "schema_unexpected_object", {}))
        schema_ok = True
        for table, columns in V1_COLUMNS.items():
            if database.columns.get(table) != columns:
                problems.append((FAIL, "schema_mismatch", {"table": table}))
                schema_ok = False
        marker = _pii(database)
        if marker:
            problems.append((FAIL, "forbidden_column", {"marker": marker}))
        pseudonyms_ok = True
        try:
            rows = database.rows("SELECT * FROM snapshot_info")
            keys = {row[0] for row in database.rows("SELECT deal_key FROM deals")}
            if schema_ok:
                for pkey, plabel in database.rows("SELECT pipeline_key, pipeline_label FROM pipelines"):
                    if not (_key_ok(pkey, "p") and plabel == "Pipeline " + pkey[2:14]):
                        pseudonyms_ok = False
                        break
                if pseudonyms_ok:
                    for skey, pkey, slabel in database.rows(
                            "SELECT stage_key, pipeline_key, stage_label FROM stages"):
                        if not (_key_ok(skey, "s") and _key_ok(pkey, "p") and slabel == "Stage " + skey[2:14]):
                            pseudonyms_ok = False
                            break
                if pseudonyms_ok and any(not _key_ok(dkey, "d") for dkey in keys):
                    pseudonyms_ok = False
        except sqlite3.Error:
            rows, keys = [], None
        if len(rows) != 1:
            problems.append((FAIL, "snapshot_invalid", {}))
        else:
            info = dict(zip(V1_COLUMNS["snapshot_info"], rows[0]))
            moment = _moment(info["snapshot_at"])
            if (not pseudonyms_ok or info["schema_version"] != "1" or info["source"] not in ALLOWED_SOURCES
                    or info["currency"] not in ("RUB", "USD", "EUR") or _moment(info["loaded_at"]) is None
                    or moment is None or keys is None or info["deal_count"] != len(keys)):
                problems.append((FAIL, "snapshot_inconsistent", {}))
            elif moment > now:
                problems.append((WARNING, "snapshot_in_future", {"age_sec": now - moment}))
            elif now - moment > max_stale:
                problems.append((_stale_severity(root, tenant, runtime), "snapshot_stale",
                                 {"age_sec": now - moment}))
            facts.update(age_sec=None if moment is None else now - moment, deal_count=info["deal_count"])
    if runtime is not None:
        facts.update(mode=runtime["mode"], phase=runtime["phase"])
    if report.finish(name, problems, "snapshot_ok", facts):
        report.facts["snapshots"] += 1
    elif any(code == "snapshot_stale" for _, code, _ in problems):
        report.facts["stale"] += 1
    return keys


def _spine_state(report, tenant, path, keys, now, max_stale):
    name, problems = "spine:" + _tenant_label(tenant), []
    files, blocked = _file_problems(path, "spine", {0o600})
    problems += files + _sidecar_problems(path)
    if keys is _ABSENT:
        problems.append((FAIL, "spine_without_snapshot", {}))
    if blocked or keys is _ABSENT:
        report.finish(name, problems, "spine_ok", {})
        return
    try:
        raw = _read_database_bytes(path, prefix="spine")
        if _RAW_JWT.search(raw):
            problems.append((FAIL, "spine_raw_secret", {}))
        database = _Database(raw, prefix="spine")
        del raw
    except (BridgeError, OSError) as error:
        problems.append((FAIL, getattr(error, "code", "database_unreadable"), {}))
        report.finish(name, problems, "spine_ok", {})
        return
    facts = {}
    with contextlib.closing(database):
        if database.objects != SPINE_OBJECTS:
            problems.append((FAIL, "schema_unexpected_object", {}))
        schema_ok = True
        for table, columns in SPINE_COLUMNS.items():
            if database.columns.get(table) != columns:
                problems.append((FAIL, "schema_mismatch", {"table": table}))
                schema_ok = False
        marker = _pii(database)
        if marker:
            problems.append((FAIL, "forbidden_column", {"marker": marker}))
        pseudonyms_ok = True
        payment_rows = transition_rows = None
        try:
            rows = database.rows("SELECT * FROM spine_info")
            pay_pairs = database.rows("SELECT payment_key, deal_key FROM payments")
            tr_tuples = database.rows("SELECT event_key, deal_key, from_stage_id, to_stage_id FROM stage_transitions")
            payment_rows, transition_rows = len(pay_pairs), len(tr_tuples)
            referenced = {row[1] for row in pay_pairs} | {row[1] for row in tr_tuples}
            if schema_ok:
                if any(not (_key_ok(mkey, "m") and _key_ok(dkey, "d")) for mkey, dkey in pay_pairs):
                    pseudonyms_ok = False
                if pseudonyms_ok and any(
                        not (_key_ok(ekey, "e") and _key_ok(dkey, "d")
                             and (fkey is None or _key_ok(fkey, "s")) and _key_ok(tkey, "s"))
                        for ekey, dkey, fkey, tkey in tr_tuples):
                    pseudonyms_ok = False
        except sqlite3.Error:
            rows, referenced = [], set()
        if len(rows) != 1:
            problems.append((FAIL, "spine_invalid", {}))
        else:
            info = dict(zip(SPINE_COLUMNS["spine_info"], rows[0]))
            moment = _moment(info["snapshot_at"])
            if (not pseudonyms_ok or info["spine_version"] != SPINE_VERSION
                    or _moment(info["loaded_at"]) is None or moment is None
                    or payment_rows is None or info["payment_count"] != payment_rows
                    or info["transition_count"] != transition_rows):
                problems.append((FAIL, "spine_invalid", {}))
            else:
                absent = len(referenced - keys) if keys is not None else 0
                if absent:
                    problems.append((WARNING, "spine_orphans", {"deals": absent}))
                if now - moment > max_stale:
                    problems.append((WARNING, "spine_stale", {"age_sec": now - moment}))
                facts.update(age_sec=now - moment, payments=info["payment_count"],
                             transitions=info["transition_count"])
    if report.finish(name, problems, "spine_ok", facts):
        report.facts["spines"] += 1


def _hosted_rows(database, columns):
    if not all(column in columns for column in _HOSTED_REQUIRED):
        return None
    try:
        cursor = database.connection.execute(f'SELECT * FROM "{_HOSTED_TABLE}" LIMIT 1001')
        names = [item[0] for item in cursor.description]
    except sqlite3.Error:
        return None
    return [dict(zip(names, row)) for row in cursor][:1000]


def _hosted_state(report, path, explicit, root, now):
    name = "hosted_store"
    if path is None or not (path.exists() or path.is_symlink()):
        report.add(name, FAIL if explicit else SKIPPED, "hosted_missing" if explicit else "hosted_skipped")
        return
    problems = []
    try:
        info = path.parent.lstat()
    except OSError:
        info = None
    if info is None or stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode) or info.st_mode & (0o007 | 0o022):
        problems.append((FAIL, "hosted_directory", {}))
    elif stat.S_IMODE(info.st_mode) not in (0o700, 0o750):
        problems.append((WARNING, "hosted_directory_mode", {"mode": _mode(info)}))
    files, blocked = _file_problems(path, "hosted", {0o600, 0o640})
    problems += files + _sidecar_problems(path)
    if blocked:
        report.finish(name, problems, "hosted_ok", {})
        return
    try:
        raw = _read_database_bytes(path, prefix="hosted")
        if _RAW_JWT.search(raw):
            problems.append((FAIL, "hosted_raw_token", {"where": "file"}))
        database = _Database(raw, prefix="hosted")
        del raw
    except BridgeError as error:
        problems.append((FAIL, error.code, {}))
        report.finish(name, problems, "hosted_ok", {})
        return
    except OSError:
        problems.append((FAIL, "hosted_unreadable", {}))
        report.finish(name, problems, "hosted_ok", {})
        return
    grants = {"active": 0, "expired": 0, "revoked": 0, "total": 0, "expiring_within_24h": 0}
    inactive, unpublished = [], []
    with contextlib.closing(database):
        if (database.tables() != {_HOSTED_TABLE} or any(
                kind not in ("table", "index") or owner != _HOSTED_TABLE for kind, _, owner in database.objects)):
            problems.append((FAIL, "hosted_schema", {}))
        columns = database.columns.get(_HOSTED_TABLE, [])
        if any(column not in columns for column in _HOSTED_REQUIRED):
            problems.append((FAIL, "hosted_schema", {}))
        for column in columns:
            marker = _marker(column, _SECRET_WORDS, _SECRET_PARTS)
            if marker:
                problems.append((FAIL, "hosted_secret_column", {"marker": marker}))
            elif column not in _HOSTED_KNOWN:
                problems.append((WARNING, "hosted_unexpected_column", {}))
        for row in _hosted_rows(database, columns) or []:
            if any(type(value) is str and (_RAW_TOKEN.fullmatch(value.strip()) or _RAW_JWT.search(value.encode()))
                   for value in row.values()):
                problems.append((FAIL, "hosted_raw_token", {"where": "table"}))
            if (not _TOKEN_HASH.fullmatch(str(row.get("token_hash")))
                    or not _TOKEN_PREFIX.fullmatch(str(row.get("token_prefix")))):
                problems.append((FAIL, "hosted_token_format", {}))
            revoked, expires = row.get("revoked_at"), row.get("expires_at")
            if type(expires) not in (int, float) or not (revoked is None or type(revoked) in (int, float)):
                problems.append((FAIL, "hosted_row_invalid", {}))
                continue
            state, remaining = _status({"revoked_at": revoked, "expires_at": expires}, now)
            grants[state] += 1
            grants["total"] += 1
            grants["expiring_within_24h"] += int(state == "active" and remaining <= 86400)
            tenant = row.get("tenant")
            if type(tenant) is not str or not _TENANT.fullmatch(tenant):
                continue
            published = (root / "analytics" / f"{tenant}.sqlite3").is_file()
            if state != "active" and (published or (root / "private" / tenant).is_dir()):
                inactive.append(tenant)
            if state == "active" and row.get("connected_at") is not None and not published:
                unpublished.append(tenant)
    report.facts["hosted"] = grants
    if grants["expiring_within_24h"]:
        problems.append((WARNING, "hosted_grants_expiring", {"count": grants["expiring_within_24h"]}))
    if inactive:
        problems.append((WARNING, "hosted_inactive_tenant_retained", {"tenants": sorted(inactive)[:50]}))
    if unpublished:
        problems.append((WARNING, "hosted_tenant_without_snapshot", {"tenants": sorted(unpublished)[:50]}))
    report.finish(name, problems, "hosted_ok", dict(grants))
    if grants["total"]:
        report.add("hosted_grants", WARNING if grants["expired"] else OK,
                   "hosted_grants_expired" if grants["expired"] else "hosted_grants_ok", **grants)


def _inspect(report, root, now, max_stale):
    if not _directory(report, "root", root, "root_missing"):
        return
    private, analytics = root / "private", root / "analytics"
    has_private = _directory(report, "private_directory", private, "private_missing")
    has_analytics = _directory(report, "analytics_directory", analytics, "analytics_missing")
    tenants, spines = set(), {}
    if has_analytics:
        for entry in sorted(os.listdir(analytics)):
            path, match = analytics / entry, _DATABASE_NAME.fullmatch(entry)
            extension = entry[:-len(SPINE_SUFFIX)] if entry.endswith(SPINE_SUFFIX) else None
            if match:
                tenants.add(match.group(1))
            elif extension is not None and _TENANT.fullmatch(extension):
                spines[extension] = path
            elif path.is_symlink():
                report.add("analytics_directory", FAIL, "analytics_symlink", entry=_entry_label(entry))
            elif entry.startswith("."):
                report.add("analytics_directory", WARNING, "leftover_temporary", entry=_entry_label(entry))
            elif not entry.endswith(_SIDECARS):
                report.add("analytics_directory", WARNING, "unexpected_file", entry=_entry_label(entry))
    if has_private:
        for entry in sorted(os.listdir(private)):
            if _TENANT.fullmatch(entry) and (private / entry).is_dir():
                tenants.add(entry)
            else:
                report.add("private_directory", WARNING, "private_unexpected_entry", entry=_entry_label(entry))
    if not tenants and not spines:
        report.add("installation", WARNING, "installation_empty")
    report.facts["tenants"] = len(tenants)
    deal_keys = {}
    try:
        loose = (root.lstat().st_mode | private.lstat().st_mode) & 0o077
    except OSError:
        loose = 0o077
    for tenant in sorted(tenants):
        runtime = _tenant_state(report, root, tenant, not loose)
        path = analytics / f"{tenant}.sqlite3"
        if path.exists() or path.is_symlink():
            deal_keys[tenant] = _snapshot_state(report, root, tenant, path, now, max_stale, runtime)
        elif runtime and (runtime["attempted"] or runtime["phase"] == "error"):
            report.add("snapshot:" + _tenant_label(tenant), FAIL, "snapshot_missing")
        else:
            report.add("snapshot:" + _tenant_label(tenant), WARNING, "snapshot_not_published")
    for tenant, path in sorted(spines.items()):
        vitrine = analytics / f"{tenant}.sqlite3"
        if tenant not in deal_keys and not vitrine.is_symlink() and vitrine.is_file():
            try:
                with contextlib.closing(_Database(vitrine, prefix="analytics")) as database:
                    deal_keys[tenant] = {row[0] for row in database.rows("SELECT deal_key FROM deals")}
            except (BridgeError, OSError, sqlite3.Error):
                deal_keys[tenant] = None
        _spine_state(report, tenant, path, deal_keys.get(tenant, _ABSENT), now, max_stale)


def run_doctor(root: Path, *, hosted_db: Path | None = None, max_staleness_sec: int = 86400,
               now_ts: int | None = None, now: int | float | None = None) -> dict:
    """Return ``{"ok", "checks", "summary"}`` for one installation.

    Broken state is reported, never raised. Only an invalid ``max_staleness_sec``
    or ``now_ts``/``now`` argument raises ``doctor_invalid_argument``. ``hosted_db``
    defaults to ``<root>/hosted.sqlite3`` when that file exists.
    """
    if type(max_staleness_sec) is not int or not 0 <= max_staleness_sec <= 10**10:
        raise BridgeError("doctor_invalid_argument")
    if now_ts is not None and now is not None:
        raise BridgeError("doctor_invalid_argument")
    if now_ts is not None:
        if type(now_ts) is not int or not 0 <= now_ts < 10**12:
            raise BridgeError("doctor_invalid_argument")
        current = now_ts
    elif now is not None:
        if type(now) not in (int, float) or not math.isfinite(now) or not 0 <= int(now) < 10**12:
            raise BridgeError("doctor_invalid_argument")
        current = int(now)
    else:
        current = int(time.time())
    report = _Report()
    try:
        root = Path(root).absolute()
        hosted = None if hosted_db is None else Path(hosted_db).absolute()
        _inspect(report, root, current, max_staleness_sec)
        _hosted_state(report, hosted if hosted is not None else root / "hosted.sqlite3", hosted is not None, root, current)
    except Exception:
        report.add("doctor", FAIL, "doctor_failed")
    failed = sum(1 for check in report.checks if check["status"] == FAIL)
    warnings = sum(1 for check in report.checks if check["status"] == WARNING)
    return {"ok": failed == 0, "checks": report.checks,
            "summary": {"checks": len(report.checks), "failed": failed, "warnings": warnings,
                        "now_ts": current, "max_staleness_sec": max_staleness_sec, **report.facts}}
