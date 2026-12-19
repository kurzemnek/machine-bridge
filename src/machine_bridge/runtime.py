"""Bounded local sync runtime. No URLs, credentials or CRM strings in status."""
from __future__ import annotations

from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
import fcntl
import math
import os
from pathlib import Path
import sqlite3
import stat
import threading
from urllib.parse import quote

from .core import (RUNTIME_MODES, SOURCE_PRIVATE_MARKERS, _tenant,
                   analytics_path, ingest_snapshot, private_directory)
from .demo import synthetic_snapshot
from .errors import BridgeError
from .private_files import read_private_json, write_private_json
from .worker import sync_installed

_CONFIG_KEYS = {"schema_version", "tenant", "mode", "interval_seconds"}
_MODES = RUNTIME_MODES
_MODE_MARKERS = {
    "live": SOURCE_PRIVATE_MARKERS["amocrm"],
    **{k: v for k, v in SOURCE_PRIVATE_MARKERS.items() if k != "amocrm"},
}
_NEW_ADAPTER_MODES = frozenset({"getcourse", "moysklad", "retailcrm", "yclients", "megaplan"})
_STATUS_KEYS = {"schema_version", "phase", "last_attempt", "last_success", "next_attempt", "last_error"}
_PHASES = {"waiting_authorization", "waiting_import", "ready", "syncing", "error"}
_ERRORS = {"authorization_required", "connection_failed", "source_unavailable", "source_busy",
           "account_mismatch", "snapshot_rejected", "configuration_invalid", "runtime_storage_failed",
           "runtime_interrupted", "sync_failed"}
_ERROR_MAP = {
    "amo_authorization_failed": "authorization_required",
    "amo_reauthorization_required": "authorization_required",
    "amo_invalid_tokens": "authorization_required",
    "installation_reauthorization_required": "authorization_required",
    "amo_network_error": "connection_failed",
    "amo_temporarily_unavailable": "source_unavailable",
    "amo_http_error": "source_unavailable",
    "amo_refresh_busy": "source_busy",
    "installation_binding_mismatch": "account_mismatch",
    "installation_invalid": "configuration_invalid",
    "private_file_invalid": "configuration_invalid",
    "tenant_in_use": "configuration_invalid",
    "runtime_configuration_invalid": "configuration_invalid",
    "runtime_configuration_mismatch": "configuration_invalid",
    "publication_failed": "runtime_storage_failed",
    "private_state_failed": "runtime_storage_failed",
    "unsafe_state_path": "runtime_storage_failed",
    "private_file_write_failed": "runtime_storage_failed",
    "b24_authorization_failed": "authorization_required",
    "b24_reauthorization_required": "authorization_required",
    "b24_invalid_tokens": "authorization_required",
    "b24_access_denied": "authorization_required",
    "b24_network_error": "connection_failed",
    "b24_temporarily_unavailable": "source_unavailable",
    "b24_http_error": "source_unavailable",
    "b24_api_error": "source_unavailable",
    "b24_refresh_busy": "source_busy",
    "b24_portal_mismatch": "account_mismatch",
    "b24_binding_mismatch": "account_mismatch",
    "b24_not_bound": "configuration_invalid",
    "b24_settings_invalid": "configuration_invalid",
    "b24_invalid_portal": "configuration_invalid",
    "b24_invalid_portal_pin": "configuration_invalid",
    "b24_invalid_credentials": "configuration_invalid",
    "b24_invalid_redirect_uri": "configuration_invalid",
    "b24_invalid_oauth_endpoint": "configuration_invalid",
    "b24_tenant_in_use": "configuration_invalid",
    "b24_token_storage_error": "runtime_storage_failed",
    "b24_publication_failed": "runtime_storage_failed",
    "onec_authorization_failed": "authorization_required",
    "onec_network_error": "connection_failed",
    "onec_temporarily_unavailable": "source_unavailable",
    "onec_http_error": "source_unavailable",
    "onec_binding_mismatch": "account_mismatch",
    "onec_not_bound": "configuration_invalid",
    "onec_settings_invalid": "configuration_invalid",
    "onec_profile_invalid": "configuration_invalid",
    "onec_credentials_invalid": "configuration_invalid",
    "onec_credentials_mismatch": "configuration_invalid",
    "onec_invalid_base_url": "configuration_invalid",
    "onec_tenant_in_use": "configuration_invalid",
    "onec_file_import_required": "configuration_invalid",
}
for _code in ("invalid_snapshot", "incomplete_snapshot", "unsupported_currency", "invalid_timezone",
              "snapshot_too_large", "duplicate_id", "broken_reference", "invalid_dates", "invalid_money",
              "amo_response_too_large", "amo_invalid_response", "amo_invalid_pagination", "amo_page_limit",
              "amo_invalid_account", "amo_snapshot_too_large",
              "b24_response_too_large", "b24_invalid_response", "b24_invalid_pagination", "b24_page_limit",
              "b24_snapshot_too_large", "b24_incomplete_snapshot", "b24_redirect_rejected",
              "b24_timezone_mismatch", "b24_invalid_timezone", "b24_currency_mismatch",
              "b24_unsupported_currency", "b24_duplicate_id", "b24_broken_reference",
              "b24_invalid_dates", "b24_invalid_money", "b24_invalid_snapshot",
              "onec_response_too_large", "onec_invalid_response", "onec_invalid_pagination",
              "onec_page_limit", "onec_snapshot_too_large", "onec_metadata_mismatch",
              "onec_redirect_rejected", "onec_currency_mismatch", "onec_broken_reference",
              "onec_invalid_dates", "onec_invalid_money", "onec_snapshot_rejected",
              "onec_snapshot_invalid", "onec_empty_source",
              "onec_unmapped_outcome", "onec_outcome_unmapped"):
    _ERROR_MAP[_code] = "snapshot_rejected"

for _pfx in ("gc", "ms", "rcrm", "yc", "mp"):
    for _sfx in ("authorization_failed", "access_denied", "invalid_tokens"):
        _ERROR_MAP[f"{_pfx}_{_sfx}"] = "authorization_required"
    _ERROR_MAP[f"{_pfx}_network_error"] = "connection_failed"
    for _sfx in ("temporarily_unavailable", "http_error", "api_error", "rate_budget_exhausted"):
        _ERROR_MAP[f"{_pfx}_{_sfx}"] = "source_unavailable"
    for _sfx in ("export_busy", "refresh_busy"):
        _ERROR_MAP[f"{_pfx}_{_sfx}"] = "source_busy"
    for _sfx in ("account_mismatch", "portal_mismatch", "binding_mismatch", "company_mismatch"):
        _ERROR_MAP[f"{_pfx}_{_sfx}"] = "account_mismatch"
    for _sfx in ("not_bound", "settings_invalid", "credentials_invalid", "invalid_credentials",
                 "credentials_mismatch", "invalid_url", "invalid_base_url", "invalid_account_url",
                 "tenant_in_use", "file_import_required"):
        _ERROR_MAP[f"{_pfx}_{_sfx}"] = "configuration_invalid"
    for _sfx in ("publication_failed", "storage_error"):
        _ERROR_MAP[f"{_pfx}_{_sfx}"] = "runtime_storage_failed"
    for _sfx in ("response_too_large", "invalid_response", "invalid_pagination", "page_limit",
                 "snapshot_too_large", "incomplete_snapshot", "redirect_rejected",
                 "timezone_mismatch", "invalid_timezone", "currency_mismatch",
                 "unsupported_currency", "duplicate_id", "broken_reference",
                 "invalid_dates", "invalid_money", "invalid_snapshot",
                 "snapshot_rejected", "snapshot_invalid", "outcome_unmapped",
                 "unmapped_outcome", "export_timeout", "empty_source"):
        _ERROR_MAP[f"{_pfx}_{_sfx}"] = "snapshot_rejected"


def _clock(value=None):
    try:
        if value is None:
            result = datetime.now(timezone.utc)
        elif isinstance(value, datetime):
            if value.tzinfo is None or value.utcoffset() is None:
                raise ValueError
            result = value.astimezone(timezone.utc)
        elif type(value) in (int, float) and math.isfinite(value):
            result = datetime.fromtimestamp(value, timezone.utc)
        else:
            raise ValueError
        if not 2000 <= result.year <= 2100:
            raise ValueError
        return result.replace(microsecond=0)
    except (ValueError, OverflowError, OSError):
        raise BridgeError("runtime_invalid_time") from None


def _iso(value):
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(value):
    if value is None:
        return None
    if type(value) is not str or len(value) != 20:
        raise ValueError
    parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    if _iso(parsed) != value or not 2000 <= parsed.year <= 2100:
        raise ValueError
    return parsed


def _private(root, tenant):
    _tenant(tenant)
    return Path(root) / "private" / tenant


def _existing_private(root, tenant):
    private = _private(root, tenant)
    for directory in (Path(root), Path(root) / "private", private):
        try:
            info = directory.lstat()
        except FileNotFoundError:
            return None
        if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077:
            raise BridgeError("runtime_configuration_invalid")
    return private


def _configuration(private, tenant):
    path = private / "runtime.json"
    if not path.exists() and not path.is_symlink():
        return None
    try:
        config = read_private_json(path)
        if (set(config) != _CONFIG_KEYS or type(config["schema_version"]) is not int
                or config["schema_version"] != 1 or config["tenant"] != tenant
                or config["mode"] not in _MODES
                or type(config["interval_seconds"]) is not int
                or not 60 <= config["interval_seconds"] <= 86400):
            raise ValueError
        return config
    except (BridgeError, KeyError, TypeError, ValueError):
        raise BridgeError("runtime_configuration_invalid") from None


@contextmanager
def _lock(private, filename=".runtime.lock"):
    descriptor = None
    failure = None
    try:
        try:
            descriptor = os.open(private / filename, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode):
                raise ValueError
            os.fchmod(descriptor, 0o600)
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                failure = "runtime_busy"
        except (OSError, ValueError):
            failure = "runtime_storage_failed"
        if failure is not None:
            raise BridgeError(failure)
        yield
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _busy(private, filename=".runtime.lock"):
    # Read-only status never creates a lock or changes its permissions.
    descriptor = None
    try:
        descriptor = os.open(private / filename, os.O_RDONLY | os.O_NOFOLLOW)
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ValueError
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        return False
    except FileNotFoundError:
        return False
    except (OSError, ValueError):
        raise BridgeError("runtime_configuration_invalid") from None
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _empty():
    return {"schema_version": 1, "phase": "waiting_authorization", "last_attempt": None,
            "last_success": None, "next_attempt": None, "last_error": None}


def _saved(private):
    path = private / "runtime-status.json"
    if not path.exists() and not path.is_symlink():
        return _empty()
    try:
        result = read_private_json(path)
        if (set(result) != _STATUS_KEYS or type(result["schema_version"]) is not int
                or result["schema_version"] != 1 or result["phase"] not in _PHASES
                or result["last_error"] is not None and result["last_error"] not in _ERRORS):
            raise ValueError
        for name in ("last_attempt", "last_success", "next_attempt"):
            _parse(result[name])
        return result
    except (BridgeError, ValueError, TypeError, KeyError):
        raise BridgeError("runtime_configuration_invalid") from None


def _snapshot(root, tenant):
    path = analytics_path(root, tenant)
    if not path.exists() and not path.is_symlink():
        return None, None
    try:
        if path.is_symlink() or path.parent.is_symlink():
            raise ValueError
        uri = "file:" + quote(str(path.absolute()), safe="/") + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=1)) as connection:
            connection.execute("PRAGMA query_only=ON")
            rows = connection.execute("SELECT snapshot_at, deal_count FROM snapshot_info LIMIT 2").fetchall()
        if len(rows) != 1:
            raise ValueError
        snapshot_at, count = rows[0]
        _parse(snapshot_at)
        if snapshot_at is None or type(count) is not int or not 0 <= count <= 100000:
            raise ValueError
        return snapshot_at, count
    except (OSError, sqlite3.Error, ValueError, TypeError):
        raise BridgeError("runtime_storage_failed") from None


def _base():
    return {"phase": "unconfigured", "mode": None, "interval_seconds": None,
            "last_attempt": None, "last_success": None, "next_attempt": None,
            "last_error": None, "snapshot_at": None, "deal_count": None,
            "stale": True, "worker_running": False, "scheduler_running": False}


def _has_marker(private: Path, name: str) -> bool:
    target = private / name
    return target.exists() or target.is_symlink()


def _has_foreign_markers(private: Path, mode: str) -> bool:
    for other_mode, names in _MODE_MARKERS.items():
        if other_mode == mode:
            continue
        if any(_has_marker(private, name) for name in names):
            return True
    return False


def _is_file_export(private: Path, mode: str) -> bool:
    if mode not in {"onec", "getcourse"}:
        return False
    auth_path = private / f"{mode}-auth.json"
    if not auth_path.exists() and not auth_path.is_symlink():
        return False
    doc = read_private_json(auth_path)
    auth = doc.get("auth") if type(doc) is dict else None
    return type(auth) is dict and auth.get("type") == "file_export"


def runtime_status(root: Path, tenant: str) -> dict:
    """Return only fixed metadata; inspecting status performs no writes/network.

    worker_running means a sync currently holds its lock, not an idle service.
    A leftover syncing marker with no lock is interrupted, never ready.
    """
    _tenant(tenant)
    result = _base()
    try:
        private = _existing_private(root, tenant)
        if private is None:
            return result
        config = _configuration(private, tenant)
        if config is None:
            return result
        mode = config["mode"]
        result.update(mode=mode, interval_seconds=config["interval_seconds"])
        saved = _saved(private)
        result.update({key: saved[key] for key in _STATUS_KEYS - {"schema_version"}})
        running = _busy(private)
        result["worker_running"] = running
        result["scheduler_running"] = _busy(private, ".worker-service.lock")
        if _has_foreign_markers(private, mode):
            raise BridgeError("runtime_configuration_invalid")
        if mode == "live":
            if not (private / "worker.json").exists():
                result.update(phase="waiting_authorization", stale=True)
                return result
            result["snapshot_at"], result["deal_count"] = _snapshot(root, tenant)
            if not (private / "tokens.json").exists():
                result.update(phase="waiting_authorization", last_error="authorization_required", stale=True)
                return result
        elif mode == "bitrix24":
            if not (private / "b24.json").exists():
                result.update(phase="waiting_authorization", stale=True)
                return result
            result["snapshot_at"], result["deal_count"] = _snapshot(root, tenant)
            if not (private / "b24-auth.json").exists():
                result.update(phase="waiting_authorization", last_error="authorization_required", stale=True)
                return result
        elif mode in ({"onec"} | _NEW_ADAPTER_MODES):
            binding_name = f"{mode}.json"
            auth_name = f"{mode}-auth.json"
            if not (private / binding_name).exists():
                result.update(phase="waiting_authorization", stale=True)
                return result
            result["snapshot_at"], result["deal_count"] = _snapshot(root, tenant)
            if not (private / auth_name).exists():
                result.update(phase="waiting_authorization", last_error="authorization_required", stale=True)
                return result
            if _is_file_export(private, mode):
                result["next_attempt"] = None
                if running:
                    result.update(phase="syncing", last_error=None, stale=True)
                elif saved["phase"] == "syncing":
                    result.update(phase="error", last_error="runtime_interrupted", stale=True)
                elif result["snapshot_at"] is None and saved["phase"] != "error":
                    result.update(phase="waiting_import", stale=True)
                else:
                    result["stale"] = saved["phase"] != "ready" or result["snapshot_at"] is None
                return result
        else:
            result["snapshot_at"], result["deal_count"] = _snapshot(root, tenant)
        if mode == "manual":
            result["next_attempt"] = None
            if running:
                result.update(phase="syncing", last_error=None, stale=True)
            elif saved["phase"] == "syncing":
                result.update(phase="error", last_error="runtime_interrupted", stale=True)
            elif result["snapshot_at"] is None and saved["phase"] != "error":
                result.update(phase="waiting_import", stale=True)
            else:
                result["stale"] = saved["phase"] != "ready" or result["snapshot_at"] is None
            return result
        if running:
            result.update(phase="syncing", last_error=None, stale=True)
        elif saved["phase"] == "syncing":
            result.update(phase="error", last_error="runtime_interrupted", stale=True)
        else:
            if result["phase"] == "waiting_authorization":
                result["phase"] = "ready"
            last = _parse(saved["last_success"])
            result["stale"] = (result["phase"] != "ready" or last is None
                               or result["snapshot_at"] is None
                               or _clock() > last + timedelta(seconds=config["interval_seconds"] * 2))
        return result
    except BridgeError as error:
        result.update(phase="error", stale=True, last_error=_ERROR_MAP.get(error.code, "configuration_invalid"))
        return result


def initialize_runtime(root: Path, tenant: str, *, mode="live", interval_seconds=900) -> dict:
    _tenant(tenant)
    if (type(mode) is not str or mode not in _MODES
            or type(interval_seconds) is not int or not 60 <= interval_seconds <= 86400):
        raise BridgeError("runtime_configuration_invalid")
    # Validate all existing state directories before the legacy helper can chmod
    # them. A shared /tmp or another loose root is never an installation target.
    _existing_private(root, tenant)
    private = private_directory(root, tenant)
    desired = {"schema_version": 1, "tenant": tenant, "mode": mode, "interval_seconds": interval_seconds}
    with _lock(private):
        config = _configuration(private, tenant)
        if config is not None:
            if config != desired:
                raise BridgeError("runtime_configuration_mismatch")
        else:
            if _has_foreign_markers(private, mode):
                raise BridgeError("runtime_configuration_mismatch")
            existing_database = analytics_path(root, tenant).exists()
            if mode in {"demo", "manual"} and existing_database:
                raise BridgeError("runtime_configuration_mismatch")
            if mode == "live" and existing_database and not (_has_marker(private, "worker.json") or _has_marker(private, "tokens.json")):
                raise BridgeError("runtime_configuration_mismatch")
            if mode == "bitrix24" and existing_database and not (_has_marker(private, "b24.json") or _has_marker(private, "b24-auth.json")):
                raise BridgeError("runtime_configuration_mismatch")
            if mode == "onec" and existing_database and not (_has_marker(private, "onec.json") or _has_marker(private, "onec-auth.json")):
                raise BridgeError("runtime_configuration_mismatch")
            if mode in _NEW_ADAPTER_MODES and existing_database and not (
                    _has_marker(private, f"{mode}.json") or _has_marker(private, f"{mode}-auth.json")):
                raise BridgeError("runtime_configuration_mismatch")
            write_private_json(private / "runtime.json", desired, replace=False)
            write_private_json(private / "runtime-status.json", _empty())
    return runtime_status(root, tenant)


def _safe_error(error):
    if isinstance(error, BridgeError):
        return _ERROR_MAP.get(error.code, "sync_failed")
    if isinstance(error, OSError):
        return "runtime_storage_failed"
    return "sync_failed"


def run_once(root: Path, tenant: str, *, transport=None, now=None, loopback_http: bool = False) -> dict:
    _tenant(tenant)
    instant = _clock(now)
    private = _existing_private(root, tenant)
    if private is None:
        raise BridgeError("runtime_not_configured")
    with _lock(private):
        config = _configuration(private, tenant)
        if config is None:
            raise BridgeError("runtime_not_configured")
        mode = config["mode"]
        if mode == "manual" or _is_file_export(private, mode):
            raise BridgeError("runtime_manual_import_required")
        previous = _saved(private)
        state = {**previous, "last_attempt": _iso(instant),
                 "next_attempt": _iso(instant + timedelta(seconds=config["interval_seconds"])),
                 "last_error": None}
        missing_auth = (
            (mode == "live" and (not (private / "worker.json").exists() or not (private / "tokens.json").exists()))
            or (mode == "bitrix24" and (not (private / "b24.json").exists() or not (private / "b24-auth.json").exists()))
            or (mode in ({"onec"} | _NEW_ADAPTER_MODES)
                and (not (private / f"{mode}.json").exists() or not (private / f"{mode}-auth.json").exists()))
        )
        if missing_auth:
            state["phase"] = "waiting_authorization"
            write_private_json(private / "runtime-status.json", state)
        else:
            state["phase"] = "syncing"
            # Durable before touching network or starting snapshot construction.
            write_private_json(private / "runtime-status.json", state)
            try:
                if _has_foreign_markers(private, mode):
                    raise BridgeError("runtime_configuration_mismatch")
                if mode == "demo":
                    ingest_snapshot(root, tenant, synthetic_snapshot())
                elif mode == "bitrix24":
                    from .bitrix24 import sync_bitrix24
                    sync_bitrix24(root, tenant, transport=transport, loopback_http=loopback_http)
                elif mode == "onec":
                    from .onec import sync_onec
                    sync_onec(root, tenant, transport=transport, loopback_http=loopback_http, _locked=True)
                elif mode == "getcourse":
                    from .getcourse import sync_getcourse
                    sync_getcourse(root, tenant, transport=transport, loopback_http=loopback_http, _locked=True)
                elif mode == "moysklad":
                    from .moysklad import sync_moysklad
                    sync_moysklad(root, tenant, transport=transport, loopback_http=loopback_http, _locked=True)
                elif mode == "retailcrm":
                    from .retailcrm import sync_retailcrm
                    sync_retailcrm(root, tenant, transport=transport, loopback_http=loopback_http, _locked=True)
                elif mode == "yclients":
                    from .yclients import sync_yclients
                    sync_yclients(root, tenant, transport=transport, loopback_http=loopback_http, _locked=True)
                elif mode == "megaplan":
                    from .megaplan import sync_megaplan
                    sync_megaplan(root, tenant, transport=transport, loopback_http=loopback_http, _locked=True)
                else:
                    sync_installed(root, tenant, transport=transport)
                finished = _clock(now)
                state.update(phase="ready", last_success=_iso(finished), last_error=None,
                             next_attempt=_iso(finished + timedelta(seconds=config["interval_seconds"])))
            except Exception as error:
                # Exception details and unknown BridgeError codes never persist.
                safe_err = _safe_error(error)
            else:
                safe_err = None
            if safe_err is not None:
                state.update(phase="error", last_error=safe_err,
                             next_attempt=_iso(_clock(now) + timedelta(seconds=config["interval_seconds"])))
            write_private_json(private / "runtime-status.json", state)
    return runtime_status(root, tenant)


def serve_worker(root: Path, tenant: str, *, stop_event=None, transport=None) -> None:
    """One foreground scheduler per tenant, with interruptible persisted due times.

    The first attempt is immediate. Subsequent attempts respect the latest saved
    next_attempt, including a manual sync performed while this scheduler sleeps.
    """
    event = stop_event if stop_event is not None else threading.Event()
    if event.is_set():
        return
    try:
        private = _existing_private(root, tenant)
        config = _configuration(private, tenant) if private is not None else None
        if config is None:
            raise BridgeError("runtime_not_configured")
        if config["mode"] == "manual" or _is_file_export(private, config["mode"]):
            raise BridgeError("runtime_manual_import_required")
        with _lock(private, ".worker-service.lock"):
            while not event.is_set():
                config = _configuration(private, tenant)
                if config is None:
                    raise BridgeError("runtime_not_configured")
                interval = config["interval_seconds"]
                try:
                    run_once(root, tenant, transport=transport)
                except BridgeError as error:
                    if error.code != "runtime_busy":
                        raise
                # Even a busy attempt with a missing/expired marker cannot spin.
                not_before = _clock() + timedelta(seconds=min(60, interval))
                while not event.is_set():
                    config = _configuration(private, tenant)
                    if config is None:
                        raise BridgeError("runtime_not_configured")
                    interval = config["interval_seconds"]
                    saved = _saved(private)
                    due = _parse(saved["next_attempt"])
                    if due is None:
                        due = not_before
                    due = max(due, not_before)
                    delay = (due - _clock()).total_seconds()
                    if delay <= 0:
                        break
                    # Re-read status after every wake: manual sync may have moved
                    # the deadline. Large waits remain promptly stoppable.
                    event.wait(min(delay, interval))
    except BridgeError:
        raise
    except Exception:
        raise BridgeError("runtime_worker_failed") from None


def import_manual(root: Path, tenant: str, package: dict, *, now=None) -> dict:
    """Publish an explicitly complete manual package, never cache the input.

    Manual state is bound to one source scope, currency and timezone before its
    first publication. It cannot share a tenant with demo or OAuth processing.
    An invalid input does not alter either the DB or the successful timestamp.
    """
    from .package import validate_package, ingest_package
    validate_package(package)
    _tenant(tenant)
    private = _existing_private(root, tenant)
    config = _configuration(private, tenant) if private is not None else None
    if config is None:
        initialize_runtime(root, tenant, mode="manual")
        private = _existing_private(root, tenant)
    instant = _clock(now)
    with _lock(private):
        config = _configuration(private, tenant)
        if (config is None or config["mode"] != "manual"
                or _has_foreign_markers(private, "manual")):
            raise BridgeError("runtime_configuration_mismatch")
        desired = {"version": 1, "scope": package["scope"],
                   "currency": package["currency"], "timezone": package["timezone"]}
        binding = private / "manual.json"
        if binding.exists() or binding.is_symlink():
            if read_private_json(binding) != desired:
                raise BridgeError("manual_binding_mismatch")
        else:
            if analytics_path(root, tenant).exists():
                raise BridgeError("runtime_configuration_invalid")
            write_private_json(binding, desired, replace=False)
        previous = _saved(private)
        state = {**previous, "phase": "syncing", "last_attempt": _iso(instant),
                 "next_attempt": None, "last_error": None}
        write_private_json(private / "runtime-status.json", state)
        failure = None
        try:
            ingest_package(root, tenant, package)
        except Exception as error:
            failure = _safe_error(error)
        if failure is not None:
            state.update(phase="error", last_error=failure)
            write_private_json(private / "runtime-status.json", state)
            raise BridgeError(failure)
        state.update(phase="ready", last_success=_iso(_clock(now)), last_error=None)
        write_private_json(private / "runtime-status.json", state)
    return runtime_status(root, tenant)


def import_onec_runtime(root: Path, tenant: str, snapshot: dict, *, now=None, loopback_http: bool = False) -> dict:
    """Publish a scheduled 1C file export for a bound 1C tenant and update runtime status."""
    from .onec import import_onec_snapshot
    _tenant(tenant)
    private = _existing_private(root, tenant)
    if private is None or not (private / "onec.json").exists():
        raise BridgeError("onec_not_bound")
    config = _configuration(private, tenant)
    if config is None:
        initialize_runtime(root, tenant, mode="onec")
        private = _existing_private(root, tenant)
    instant = _clock(now)
    with _lock(private):
        config = _configuration(private, tenant)
        if config is None or config["mode"] != "onec" or _has_foreign_markers(private, "onec"):
            raise BridgeError("runtime_configuration_mismatch")
        previous = _saved(private)
        state = {**previous, "phase": "syncing", "last_attempt": _iso(instant),
                 "next_attempt": None if _is_file_export(private, "onec") else previous["next_attempt"],
                 "last_error": None}
        write_private_json(private / "runtime-status.json", state)
        failure = None
        try:
            import_onec_snapshot(root, tenant, snapshot, loopback_http=loopback_http, _locked=True)
        except Exception as error:
            failure = _safe_error(error)
        if failure is not None:
            state.update(phase="error", last_error=failure)
            write_private_json(private / "runtime-status.json", state)
            raise BridgeError(failure)
        finished = _clock(now)
        next_due = None if _is_file_export(private, "onec") else _iso(finished + timedelta(seconds=config["interval_seconds"]))
        state.update(phase="ready", last_success=_iso(finished), last_error=None, next_attempt=next_due)
        write_private_json(private / "runtime-status.json", state)
    return runtime_status(root, tenant)


def import_getcourse_runtime(root: Path, tenant: str, snapshot: dict, *, now=None, loopback_http: bool = False) -> dict:
    """Publish a GetCourse file/webhook export for a bound GetCourse tenant and update runtime status."""
    from .getcourse import import_getcourse_snapshot
    _tenant(tenant)
    private = _existing_private(root, tenant)
    if private is None or not (private / "getcourse.json").exists():
        raise BridgeError("gc_not_bound")
    config = _configuration(private, tenant)
    if config is None:
        initialize_runtime(root, tenant, mode="getcourse")
        private = _existing_private(root, tenant)
    instant = _clock(now)
    with _lock(private):
        config = _configuration(private, tenant)
        if config is None or config["mode"] != "getcourse" or _has_foreign_markers(private, "getcourse"):
            raise BridgeError("runtime_configuration_mismatch")
        previous = _saved(private)
        state = {**previous, "phase": "syncing", "last_attempt": _iso(instant),
                 "next_attempt": None if _is_file_export(private, "getcourse") else previous["next_attempt"],
                 "last_error": None}
        write_private_json(private / "runtime-status.json", state)
        failure = None
        try:
            import_getcourse_snapshot(root, tenant, snapshot, loopback_http=loopback_http, _locked=True)
        except Exception as error:
            failure = _safe_error(error)
        if failure is not None:
            state.update(phase="error", last_error=failure)
            write_private_json(private / "runtime-status.json", state)
            raise BridgeError(failure)
        finished = _clock(now)
        next_due = None if _is_file_export(private, "getcourse") else _iso(finished + timedelta(seconds=config["interval_seconds"]))
        state.update(phase="ready", last_success=_iso(finished), last_error=None, next_attempt=next_due)
        write_private_json(private / "runtime-status.json", state)
    return runtime_status(root, tenant)
