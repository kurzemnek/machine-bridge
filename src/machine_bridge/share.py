"""Publish one validated analytics snapshot into a dedicated reader directory.

The reader directory contains no processor state. Source files are pinned by an
O_NOFOLLOW file descriptor, and the exported database is rebuilt from validated
values so deleted cells, freelist pages and trailing bytes cannot leak through.
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import time

from .core import (_SCHEMA, _TIMEZONES, ALLOWED_SOURCES, MAX_INTEGER, MAX_LEADS, MAX_PIPELINES,
                   MAX_STAGES_PER_PIPELINE, MIN_TIMESTAMP, MAX_TIMESTAMP,
                   SCHEMA_VERSION, analytics_path)
from .errors import BridgeError

MAX_DATABASE_BYTES = 128 * 1024 * 1024
_KEYS = {kind: re.compile(kind + r"_[0-9a-f]{64}\Z") for kind in ("p", "s", "d")}
_UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
_MARKER = (json.dumps({"format": "machine-bridge.analytics-share", "version": 1},
                      separators=(",", ":")) + "\n").encode("ascii")
_ALLOWED = {"analytics.sqlite3", ".share.lock", ".share.json"}
_STAGING = re.compile(r"\.share-[0-9a-f]{24}\.sqlite3\Z")
_SCHEMA_SQL = "SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name LIMIT 32"


def _expected_schema():
    with closing(sqlite3.connect(":memory:")) as connection:
        connection.executescript(_SCHEMA)
        return connection.execute(_SCHEMA_SQL).fetchall()


_EXPECTED_SCHEMA = _expected_schema()


def _directory(path: Path, *, create=False):
    """Walk every component through directory FDs, never following a symlink."""
    path = Path(path)
    if ".." in path.parts:
        raise OSError("unsafe_directory")
    absolute = path.absolute()
    descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for component in absolute.parts[1:]:
            try:
                child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                dir_fd=descriptor)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(component, mode=0o700, dir_fd=descriptor)
                except FileExistsError:
                    pass
                child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _open_regular(path: Path):
    directory = _directory(Path(path).parent)
    try:
        descriptor = os.open(Path(path).name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                             dir_fd=directory)
    finally:
        os.close(directory)
    info = os.fstat(descriptor)
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_DATABASE_BYTES:
        os.close(descriptor)
        raise ValueError("invalid_analytics")
    return descriptor


def _integer(value, lower=0, upper=MAX_INTEGER):
    return type(value) is int and lower <= value <= upper


def _key(value, kind):
    return type(value) is str and _KEYS[kind].fullmatch(value) is not None


def _utc(value):
    if type(value) is not str or not _UTC.fullmatch(value):
        return False
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return MIN_TIMESTAMP <= int(parsed.timestamp()) < MAX_TIMESTAMP
    except (ValueError, OverflowError, OSError):
        return False


def _authorize(action, arg1, arg2, database, trigger):
    if action == sqlite3.SQLITE_SELECT:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_READ:
        return (sqlite3.SQLITE_OK if database == "main" and trigger is None and arg1 in
                {"sqlite_master", "sqlite_schema", "pipelines", "stages", "deals", "snapshot_info"}
                else sqlite3.SQLITE_DENY)
    if action == sqlite3.SQLITE_PRAGMA and arg1 in {"quick_check", "foreign_key_check"}:
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def _verified_fd(descriptor):
    """Return safe metadata and bounded validated rows from one pinned inode."""
    deadline = time.monotonic() + 10.0
    remaining = 30_000_000

    def stop():
        nonlocal remaining
        remaining -= 1000
        return int(remaining <= 0 or time.monotonic() >= deadline)

    def require(condition):
        if not condition or time.monotonic() >= deadline:
            raise ValueError("invalid_analytics")

    # SQLite's normal VFS canonicalizes /proc/self/fd paths. After an atomic
    # source replacement the pinned inode is unlinked, and that VFS can no
    # longer open it. Deserialize bounded reads from the actual FD instead;
    # neither deleted inodes nor raw pages need a pathname or a staging file.
    info = os.fstat(descriptor)
    require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX_DATABASE_BYTES)
    raw = bytearray(info.st_size)
    offset = 0
    while offset < info.st_size:
        block = os.pread(descriptor, min(1024 * 1024, info.st_size - offset), offset)
        require(bool(block))
        raw[offset:offset + len(block)] = block
        offset += len(block)
    after = os.fstat(descriptor)
    require(after.st_size == info.st_size and after.st_mtime_ns == info.st_mtime_ns)
    with closing(sqlite3.connect(":memory:", timeout=1)) as connection:
        connection.execute("PRAGMA trusted_schema=OFF")
        connection.execute("PRAGMA query_only=ON")
        connection.execute("PRAGMA temp_store=MEMORY")
        connection.execute("PRAGMA cache_size=-8192")
        if hasattr(connection, "enable_load_extension"):
            connection.enable_load_extension(False)
        connection.deserialize(raw)
        del raw
        connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 65_536)
        connection.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, 20_000)
        connection.setlimit(sqlite3.SQLITE_LIMIT_COLUMN, 32)
        connection.setlimit(sqlite3.SQLITE_LIMIT_EXPR_DEPTH, 64)
        connection.setlimit(sqlite3.SQLITE_LIMIT_COMPOUND_SELECT, 16)
        connection.set_progress_handler(stop, 1000)
        connection.set_authorizer(_authorize)
        # Compare descriptors before querying any untrusted table or view.
        require(connection.execute(_SCHEMA_SQL).fetchall() == _EXPECTED_SCHEMA)
        require(connection.execute("PRAGMA quick_check").fetchall() == [("ok",)])
        require(connection.execute("PRAGMA foreign_key_check").fetchone() is None)
        snapshot = connection.execute("SELECT * FROM snapshot_info LIMIT 2").fetchall()
        require(len(snapshot) == 1)
        version, source, snapshot_at, loaded_at, source_timezone, currency, count = snapshot[0]
        require(type(version) is str and version == SCHEMA_VERSION)
        require(type(source) is str and source in ALLOWED_SOURCES)
        require(_utc(snapshot_at) and _utc(loaded_at))
        require(type(source_timezone) is str and source_timezone in _TIMEZONES)
        require(type(currency) is str and currency in {"RUB", "USD", "EUR"})
        require(_integer(count, upper=MAX_LEADS))

        data = {"snapshot_info": snapshot, "pipelines": [], "stages": [], "deals": []}
        pipelines = set()
        for row in connection.execute("SELECT * FROM pipelines"):
            key, label = row
            require(len(pipelines) < MAX_PIPELINES and _key(key, "p"))
            require(label == "Pipeline " + key[2:14] and key not in pipelines)
            pipelines.add(key)
            data["pipelines"].append(row)
        stage_counts = dict.fromkeys(pipelines, 0)
        stages = {}
        for row in connection.execute("SELECT * FROM stages"):
            key, pipeline, label, order, outcome = row
            require(_key(key, "s") and _key(pipeline, "p") and pipeline in pipelines)
            require(label == "Stage " + key[2:14] and key not in stages)
            require(_integer(order, upper=1_000_000_000) and outcome in {"open", "won", "lost"})
            stage_counts[pipeline] += 1
            require(stage_counts[pipeline] <= MAX_STAGES_PER_PIPELINE)
            stages[key] = pipeline
            data["stages"].append(row)
        require(all(stage_counts.values()))
        deals, total = set(), 0
        for row in connection.execute("SELECT * FROM deals"):
            key, pipeline, stage, created, updated, closed, minor, deal_currency = row
            require(len(deals) < MAX_LEADS and _key(key, "d") and key not in deals)
            require(_key(pipeline, "p") and _key(stage, "s") and stages.get(stage) == pipeline)
            require(_integer(created, MIN_TIMESTAMP, MAX_TIMESTAMP - 1)
                    and _integer(updated, created, MAX_TIMESTAMP - 1))
            require(closed is None or _integer(closed, created, updated))
            require(_integer(minor) and deal_currency == currency)
            total += minor
            require(total <= MAX_INTEGER)
            deals.add(key)
            data["deals"].append(row)
        require(len(deals) == count)
        metadata = {"snapshot_at": snapshot_at, "loaded_at": loaded_at, "deal_count": count,
                    "currency": currency, "source": source}
        return metadata, data


def _read_analytics(path):
    descriptor = None
    try:
        descriptor = _open_regular(Path(path))
        return _verified_fd(descriptor)
    except (OSError, sqlite3.Error, ValueError, TypeError, OverflowError, MemoryError):
        raise BridgeError("invalid_analytics") from None
    finally:
        if descriptor is not None:
            os.close(descriptor)


def verify_analytics(path: Path) -> dict:
    """Validate the exact analytics v1 schema and values; return safe freshness.

    Any inaccessible, oversized, malformed or non-allowlisted database raises
    BridgeError('invalid_analytics'). No database content or path enters errors.
    """
    metadata, _ = _read_analytics(path)
    return metadata


def _entry(directory, name, *, size=None):
    descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or (size is not None and info.st_size != size)):
            raise ValueError("unsafe_share")
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _contents(directory, *, allow_staging=False):
    names = set(os.listdir(directory))
    staging = {name for name in names if _STAGING.fullmatch(name)} if allow_staging else set()
    if not names <= _ALLOWED | staging:
        raise ValueError("unsafe_share")
    if "analytics.sqlite3" in names and ".share.json" not in names:
        raise ValueError("unsafe_share")
    for name in names:
        descriptor = _entry(directory, name, size=0 if name == ".share.lock" else None)
        try:
            if name in staging:
                info = os.fstat(descriptor)
                if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
                    raise ValueError("unsafe_share")
            if name == ".share.json" and os.read(descriptor, len(_MARKER) + 1) != _MARKER:
                raise ValueError("unsafe_share")
        finally:
            os.close(descriptor)
    return staging


def _cleanup_staging(directory):
    # flock has been acquired: another legitimate publisher cannot still own
    # these files. Validate every entry before deleting any crash leftovers.
    staging = _contents(directory, allow_staging=True)
    for name in staging:
        descriptor = _entry(directory, name)
        try:
            info = os.fstat(descriptor)
            current = os.stat(name, dir_fd=directory, follow_symlinks=False)
            if (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600
                    or (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino)):
                raise ValueError("unsafe_share")
            os.unlink(name, dir_fd=directory)
        finally:
            os.close(descriptor)


def _canonical(descriptor, data):
    # Only validated values reach this file. In particular, original SQLite
    # pages (including their unused bytes) are never copied into the share.
    uri = f"file:/proc/self/fd/{descriptor}?mode=rw"
    with closing(sqlite3.connect(uri, uri=True)) as connection:
        connection.executescript(_SCHEMA)
        for table in ("pipelines", "stages", "deals", "snapshot_info"):
            width = {"pipelines": 2, "stages": 5, "deals": 8, "snapshot_info": 7}[table]
            connection.executemany(f"INSERT INTO {table} VALUES ({','.join('?' for _ in range(width))})",
                                   data[table])
        connection.commit()


def _ensure_marker(directory):
    try:
        existing = _entry(directory, ".share.json")
    except FileNotFoundError:
        pass
    else:
        os.close(existing)
        return
    # Use the same bounded, recoverable staging namespace for the generic
    # marker. A kill between create/write/rename leaves an owned staging file,
    # never an incomplete final marker that could poison the next startup.
    name = ".share-" + secrets.token_hex(12) + ".sqlite3"
    descriptor = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=directory)
    try:
        offset = 0
        while offset < len(_MARKER):
            written = os.write(descriptor, _MARKER[offset:])
            if written <= 0:
                raise OSError("share_publication_failed")
            offset += written
        os.fchmod(descriptor, 0o600)
        os.fsync(descriptor)
        os.replace(name, ".share.json", src_dir_fd=directory, dst_dir_fd=directory)
        name = None
    finally:
        os.close(descriptor)
        if name is not None:
            try:
                os.unlink(name, dir_fd=directory)
            except OSError:
                pass


def publish_share(root: Path, tenant: str, destination: Path, *, group_readable: bool = False) -> dict:
    """Atomically replace analytics.sqlite3 in a dedicated private directory.

    The caller configures root and tenant; neither is an analyst argument.
    Source freshness is preserved, even if the processor subsequently refreshes.
    When group_readable=True, only the destination directory (0750) and final
    read-only analytics.sqlite3 (0640) allow group-read for a dedicated reader.
    """
    source = analytics_path(root, tenant)
    dir_mode = 0o750 if group_readable else 0o700
    db_mode = 0o640 if group_readable else 0o600
    directory = lock = temporary_fd = None
    temporary_name = None
    try:
        try:
            directory = _directory(Path(destination), create=True)
            # A publisher holding the lock can have a canonical staging file.
            # Check the lock first in that case so contenders return share_busy.
            names = set(os.listdir(directory))
            if (any(name not in _ALLOWED and not _STAGING.fullmatch(name) for name in names)
                    and ".share.lock" not in names):
                raise ValueError("unsafe_share")
            lock = os.open(".share.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                           0o600, dir_fd=directory)
            info = os.fstat(lock)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != 0:
                raise ValueError("unsafe_share")
        except (OSError, ValueError):
            raise BridgeError("share_unsafe_destination") from None
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise BridgeError("share_busy") from None
        try:
            _cleanup_staging(directory)
            _contents(directory)
        except (OSError, ValueError):
            raise BridgeError("share_unsafe_destination") from None
        os.fchmod(directory, dir_mode)
        os.fchmod(lock, 0o600)
        for name in os.listdir(directory):
            existing = _entry(directory, name)
            try:
                os.fchmod(existing, db_mode if name == "analytics.sqlite3" else 0o600)
            finally:
                os.close(existing)
        metadata, data = _read_analytics(source)
        temporary_name = ".share-" + secrets.token_hex(12) + ".sqlite3"
        temporary_fd = os.open(temporary_name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                               0o600, dir_fd=directory)
        _canonical(temporary_fd, data)
        rebuilt, _ = _verified_fd(temporary_fd)
        if rebuilt != metadata:
            raise BridgeError("invalid_analytics")
        os.fchmod(temporary_fd, db_mode)
        os.fsync(temporary_fd)
        _ensure_marker(directory)
        os.replace(temporary_name, "analytics.sqlite3", src_dir_fd=directory, dst_dir_fd=directory)
        temporary_name = None
        # Rename is the commit point. A directory fsync error must not falsely
        # claim that the preceding successful publication was rolled back.
        try:
            os.fsync(directory)
        except OSError:
            pass
        return {"status": "published", **metadata}
    except BridgeError:
        raise
    except (OSError, sqlite3.Error, ValueError, TypeError, OverflowError, MemoryError):
        raise BridgeError("share_publication_failed") from None
    finally:
        if temporary_fd is not None:
            os.close(temporary_fd)
        if temporary_name is not None and directory is not None:
            for suffix in ("", "-journal", "-wal", "-shm"):
                try:
                    os.unlink(temporary_name + suffix, dir_fd=directory)
                except OSError:
                    pass
        if lock is not None:
            os.close(lock)
        if directory is not None:
            os.close(directory)
