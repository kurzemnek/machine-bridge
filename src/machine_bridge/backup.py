"""Private, unencrypted single-tenant backup without OAuth credentials.

Archives contain the private identity key and installation binding. Store them
privately/offline. A restore of live data always needs a fresh authorization.
"""
from __future__ import annotations

from contextlib import contextmanager
import ctypes
import errno
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import tarfile
import tempfile

from .core import RUNTIME_MODES, _tenant, analytics_path
from .errors import BridgeError
from .package import validate_package
from .private_files import read_private_json, write_private_json
from .runtime import _configuration, _existing_private, _saved
from .worker import _installed

FORMAT = "machine-bridge.tenant-backup"
VERSION = 1
MAX_DATABASE = 128 * 1024 * 1024
MAX_METADATA = 65535
MAX_ARCHIVE = MAX_DATABASE + 1024 * 1024
MAX_TRAILER = tarfile.RECORDSIZE + 1024
_BASE = {"analytics.sqlite3", "identity.key", "runtime.json", "runtime-status.json"}
_MODES = RUNTIME_MODES
_NEW_MODES = frozenset({"getcourse", "moysklad", "retailcrm", "yclients", "megaplan"})
_BINDING_FILES = {
    "demo": set(),
    "manual": {"manual.json"},
    "live": {"worker.json"},
    "bitrix24": {"b24.json"},
    "onec": {"onec.json"},
    "getcourse": {"getcourse.json"},
    "moysklad": {"moysklad.json"},
    "retailcrm": {"retailcrm.json"},
    "yclients": {"yclients.json"},
    "megaplan": {"megaplan.json"},
}
_EXPECTED_SOURCE = {
    "demo": "amocrm",
    "live": "amocrm",
    "manual": "manual",
    "bitrix24": "bitrix24",
    "onec": "onec",
    "getcourse": "getcourse",
    "moysklad": "moysklad",
    "retailcrm": "retailcrm",
    "yclients": "yclients",
    "megaplan": "megaplan",
}
_AUTH_REQUIRED_MODES = frozenset({"live", "bitrix24", "onec"}) | _NEW_MODES
_MANIFEST_KEYS = {"format", "version", "tenant", "mode", "files"}


def _fail(code="backup_invalid"):
    raise BridgeError(code)


def _present(path):
    return path.exists() or path.is_symlink()


def _directory(path):
    path = Path(path)
    if ".." in path.parts:
        _fail("backup_unsafe_path")
    descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for component in path.absolute().parts[1:]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                            dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        info = os.fstat(descriptor)
        if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700:
            _fail("backup_unsafe_path")
    finally:
        os.close(descriptor)


@contextmanager
def _read_file(path, maximum):
    _directory(Path(path).parent)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 1 or not 0 <= info.st_size <= maximum):
            _fail()
        yield stream, info.st_size


@contextmanager
def _lock(private, filename):
    descriptor = os.open(private / filename, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    busy = False
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
            _fail()
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            busy = True
        if busy:
            _fail("runtime_busy")
        yield
    finally:
        os.close(descriptor)


def _json(value):
    data = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    if len(data) > MAX_METADATA:
        _fail()
    return data


def _json_read(data):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError
            value[key] = item
        return value
    def invalid(_):
        raise ValueError
    value = json.loads(data, object_pairs_hook=unique, parse_constant=invalid)
    if type(value) is not dict:
        _fail()
    return value


def _digest(stream):
    digest = hashlib.sha256()
    stream.seek(0)
    while chunk := stream.read(65536):
        digest.update(chunk)
    stream.seek(0)
    return digest.hexdigest()


def _manual(path):
    value = read_private_json(path)
    if (set(value) != {"version", "scope", "currency", "timezone"}
            or type(value["version"]) is not int or value["version"] != 1):
        _fail()
    validate_package({"format": "machine-bridge.snapshot", "version": 1, "source": "manual",
                      "complete": True, "snapshot_at": "2026-01-01T00:00:00Z",
                      "scope": value["scope"], "currency": value["currency"], "timezone": value["timezone"],
                      "pipelines": [], "deals": []})
    return value


def _verify(path):
    # Kept out of imports until use so the independent verifier can be shipped
    # separately. It rejects unknown schema, objects, and unsafe values.
    from .share import verify_analytics
    return verify_analytics(path)


def _metadata(root, tenant, *, archived_mode=None, restoring=False):
    private = _existing_private(root, tenant)
    if private is None:
        _fail()
    for path in (Path(root), Path(root)/"private", private, Path(root)/"analytics"):
        _directory(path)
    config = _configuration(private, tenant)
    if config is None or archived_mode is not None and config["mode"] != archived_mode:
        _fail()
    saved = _saved(private)
    if saved["phase"] == "syncing":
        _fail("backup_invalid" if restoring else "runtime_busy")
    mode = config["mode"]
    database = analytics_path(root, tenant)
    for suffix in ("-wal", "-shm", "-journal"):
        if _present(Path(str(database) + suffix)):
            _fail()
    info = _verify(database)
    expected_source = _EXPECTED_SOURCE[mode]
    if info["source"] != expected_source:
        _fail()
    # Require and independently check every metadata/key file, including modes;
    # validators alone intentionally accept somewhat broader owner permissions.
    names = _BASE | _BINDING_FILES[mode]
    for name in names:
        path = database if name == "analytics.sqlite3" else private/name
        with _read_file(path, MAX_DATABASE if name == "analytics.sqlite3" else 32 if name == "identity.key" else MAX_METADATA) as (stream, size):
            if name == "identity.key" and size != 32:
                _fail()
    values = {"runtime.json": config, "runtime-status.json": saved}
    if mode == "manual":
        binding = _manual(private/"manual.json")
        from .analyst import Analyst
        source_timezone = Analyst(database).info()["source_timezone"]
        if binding["currency"] != info["currency"] or binding["timezone"] != source_timezone:
            _fail()
        values["manual.json"] = binding
    elif mode == "live":
        installed = _installed(private/"worker.json")
        if installed["tenant"] != tenant or installed["currency"] != info["currency"]:
            _fail()
        values["worker.json"] = installed
    elif mode == "bitrix24":
        from .analyst import Analyst
        from .bitrix24 import load_b24_settings
        raw_b24 = read_private_json(private/"b24.json")
        b24_cfg = load_b24_settings(raw_b24)
        source_timezone = Analyst(database).info()["source_timezone"]
        if b24_cfg["currency"] != info["currency"] or b24_cfg["source_timezone"] != source_timezone:
            _fail()
        values["b24.json"] = b24_cfg
    elif mode == "onec":
        from .analyst import Analyst
        from .onec import load_settings, settings_document
        raw_onec = read_private_json(private/"onec.json")
        onec_cfg = load_settings(raw_onec)
        source_timezone = Analyst(database).info()["source_timezone"]
        if onec_cfg.currency != info["currency"] or onec_cfg.source_timezone != source_timezone:
            _fail()
        values["onec.json"] = settings_document(onec_cfg)
    elif mode in _NEW_MODES:
        from .analyst import Analyst
        raw_doc = read_private_json(private / f"{mode}.json")
        if mode == "getcourse":
            from .getcourse import load_getcourse_settings as _loader
        elif mode == "moysklad":
            from .moysklad import load_moysklad_settings as _loader
        elif mode == "retailcrm":
            from .retailcrm import load_retailcrm_settings as _loader
        elif mode == "yclients":
            from .yclients import load_yclients_settings as _loader
        else:
            from .megaplan import load_megaplan_settings as _loader
        normalized_cfg = _loader(raw_doc)
        source_timezone = Analyst(database).info()["source_timezone"]
        if normalized_cfg["currency"] != info["currency"] or normalized_cfg["source_timezone"] != source_timezone:
            _fail()
        values[f"{mode}.json"] = normalized_cfg
    return config, values, info


def _tar_info(name, size):
    member = tarfile.TarInfo(name)
    member.size = size
    member.mode = 0o600
    member.mtime = 0
    member.uid = member.gid = 0
    member.type = tarfile.REGTYPE
    return member


def _fsync_dir(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _summary(config, info):
    return {"ok": True, "format": FORMAT, "version": VERSION,
            "tenant": config["tenant"], "mode": config["mode"],
            "source": info["source"], "snapshot_at": info["snapshot_at"], "deal_count": info["deal_count"],
            "requires_authorization": config["mode"] in _AUTH_REQUIRED_MODES}


def backup_tenant(root: Path, tenant: str, output: Path) -> dict:
    temporary = None
    failure = None
    result_summary = None
    try:
        _tenant(tenant)
        root, output = Path(root), Path(output)
        _directory(output.parent)
        if _present(output):
            _fail("backup_exists")
        private = _existing_private(root, tenant)
        if private is None:
            _fail()
        with _lock(private, ".runtime.lock"), _lock(private, ".publish.lock"):
            config, values, info = _metadata(root, tenant)
            payloads = {name: _json(value) for name, value in values.items()}
            with _read_file(private/"identity.key", 32) as (key_file, _):
                payloads["identity.key"] = key_file.read()
            database = analytics_path(root, tenant)
            with _read_file(database, MAX_DATABASE) as (database_file, database_size):
                files = {name: {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                         for name, data in payloads.items()}
                files["analytics.sqlite3"] = {"size": database_size, "sha256": _digest(database_file)}
                manifest = _json({"format": FORMAT, "version": VERSION, "tenant": tenant,
                                  "mode": config["mode"], "files": files})
                descriptor, filename = tempfile.mkstemp(prefix=".bridge-backup-", dir=output.parent)
                temporary = Path(filename)
                with os.fdopen(descriptor, "wb") as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
                        archive.addfile(_tar_info("manifest.json", len(manifest)), io.BytesIO(manifest))
                        for name in sorted(files):
                            content = database_file if name == "analytics.sqlite3" else io.BytesIO(payloads[name])
                            archive.addfile(_tar_info(name, files[name]["size"]), content)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.link(temporary, output)  # no-overwrite commit point
                temporary.unlink()
                temporary = None
                try:
                    _fsync_dir(output.parent)
                except OSError:
                    pass  # committed; do not falsely report that no file exists
            result_summary = _summary(config, info)
    except BridgeError as error:
        failure = error.code if error.code in {"runtime_busy", "backup_exists", "backup_unsafe_path"} else "backup_invalid"
    except FileExistsError:
        failure = "backup_exists"
    except OSError:
        failure = "backup_invalid"
    except Exception:
        failure = "backup_failed"
    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
    if failure is not None:
        raise BridgeError(failure)
    return result_summary


def _manifest(data):
    value = _json_read(data)
    if set(value) != _MANIFEST_KEYS or value["format"] != FORMAT or type(value["version"]) is not int:
        _fail()
    if value["version"] != VERSION:
        _fail("backup_version_unsupported")
    _tenant(value["tenant"])
    mode = value["mode"]
    if type(mode) is not str or mode not in _MODES:
        _fail()
    expected = _BASE | _BINDING_FILES[mode]
    files = value["files"]
    if type(files) is not dict or set(files) != expected:
        _fail()
    for name, entry in files.items():
        maximum = MAX_DATABASE if name == "analytics.sqlite3" else 32 if name == "identity.key" else MAX_METADATA
        if (type(entry) is not dict or set(entry) != {"size", "sha256"}
                or type(entry["size"]) is not int or not 0 <= entry["size"] <= maximum
                or name == "identity.key" and entry["size"] != 32
                or type(entry["sha256"]) is not str or len(entry["sha256"]) != 64
                or any(char not in "0123456789abcdef" for char in entry["sha256"])):
            _fail()
    return value


def _preflight_tar(stream, archive_size):
    """Inspect raw bounded headers before tarfile can process PAX/GNU bodies."""
    allowed = _BASE | {
        "manifest.json", "manual.json", "worker.json", "b24.json", "onec.json",
        "getcourse.json", "moysklad.json", "retailcrm.json", "yclients.json", "megaplan.json",
    }
    seen, offset = set(), 0
    while True:
        stream.seek(offset)
        header = stream.read(512)
        if len(header) != 512:
            _fail()
        if not any(header):
            stream.seek(offset)
            if archive_size - offset > MAX_TRAILER:
                _fail()
            trailer = stream.read(MAX_TRAILER + 1)
            if len(trailer) < 1024 or any(trailer) or not seen:
                _fail()
            break
        if (header[156:157] != tarfile.REGTYPE or any(header[157:257])
                or header[257:263] != b"ustar\x00" or header[263:265] != b"00"
                or any(header[345:500])):
            _fail()
        try:
            name = header[:100].split(b"\x00", 1)[0].decode("ascii")
            raw_size = header[124:136].strip(b"\x00 ")
            if not raw_size or any(char not in b"01234567" for char in raw_size):
                _fail()
            size = int(raw_size, 8)
        except (ValueError, UnicodeError):
            _fail()
        maximum = MAX_DATABASE if name == "analytics.sqlite3" else 32 if name == "identity.key" else MAX_METADATA
        if (name not in allowed or name in seen or len(seen) >= 7
                or not seen and name != "manifest.json" or not 0 <= size <= maximum):
            _fail()
        seen.add(name)
        data_end = offset + 512 + size
        next_offset = offset + 512 + ((size + 511)//512)*512
        if next_offset > archive_size - 1024:
            _fail()
        stream.seek(data_end)
        if any(stream.read(next_offset - data_end)):
            _fail()
        offset = next_offset
    stream.seek(0)


def _member(member, expected_offset):
    if (member is None or member.type != tarfile.REGTYPE or member.pax_headers
            or member.offset != expected_offset or member.offset_data != expected_offset + 512
            or member.mode != 0o600 or member.linkname or member.size < 0):
        _fail()
    return member.offset_data + ((member.size + 511)//512)*512


def _write_member(archive, member, path, expected):
    if member.size != expected["size"]:
        _fail()
    digest = hashlib.sha256()
    remaining = member.size
    source = archive.extractfile(member)
    if source is None:
        _fail()
    with source, path.open("xb") as target:
        os.fchmod(target.fileno(), 0o600)
        while remaining:
            chunk = source.read(min(65536, remaining))
            if not chunk:
                _fail()
            target.write(chunk)
            digest.update(chunk)
            remaining -= len(chunk)
        target.flush()
        os.fsync(target.fileno())
    if digest.hexdigest() != expected["sha256"]:
        _fail()


def _rename_no_replace(source, destination):
    # Python's os.rename may replace an existing empty directory. Linux
    # renameat2 gives a single atomic no-overwrite publication operation.
    library = ctypes.CDLL(None, use_errno=True)
    function = getattr(library, "renameat2", None)
    if function is None:
        _fail("backup_publish_failed")
    function.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    function.restype = ctypes.c_int
    result = function(-100, os.fsencode(source), -100, os.fsencode(destination), 1)
    if result:
        code = ctypes.get_errno()
        if code in {errno.EEXIST, errno.ENOTEMPTY}:
            _fail("backup_destination_exists")
        _fail("backup_publish_failed")


def restore_tenant(backup: Path, destination: Path, *, expected_tenant: str | None = None,
                   expected_mode: str | None = None) -> dict:
    staging = None
    failure = None
    result_summary = None
    try:
        backup, destination = Path(backup), Path(destination)
        if expected_tenant is not None:
            _tenant(expected_tenant)
        if expected_mode is not None and (type(expected_mode) is not str or expected_mode not in _MODES):
            _fail("backup_binding_mismatch")
        _directory(backup.parent)
        _directory(destination.parent)
        if _present(destination):
            _fail("backup_destination_exists")
        with _read_file(backup, MAX_ARCHIVE) as (stream, archive_size):
            if archive_size % 512 or archive_size < 2048:
                _fail()
            _preflight_tar(stream, archive_size)
            with tarfile.open(fileobj=stream, mode="r:") as archive:
                first = archive.next()
                offset = _member(first, 0)
                if first.name != "manifest.json" or not 1 <= first.size <= MAX_METADATA:
                    _fail()
                with archive.extractfile(first) as manifest_file:
                    manifest = _manifest(manifest_file.read(MAX_METADATA + 1))
                tenant = manifest["tenant"]
                staging = Path(tempfile.mkdtemp(prefix=f".{destination.name}.restore-", dir=destination.parent))
                private = staging/"private"/tenant
                private.mkdir(parents=True, mode=0o700)
                (staging/"private").chmod(0o700)
                (staging/"analytics").mkdir(mode=0o700)
                seen = set()
                for member in archive:
                    # TarFile iteration starts with the already-read first file.
                    if member is first:
                        continue
                    offset = _member(member, offset)
                    name = member.name
                    if name not in manifest["files"] or name in seen:
                        _fail()
                    seen.add(name)
                    path = staging/"analytics"/f"{tenant}.sqlite3" if name == "analytics.sqlite3" else private/name
                    _write_member(archive, member, path, manifest["files"][name])
                if seen != set(manifest["files"]):
                    _fail()
                stream.seek(offset)
                trailer = stream.read(MAX_TRAILER + 1)
                if len(trailer) < 1024 or any(trailer):
                    _fail()
            config, values, info = _metadata(staging, tenant, archived_mode=manifest["mode"], restoring=True)
            if (expected_tenant is not None and config["tenant"] != expected_tenant
                    or expected_mode is not None and config["mode"] != expected_mode):
                _fail("backup_binding_mismatch")
            if config["mode"] in _AUTH_REQUIRED_MODES:
                saved = values["runtime-status.json"]
                saved.update(phase="waiting_authorization", next_attempt=None, last_error=None)
                write_private_json(private/"runtime-status.json", saved)
            for directory in (private, staging/"private", staging/"analytics", staging):
                _fsync_dir(directory)
            _rename_no_replace(staging, destination)
            staging = None
            try:
                _fsync_dir(destination.parent)
            except OSError:
                pass
            result_summary = _summary(config, info)
    except BridgeError as error:
        allowed_codes = {"backup_destination_exists", "backup_version_unsupported",
                         "backup_unsafe_path", "backup_publish_failed", "backup_binding_mismatch"}
        failure = error.code if error.code in allowed_codes else "backup_invalid"
    except Exception:
        failure = "backup_invalid"
    finally:
        if staging is not None:
            try:
                shutil.rmtree(staging)
            except OSError:
                pass
    if failure is not None:
        raise BridgeError(failure)
    return result_summary
