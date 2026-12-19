#!/usr/bin/env python3
"""Offline installer for a dedicated, private Linux prefix; no pip or services."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import stat
import sys
import tempfile

VERSION = "0.8.0"
MAX_FILE = 64 * 1024 * 1024
MARKER = ".machine-bridge-install.json"
PUBLIC_FILES = {"install.py", "machine-bridge.pyz", "README.txt", "requirements-mcp.lock"}


class InstallError(Exception):
    pass


def _regular(path, *, private=False):
    try:
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > MAX_FILE
                or (private and info.st_mode & 0o077)):
            raise InstallError("installer_file_invalid")
        with path.open("rb") as stream:
            value = stream.read(MAX_FILE + 1)
        if len(value) > MAX_FILE:
            raise InstallError("installer_file_invalid")
        return value
    except OSError:
        raise InstallError("installer_file_invalid") from None


def _directory(path):
    try:
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077:
            raise InstallError("installer_prefix_invalid")
    except OSError:
        raise InstallError("installer_prefix_invalid") from None


def _verify_bundle(directory):
    raw = _regular(directory / "SHA256SUMS")
    if len(raw) > 4096:
        raise InstallError("installer_checksum_invalid")
    try:
        manifest = {}
        for line in raw.decode("ascii").splitlines():
            digest, name = line.split("  ")
            if (not re.fullmatch(r"[0-9a-f]{64}", digest)
                    or name not in PUBLIC_FILES or name in manifest):
                raise ValueError
            manifest[name] = digest
        if set(manifest) != PUBLIC_FILES:
            raise ValueError
    except (ValueError, UnicodeError):
        raise InstallError("installer_checksum_invalid") from None
    payloads = {name: _regular(directory / name) for name in PUBLIC_FILES}
    if any(hashlib.sha256(payloads[name]).hexdigest() != manifest[name] for name in PUBLIC_FILES):
        raise InstallError("installer_checksum_invalid")
    return payloads, manifest


def _write_atomic(path, value, mode):
    temporary = None
    try:
        descriptor, temporary = tempfile.mkstemp(prefix=".install-", dir=path.parent)
        with os.fdopen(descriptor, "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        temporary = None
        directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except OSError:
        raise InstallError("installer_write_failed") from None
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass


def _launchers(prefix, interpreter):
    command = "exec " + shlex.quote(interpreter) + " -I " + shlex.quote(str(prefix / "app" / "machine-bridge.pyz"))
    launcher = "#!/bin/sh\n" + command + ' "$@"\n'
    demo = ("#!/bin/sh\nexec " + shlex.quote(str(prefix / "bin" / "machine-bridge"))
            + " setup --state " + shlex.quote(str(prefix / "state"))
            + ' --tenant demo --mode demo --open-browser "$@"\n')
    manual = ("#!/bin/sh\nexec " + shlex.quote(str(prefix / "bin" / "machine-bridge"))
              + " setup --state " + shlex.quote(str(prefix / "state"))
              + ' --tenant manual --mode manual --open-browser "$@"\n')
    return {"machine-bridge": launcher.encode(), "start-demo": demo.encode(), "start-manual": manual.encode()}


def _existing(prefix, payloads, manifest):
    _directory(prefix)
    try:
        marker = json.loads(_regular(prefix / MARKER, private=True))
        if (not isinstance(marker, dict) or set(marker) != {"version", "artifact_sha256", "python", "prefix"}
                or marker["version"] != VERSION or marker["prefix"] != str(prefix)
                or marker["artifact_sha256"] != manifest["machine-bridge.pyz"]
                or not isinstance(marker["python"], str) or not os.path.isabs(marker["python"])):
            raise ValueError
        expected_root = {"app", "bin", "state", MARKER, "README.txt", "requirements-mcp.lock"}
        if {entry.name for entry in prefix.iterdir()} != expected_root:
            raise ValueError
        for directory in ("app", "bin", "state"):
            _directory(prefix / directory)
        if {entry.name for entry in (prefix / "app").iterdir()} != {"machine-bridge.pyz"}:
            raise ValueError
        if {entry.name for entry in (prefix / "bin").iterdir()} != {"machine-bridge", "start-demo", "start-manual"}:
            raise ValueError
        installed = {"machine-bridge.pyz": prefix / "app" / "machine-bridge.pyz",
                     "README.txt": prefix / "README.txt", "requirements-mcp.lock": prefix / "requirements-mcp.lock"}
        for name, path in installed.items():
            if _regular(path, private=True) != payloads[name]:
                raise ValueError
        for name, expected in _launchers(prefix, marker["python"]).items():
            path = prefix / "bin" / name
            if _regular(path, private=True) != expected or path.stat().st_mode & 0o777 != 0o700:
                raise ValueError
    except (InstallError, OSError, ValueError, TypeError, KeyError, UnicodeError):
        raise InstallError("installer_existing_prefix_refused") from None
    return {"ok": True, "installed": True, "unchanged": True, "prefix": str(prefix)}


def install(prefix, *, bundle_directory=None):
    if sys.version_info < (3, 11) or not sys.platform.startswith("linux"):
        raise InstallError("installer_python_linux_required")
    try:
        import fcntl  # noqa: F401 — worker locking requires POSIX.
        import sqlite3
        from zoneinfo import ZoneInfo
        ZoneInfo("UTC")
        ZoneInfo("Europe/Moscow")
        connection = sqlite3.connect(":memory:")
        connection.execute("SELECT 1")
        connection.close()
    except Exception:
        raise InstallError("installer_runtime_unavailable") from None
    directory = Path(bundle_directory) if bundle_directory is not None else Path(__file__).absolute().parent
    payloads, manifest = _verify_bundle(directory)
    # abspath preserves the user's requested path; resolve() would silently adopt
    # a symlink instead of rejecting it below. Launchers quote every path.
    prefix = Path(os.path.abspath(os.path.expanduser(str(prefix))))
    # Reject symlink ancestors for both fresh and existing installations.
    for ancestor in prefix.parents:
        if ancestor.is_symlink():
            raise InstallError("installer_prefix_invalid")
    if prefix.exists() or prefix.is_symlink():
        return _existing(prefix, payloads, manifest)
    try:
        prefix.parent.mkdir(parents=True, exist_ok=True)
        prefix.mkdir(mode=0o700)
        for name in ("app", "bin", "state"):
            (prefix / name).mkdir(mode=0o700)
    except OSError:
        raise InstallError("installer_prefix_invalid") from None
    interpreter = os.path.abspath(sys.executable)
    _write_atomic(prefix / "app" / "machine-bridge.pyz", payloads["machine-bridge.pyz"], 0o600)
    for name in ("README.txt", "requirements-mcp.lock"):
        _write_atomic(prefix / name, payloads[name], 0o600)
    for name, payload in _launchers(prefix, interpreter).items():
        _write_atomic(prefix / "bin" / name, payload, 0o700)
    marker = {"version": VERSION, "artifact_sha256": manifest["machine-bridge.pyz"],
              "python": interpreter, "prefix": str(prefix)}
    _write_atomic(prefix / MARKER, json.dumps(marker, sort_keys=True).encode(), 0o600)
    return {"ok": True, "installed": True, "unchanged": False, "prefix": str(prefix)}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Install Машинный мост locally, offline")
    parser.add_argument("--prefix", type=Path, default=Path.home() / ".local" / "share" / "machine-bridge")
    args = parser.parse_args(argv)
    try:
        print(json.dumps(install(args.prefix), ensure_ascii=True))
        return 0
    except InstallError as error:
        print(json.dumps({"ok": False, "error": str(error)}))
        return 2
    except (OSError, ValueError, TypeError):
        print('{"ok":false,"error":"installer_failed"}')
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
