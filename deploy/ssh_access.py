"""Prepare an analyst SSH key restricted to one fixed MCP command.

No SSH server/account changes happen unless an authorized_keys path is supplied
explicitly. This module never reads an existing private key or logs key material.
"""
from __future__ import annotations

import base64
import binascii
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import tempfile
import unicodedata

MAX_AUTHORIZED_BYTES = 1024 * 1024
MAX_COMMAND_BYTES = 4096
MAX_LINE_BYTES = 8192
_COMMENT = "machine-bridge-analyst"
_NAMES = ("analyst-access", "analyst-access.pub", "authorized-key.txt")


class CloudSSHError(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def _fail(code="cloud_ssh_invalid"):
    raise CloudSSHError(code)


def _text(value):
    if (type(value) is not str or not value
            or any(unicodedata.category(char).startswith("C") for char in value)):
        _fail()
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeError:
        _fail()
    return value


def _directory(path):
    path = Path(path)
    _text(str(path))
    if ".." in path.parts:
        _fail()
    descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for component in path.absolute().parts[1:]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                            dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        info = os.fstat(descriptor)
        if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700:
            _fail()
    finally:
        os.close(descriptor)


def _regular(descriptor, maximum):
    info = os.fstat(descriptor)
    if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1 or not 0 <= info.st_size <= maximum):
        _fail("cloud_ssh_authorization_invalid")
    return info


def _command(command):
    if type(command) is not list or not 1 <= len(command) <= 32:
        _fail()
    for argument in command:
        _text(argument)
    shell_command = shlex.join(command)
    if len(shell_command.encode()) > MAX_COMMAND_BYTES:
        _fail()
    return shell_command


def _public(data):
    try:
        if type(data) is not bytes or len(data) > 4096:
            _fail("cloud_ssh_keygen_failed")
        lines = data.decode("ascii").splitlines()
        if len(lines) != 1:
            _fail("cloud_ssh_keygen_failed")
        fields = lines[0].split()
        if len(fields) != 3 or fields[0] != "ssh-ed25519" or fields[2] != _COMMENT:
            _fail("cloud_ssh_keygen_failed")
        binary = base64.b64decode(fields[1], validate=True)
        if (len(binary) != 51 or binary[:15] != b"\x00\x00\x00\x0bssh-ed25519"
                or binary[15:19] != b"\x00\x00\x00\x20"):
            _fail("cloud_ssh_keygen_failed")
        return " ".join(fields)
    except (ValueError, UnicodeError, binascii.Error):
        _fail("cloud_ssh_keygen_failed")


def _forced_line(public, shell_command):
    escaped = shell_command.replace("\\", "\\\\").replace('"', '\\"')
    options = ('restrict,command="' + escaped + '",no-agent-forwarding,no-port-forwarding,'
               'no-pty,no-user-rc,no-X11-forwarding')
    line = (options + " " + public + "\n").encode("utf-8")
    if len(line) > MAX_LINE_BYTES:
        _fail()
    return line


def _fsync_dir(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


@contextmanager
def _authorization_lock(parent):
    descriptor = os.open(parent/".machine-bridge-authorized.lock",
                         os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        _regular(descriptor, 0)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            _fail("cloud_ssh_busy")
        yield
    finally:
        os.close(descriptor)


def _append_authorized(path, line):
    try:
        return _append_authorized_locked(path, line)
    except CloudSSHError:
        raise
    except Exception:
        raise CloudSSHError("cloud_ssh_authorization_failed") from None


def _append_authorized_locked(path, line):
    """Append exactly once under a bounded private-directory lock.

    The old file remains byte-for-byte unchanged on any pre-publication failure.
    There is no shell execution and existing key lines are never interpreted.
    """
    path = Path(path)
    _text(str(path))
    if path.name == ".machine-bridge-authorized.lock":
        _fail("cloud_ssh_authorization_invalid")
    _directory(path.parent)
    if (type(line) is not bytes or not line.endswith(b"\n") or line.count(b"\n") != 1
            or b"\r" in line or len(line) > MAX_LINE_BYTES):
        _fail("cloud_ssh_authorization_invalid")
    temporary = None
    with _authorization_lock(path.parent):
        original_info = None
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            existing = b""
        else:
            with os.fdopen(descriptor, "rb") as stream:
                original_info = _regular(stream.fileno(), MAX_AUTHORIZED_BYTES)
                existing = stream.read(MAX_AUTHORIZED_BYTES + 1)
            if len(existing) > MAX_AUTHORIZED_BYTES:
                _fail("cloud_ssh_authorization_invalid")
        if line.rstrip(b"\n") in existing.splitlines():
            return False
        value = existing + (b"\n" if existing and not existing.endswith(b"\n") else b"") + line
        if len(value) > MAX_AUTHORIZED_BYTES:
            _fail("cloud_ssh_authorization_invalid")
        try:
            descriptor, filename = tempfile.mkstemp(prefix=".authorized-", dir=path.parent)
            temporary = Path(filename)
            with os.fdopen(descriptor, "wb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(value)
                stream.flush()
                os.fsync(stream.fileno())
            if original_info is None:
                os.link(temporary, path)  # no overwrite if another owner created it
                temporary.unlink()
                temporary = None
            else:
                current = path.lstat()
                if (current.st_dev, current.st_ino) != (original_info.st_dev, original_info.st_ino):
                    _fail("cloud_ssh_busy")
                os.replace(temporary, path)
                temporary = None
            try:
                _fsync_dir(path.parent)
            except OSError:
                pass  # the atomic update is already committed
            return True
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)


def prepare_access(prefix: Path, command: list[str], *, authorized_keys: Path | None = None) -> dict:
    staging = None
    published = []
    succeeded = False
    try:
        prefix = Path(prefix)
        _directory(prefix)
        shell_command = _command(command)
        for name in _NAMES:
            path = prefix/name
            if path.exists() or path.is_symlink():
                _fail("cloud_ssh_exists")
        if authorized_keys is not None:
            authorized_keys = Path(authorized_keys)
            _text(str(authorized_keys))
            _directory(authorized_keys.parent)
            if authorized_keys.absolute() in {(prefix/name).absolute() for name in _NAMES}:
                _fail()
        executable = shutil.which("ssh-keygen")
        if executable is None:
            _fail("cloud_ssh_keygen_missing")
        staging = Path(tempfile.mkdtemp(prefix=".analyst-key-", dir=prefix))
        key = staging/"analyst-access"
        result = subprocess.run([executable, "-q", "-t", "ed25519", "-N", "", "-C", _COMMENT,
                                 "-f", str(key)], stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=20, check=False, umask=0o077)
        if result.returncode:
            _fail("cloud_ssh_keygen_failed")
        for name in _NAMES[:2]:
            path = staging/name
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(descriptor, "rb") as stream:
                if _regular(stream.fileno(), 16384).st_size == 0:
                    _fail("cloud_ssh_keygen_failed")
                if name.endswith(".pub"):
                    public = _public(stream.read(4097))
                os.fsync(stream.fileno())
        line = _forced_line(public, shell_command)
        line_path = staging/"authorized-key.txt"
        descriptor = os.open(line_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(line)
            stream.flush()
            os.fsync(stream.fileno())
        for name in _NAMES:
            source, target = staging/name, prefix/name
            os.link(source, target)  # atomic no-overwrite for every generated file
            published.append((target, source.stat().st_dev, source.stat().st_ino))
        _fsync_dir(prefix)
        added = _append_authorized(authorized_keys, line) if authorized_keys is not None else False
        succeeded = True
        return {"ok": True, "key_type": "ed25519", "forced_command": True,
                "authorized": authorized_keys is not None, "authorization_added": added}
    except CloudSSHError:
        raise
    except FileExistsError:
        raise CloudSSHError("cloud_ssh_exists") from None
    except Exception:
        raise CloudSSHError("cloud_ssh_failed") from None
    finally:
        if not succeeded:
            for path, device, inode in reversed(published):
                try:
                    current = path.lstat()
                    if (current.st_dev, current.st_ino) == (device, inode):
                        path.unlink()
                except OSError:
                    pass
        if staging is not None:
            try:
                shutil.rmtree(staging)
            except OSError:
                pass
