"""Small operator-only private JSON files; no source payloads or public logs."""

import json
import os
from pathlib import Path
import stat
import tempfile

from .errors import BridgeError

MAX_PRIVATE_FILE = 65536


def read_private_json(path: Path) -> dict:
    value = None
    failed = False
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077
                    or info.st_size > MAX_PRIVATE_FILE):
                raise ValueError
            data = stream.read(MAX_PRIVATE_FILE + 1)
        if len(data) > MAX_PRIVATE_FILE:
            raise ValueError
        def unique_pairs(pairs):
            result = {}
            for key, item in pairs:
                if key in result:
                    raise ValueError
                result[key] = item
            return result
        def invalid_constant(_):
            raise ValueError
        value = json.loads(data, object_pairs_hook=unique_pairs, parse_constant=invalid_constant)
        if not isinstance(value, dict):
            raise ValueError
    except (OSError, ValueError, UnicodeError, RecursionError):
        failed = True
    if failed:
        raise BridgeError("private_file_invalid")
    return value


def write_private_json(path: Path, value: dict, *, replace: bool = True) -> None:
    path = Path(path)
    temporary = None
    failed = False
    try:
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        info = path.parent.lstat()
        # Do not chmod an arbitrary pre-existing directory (e.g. /tmp).
        if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077 or path.is_symlink():
            raise ValueError
        data = json.dumps(value, ensure_ascii=True, allow_nan=False).encode()
        if len(data) > MAX_PRIVATE_FILE:
            raise ValueError
        fd, temporary = tempfile.mkstemp(prefix=".private-", dir=path.parent)
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if replace:
            os.replace(temporary, path)
        else:
            os.link(temporary, path)  # atomic create without clobbering
            os.unlink(temporary)
        temporary = None
        descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except (OSError, ValueError, TypeError):
        failed = True
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass
    if failed:
        raise BridgeError("private_file_write_failed")
