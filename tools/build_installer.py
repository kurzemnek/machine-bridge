#!/usr/bin/env python3
"""Build the explicit public offline installer bundle, without pip or a network."""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import tarfile
import tempfile
import zipfile

VERSION = "0.8.0"
BUNDLE_NAME = "machine-bridge-" + VERSION + "-linux"
MAX_SOURCE_FILE = 4 * 1024 * 1024
MAX_PUBLIC_BYTES = 32 * 1024 * 1024
_MODULE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\.py\Z")
_DATA = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*\.(?:json|html|css|js|csv)\Z")


class BuildError(Exception):
    pass


def _read_regular(path):
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_SOURCE_FILE:
            raise BuildError("installer_source_invalid")
        with path.open("rb") as stream:
            value = stream.read(MAX_SOURCE_FILE + 1)
        if len(value) > MAX_SOURCE_FILE:
            raise BuildError("installer_source_invalid")
        return value
    except OSError:
        raise BuildError("installer_source_invalid") from None


def _directory(path):
    try:
        if not stat.S_ISDIR(path.lstat().st_mode):
            raise BuildError("installer_source_invalid")
    except OSError:
        raise BuildError("installer_source_invalid") from None


def _zipapp(root):
    package = root / "src" / "machine_bridge"
    _directory(root / "src")
    _directory(package)
    _directory(package / "data")
    entries = {"__main__.py": b"from machine_bridge.cli import main\nraise SystemExit(main())\n"}
    # Only these two direct levels are examined. Never recurse into the checkout,
    # a state directory, hidden files, dependency trees, or source subdirectories.
    for directory, pattern, prefix in [(package, _MODULE, "machine_bridge/"),
                                       (package / "data", _DATA, "machine_bridge/data/")]:
        for path in sorted(directory.iterdir()):
            if pattern.fullmatch(path.name):
                entries[prefix + path.name] = _read_regular(path)
    if "machine_bridge/cli.py" not in entries or "machine_bridge/__init__.py" not in entries:
        raise BuildError("installer_source_invalid")
    if sum(map(len, entries.values())) > MAX_PUBLIC_BYTES:
        raise BuildError("installer_source_too_large")
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, payload in sorted(entries.items()):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            archive.writestr(info, payload)
    return output.getvalue()


def build(output, *, source_root=None):
    root = Path(source_root) if source_root is not None else Path(__file__).resolve().parents[1]
    output = Path(output)
    _directory(root / "installer")
    bundle = {
        "install.py": _read_regular(root / "installer" / "install.py"),
        "README.txt": _read_regular(root / "installer" / "README.txt"),
        "requirements-mcp.lock": _read_regular(root / "requirements-mcp.lock"),
        "machine-bridge.pyz": _zipapp(root),
    }
    sums = "".join(hashlib.sha256(payload).hexdigest() + "  " + name + "\n"
                   for name, payload in sorted(bundle.items()))
    bundle["SHA256SUMS"] = sums.encode("ascii")
    temporary = None
    try:
        output.mkdir(parents=True, exist_ok=True)
        _directory(output)
        descriptor, temporary = tempfile.mkstemp(prefix=".bridge-bundle-", dir=output)
        with os.fdopen(descriptor, "wb") as raw:
            with gzip.GzipFile(fileobj=raw, mode="wb", filename="", mtime=0) as zipped:
                with tarfile.open(fileobj=zipped, mode="w") as archive:
                    for name, payload in sorted(bundle.items()):
                        info = tarfile.TarInfo(BUNDLE_NAME + "/" + name)
                        info.size, info.mode, info.mtime = len(payload), 0o644, 0
                        archive.addfile(info, io.BytesIO(payload))
            raw.flush()
            os.fsync(raw.fileno())
        artifact = output / (BUNDLE_NAME + ".tar.gz")
        os.replace(temporary, artifact)
        temporary = None
        artifact.chmod(0o644)
        return {"ok": True, "artifact": str(artifact.absolute()),
                "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest()}
    except OSError:
        raise BuildError("installer_build_failed") from None
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass


def main(argv=None):
    parser = argparse.ArgumentParser(description="Build the public offline Linux installer")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        print(json.dumps(build(args.output)))
        return 0
    except BuildError as error:
        print(json.dumps({"ok": False, "error": str(error)}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
