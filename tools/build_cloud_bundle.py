#!/usr/bin/env python3
"""Build an explicit public image and offline cloud bundle in managed scratch."""
import argparse
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

VERSION = "0.8.0"
NAME = "machine-bridge-" + VERSION + "-cloud-linux-amd64"


def run(args, **kwargs):
    result = subprocess.run(args, check=True, **kwargs)
    return result.stdout


def build(work, output):
    root = Path(__file__).resolve().parents[1]
    work, output = Path(work).absolute(), Path(output).absolute()
    work.mkdir(mode=0o700, parents=True, exist_ok=True)
    if work.is_symlink() or work.stat().st_mode & 0o077:
        raise ValueError
    context = work / "image-context"
    context.mkdir(mode=0o700, exist_ok=True)
    if set(p.name for p in context.iterdir()) - {"Dockerfile", "requirements-mcp.lock", "machine-bridge.pyz"}:
        raise ValueError
    spec = importlib.util.spec_from_file_location("public_installer_builder", root / "tools/build_installer.py")
    builder = importlib.util.module_from_spec(spec); spec.loader.exec_module(builder)
    (context / "machine-bridge.pyz").write_bytes(builder._zipapp(root))
    os.chmod(context / "machine-bridge.pyz", 0o644)
    shutil.copyfile(root / "deploy/Dockerfile", context / "Dockerfile")
    os.chmod(context / "Dockerfile", 0o644)
    shutil.copyfile(root / "requirements-mcp.lock", context / "requirements-mcp.lock")
    os.chmod(context / "requirements-mcp.lock", 0o644)
    tag = "machine-bridge:" + VERSION
    run(["docker", "build", "--progress", "plain", "--tag", tag, str(context)])
    info = json.loads(run(["docker", "image", "inspect", tag], capture_output=True))[0]
    if info["Architecture"] != "amd64": raise ValueError
    payload = work / "bundle"
    payload.mkdir(mode=0o700, exist_ok=True)
    for name in ["install-cloud.py", "cloud_control.py", "ssh_access.py", "README.txt"]:
        source = root / "deploy" / name
        if source.is_symlink() or not source.is_file(): raise ValueError
        shutil.copyfile(source, payload / name)
    (payload / "release.json").write_text(json.dumps({"version": VERSION, "image_id": info["Id"], "architecture": "amd64"}, indent=2) + "\n")
    run(["docker", "image", "save", "--output", str(payload / "image.tar"), info["Id"]], capture_output=True)
    members = ["install-cloud.py", "cloud_control.py", "ssh_access.py", "README.txt", "release.json", "image.tar"]
    sums = []
    for name in members:
        value = hashlib.sha256()
        with (payload / name).open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""): value.update(chunk)
        sums.append(value.hexdigest() + "  " + name + "\n")
    (payload / "SHA256SUMS").write_text("".join(sums))
    output.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".cloud-release-", dir=output)
    try:
        with os.fdopen(descriptor, "wb") as raw:
            with gzip.GzipFile(fileobj=raw, filename="", mode="wb", mtime=0) as compressed:
                with tarfile.open(fileobj=compressed, mode="w") as archive:
                    for name in sorted([*members, "SHA256SUMS"]):
                        path = payload / name
                        info_file = tarfile.TarInfo(NAME + "/" + name)
                        info_file.size, info_file.mode, info_file.mtime = path.stat().st_size, 0o644, 0
                        with path.open("rb") as stream: archive.addfile(info_file, stream)
            raw.flush(); os.fsync(raw.fileno())
        artifact = output / (NAME + ".tar.gz")
        os.replace(temporary, artifact)
    finally:
        if os.path.exists(temporary): os.unlink(temporary)
    return {"ok": True, "artifact": str(artifact), "bytes": artifact.stat().st_size, "image_id": info["Id"],
            "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try: print(json.dumps(build(args.work, args.output)))
    except Exception:
        print('{"ok":false,"error":"cloud_bundle_build_failed"}')
        raise SystemExit(2) from None
