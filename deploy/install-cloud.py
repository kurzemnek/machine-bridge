#!/usr/bin/env python3
"""Install an offline, dedicated Docker deployment; never alter existing state."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import re
import shutil
import stat
import sys
from urllib.parse import urlsplit

from cloud_control import (VERSION, MARKER, CloudError, atomic_json, configuration,
                           synchronize_configuration, control_lock, run, compose_args, helper_args, mount, fail)

FILES = {"install-cloud.py", "cloud_control.py", "ssh_access.py", "README.txt", "release.json", "image.tar"}
MAX_BUNDLE_FILE = 512 * 1024 * 1024


def regular(path, *, maximum=MAX_BUNDLE_FILE, private=False):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > maximum
            or private and info.st_mode & 0o077):
        fail("cloud_bundle_invalid")
    return info


def digest(path):
    regular(path)
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def verify_bundle(bundle):
    regular(bundle / "SHA256SUMS", maximum=4096)
    manifest = {}
    for line in (bundle / "SHA256SUMS").read_text().splitlines():
        checksum, name = line.split("  ")
        if name not in FILES or name in manifest or not re.fullmatch(r"[0-9a-f]{64}", checksum):
            fail("cloud_bundle_invalid")
        manifest[name] = checksum
    if set(manifest) != FILES or any(digest(bundle / name) != checksum for name, checksum in manifest.items()):
        fail("cloud_bundle_invalid")
    release = json.loads((bundle / "release.json").read_bytes())
    if (set(release) != {"version", "image_id", "architecture"} or release["version"] != VERSION
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", release["image_id"])
            or release["architecture"] != "amd64" or platform.machine() != "x86_64"):
        fail("cloud_platform_unsupported")
    return release, manifest


def origin(value):
    if value is None: return None
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.path or parsed.query or parsed.fragment or parsed.netloc != parsed.netloc.lower()
            or len(value) > 256 or any(ord(c) < 33 or ord(c) > 126 for c in value)):
        fail("cloud_configuration_invalid")
    parsed.port
    return value


def install(prefix, *, tenant="pilot", mode="manual", port=8766, auth_origin=None,
            ssh_target=None, authorize_ssh=False, start=False, restore=None, bundle=None):
    bundle = Path(bundle) if bundle else Path(__file__).absolute().parent
    release, manifest = verify_bundle(bundle)
    prefix = Path(os.path.abspath(os.path.expanduser(str(prefix))))
    if any(path.is_symlink() for path in [prefix, *prefix.parents]) or any(c in str(prefix) for c in "\n\r\x00,"):
        fail("cloud_prefix_invalid")
    if (not re.fullmatch(r"[a-z][a-z0-9_-]{0,47}", tenant) or mode not in {"demo", "manual", "live"}
            or type(port) is not int or not 1024 <= port <= 65535
            or ssh_target is not None and not re.fullmatch(r"[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+", ssh_target)
            or authorize_ssh and ssh_target is None):
        fail("cloud_configuration_invalid")
    auth_origin = origin(auth_origin)
    if mode == "live" and auth_origin is None:
        fail("cloud_authorization_service_required")
    username = pwd.getpwuid(os.getuid()).pw_name
    if ssh_target is not None and ssh_target.split("@", 1)[0] != username:
        fail("cloud_ssh_account_mismatch")
    compose_version = run(["docker", "compose", "version", "--short"]).decode().strip()
    match = re.match(r"v?(\d+)\.(\d+)", compose_version)
    if not match or tuple(map(int, match.groups())) < (2, 20): fail("cloud_compose_required")
    if prefix.exists():
        _, existing = configuration(prefix)
        expected = {"tenant": tenant, "mode": mode, "port": port, "auth_origin": auth_origin,
                    "ssh_target": ssh_target, "image_id": release["image_id"]}
        if restore or any(existing[k] != v for k, v in expected.items()): fail("cloud_existing_prefix_refused")
        for name in ("cloud_control.py", "ssh_access.py"):
            if digest(prefix / name) != manifest[name]: fail("cloud_existing_prefix_refused")
        with control_lock(prefix):
            synchronize_configuration(prefix, existing)
            if start: run([*compose_args(prefix), "up", "-d", "processor"])
        return {"ok": True, "installed": True, "unchanged": True, "started": start}
    # The image is loaded from this verified local archive; no pip or pull here.
    run(["docker", "load", "--input", str(bundle / "image.tar")], timeout=120)
    loaded = json.loads(run(["docker", "image", "inspect", release["image_id"]]))
    if len(loaded) != 1 or loaded[0]["Id"] != release["image_id"] or loaded[0]["Architecture"] != "amd64":
        fail("cloud_image_invalid")
    uid, gid = os.getuid(), os.getgid()
    if uid == 0:
        uid = gid = 10001
        try: pwd.getpwuid(uid)
        except KeyError: pass
        else: fail("cloud_runtime_uid_in_use")
    prefix.parent.mkdir(parents=True, exist_ok=True)
    prefix.mkdir(mode=0o700)
    if os.geteuid() == 0: os.chown(prefix, uid, gid)
    for name in ["share", "backups"] + ([] if restore else ["state"]):
        path = prefix / name; path.mkdir(mode=0o700)
        if os.geteuid() == 0: os.chown(path, uid, gid)
    for name in ("cloud_control.py", "ssh_access.py", "README.txt"):
        shutil.copyfile(bundle / name, prefix / name)
        os.chmod(prefix / name, 0o600)
        if os.geteuid() == 0: os.chown(prefix / name, uid, gid)
    value = {"format": "machine-bridge.cloud", "version": VERSION, "image_id": release["image_id"],
             "tenant": tenant, "mode": mode, "port": port, "uid": uid, "gid": gid,
             "state_directory": "state", "auth_origin": auth_origin, "ssh_target": ssh_target}
    if restore:
        restore = Path(restore).absolute()
        regular(restore, private=True)
        if restore.parent.is_symlink() or restore.parent.stat().st_mode & 0o077: fail("cloud_backup_private_directory_required")
        target = prefix / "backups/latest.tar"
        shutil.copyfile(restore, target); target.chmod(0o600)
        if os.geteuid() == 0: os.chown(target, uid, gid)
        run([*helper_args(value), *mount(prefix, "/recovery"), *mount(prefix / "backups", "/backups", True),
             value["image_id"], "backup-restore", "--file", "/backups/latest.tar", "--state", "/recovery/state",
             "--tenant", tenant, "--mode", mode], timeout=60, json_output=True)
    if ssh_target:
        from ssh_access import prepare_access
        keys = Path.home() / ".ssh/authorized_keys" if authorize_ssh else None
        prepare_access(prefix, [sys.executable, str(prefix / "cloud_control.py"), "--prefix", str(prefix), "mcp"], authorized_keys=keys)
    atomic_json(prefix / MARKER, value, uid=uid, gid=gid)
    synchronize_configuration(prefix, value)
    if start: run([*compose_args(prefix), "up", "-d", "processor"])
    return {"ok": True, "installed": True, "unchanged": False, "started": start,
            "mode": mode, "ssh_key_prepared": ssh_target is not None, "ssh_authorized": authorize_ssh,
            "mcp_sdk_in_image": True}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Install Машинный мост on own Docker resources")
    parser.add_argument("--prefix", type=Path, required=True)
    parser.add_argument("--tenant", default="pilot")
    parser.add_argument("--mode", choices=["demo", "manual", "live"], default="manual")
    parser.add_argument("--port", type=int, default=8766)
    parser.add_argument("--auth-origin")
    parser.add_argument("--ssh-target")
    parser.add_argument("--authorize-ssh", action="store_true")
    parser.add_argument("--restore", type=Path)
    parser.add_argument("--start", action="store_true")
    args = parser.parse_args(argv)
    try:
        print(json.dumps(install(args.prefix, tenant=args.tenant, mode=args.mode, port=args.port,
                                 auth_origin=args.auth_origin, ssh_target=args.ssh_target, authorize_ssh=args.authorize_ssh,
                                 restore=args.restore, start=args.start)))
        return 0
    except CloudError as error:
        print(json.dumps({"ok": False, "error": str(error)}), file=sys.stderr)
    except Exception:
        print('{"ok":false,"error":"cloud_install_failed"}', file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
