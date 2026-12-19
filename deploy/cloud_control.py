#!/usr/bin/env python3
"""Owner-only Docker controls. Never install this as an analyst tool."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

VERSION = "0.8.0"
MARKER = ".machine-bridge-cloud.json"
KEYS = {"format", "version", "image_id", "tenant", "mode", "port", "uid", "gid", "state_directory", "auth_origin", "ssh_target"}


class CloudError(Exception):
    pass


def fail(code="cloud_operation_failed"):
    raise CloudError(code) from None


def private_directory(path):
    info = path.lstat()
    if path.is_symlink() or not path.is_dir() or info.st_mode & 0o077:
        fail("cloud_prefix_invalid")


def atomic_json(path, value, *, uid=None, gid=None):
    descriptor, temporary = tempfile.mkstemp(prefix=".cloud-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            if uid is not None and os.geteuid() == 0:
                os.fchown(stream.fileno(), uid, gid)
            stream.write(json.dumps(value, ensure_ascii=True, indent=2).encode())
            stream.flush(); os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def configuration(prefix):
    prefix = Path(os.path.abspath(prefix))
    for path in [prefix, *prefix.parents]:
        if path.is_symlink(): fail("cloud_prefix_invalid")
    private_directory(prefix)
    marker = prefix / MARKER
    info = marker.lstat()
    if not marker.is_file() or marker.is_symlink() or info.st_mode & 0o077 or info.st_size > 65536:
        fail("cloud_prefix_invalid")
    value = json.loads(marker.read_bytes())
    if (type(value) is not dict or set(value) != KEYS or value["format"] != "machine-bridge.cloud"
            or value["version"] != VERSION or not re.fullmatch(r"sha256:[0-9a-f]{64}", value["image_id"])
            or not re.fullmatch(r"[a-z][a-z0-9_-]{0,47}", value["tenant"])
            or value["mode"] not in {"demo", "manual", "live"}
            or type(value["port"]) is not int or not 1024 <= value["port"] <= 65535
            or type(value["uid"]) is not int or not 1 <= value["uid"] < 2**31
            or type(value["gid"]) is not int or not 1 <= value["gid"] < 2**31
            or value["state_directory"] not in {"state", "restored-state"}
            or value["ssh_target"] is not None and not re.fullmatch(r"[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+", value["ssh_target"])):
        fail("cloud_configuration_invalid")
    for name in ("share", "backups"):
        private_directory(prefix / name)
    return prefix, value


def project_name(prefix):
    return "mb_" + hashlib.sha256(str(prefix).encode()).hexdigest()[:16]


def compose_configuration(prefix, value):
    def bind(source, target, readonly=False):
        return {"type": "bind", "source": str(source), "target": target,
                "read_only": readonly, "bind": {"create_host_path": False}}
    common = {"image": value["image_id"], "pull_policy": "never", "user": f'{value["uid"]}:{value["gid"]}',
              "read_only": True, "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
              "pids_limit": 64, "tmpfs": ["/tmp:rw,noexec,nosuid,size=64m,mode=1777"], "cpus": 1.0}
    command = ["cloud-serve", "--state", "/state", "--tenant", value["tenant"], "--mode", value["mode"],
               "--share", "/share", "--client-config", "/cloud/mcp-config.json", "--panel-port", str(value["port"])]
    if value["auth_origin"]:
        command.extend(["--auth-origin", value["auth_origin"]])
    processor = {**common, "command": command, "restart": "unless-stopped", "mem_limit": "512m",
                 "stop_signal": "SIGINT", "stop_grace_period": "20s",
                 "ports": [{"target": 8766, "published": str(value["port"]), "host_ip": "127.0.0.1", "protocol": "tcp"}],
                 "volumes": [bind(prefix / value["state_directory"], "/state"), bind(prefix / "share", "/share"),
                             bind(prefix / "mcp-config.json", "/cloud/mcp-config.json", True)],
                 "logging": {"driver": "json-file", "options": {"max-size": "20m", "max-file": "3", "compress": "true"}},
                 "healthcheck": {"test": ["CMD", "python", "-c", "import http.client; c=http.client.HTTPConnection('127.0.0.1',8766,timeout=3); c.request('GET','/',headers={'Host':'127.0.0.1:" + str(value["port"]) + "'}); assert c.getresponse().status==200; c.close()"],
                                 "interval": "30s", "timeout": "5s", "start_period": "10s", "retries": 3}}
    analyst = {**common, "command": ["mcp", "--database", "/analytics/analytics.sqlite3"],
               "profiles": ["tools"], "network_mode": "none", "mem_limit": "256m",
               "volumes": [bind(prefix / "share", "/analytics", True)], "logging": {"driver": "none"}}
    return {"name": project_name(prefix), "services": {"processor": processor, "analyst": analyst}}


def client_configuration(prefix, value):
    args = [str(prefix / "cloud_control.py"), "--prefix", str(prefix), "mcp"]
    if value["ssh_target"]:
        # This identity is separately authorized with a fixed forced command.
        # Never fall back to the owner's SSH agent or administrative keys.
        return {"mcpServers": {"machine-bridge": {"command": "ssh", "args": [
            "-F", "/dev/null", "-T", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
            "-o", "IdentityFile=none", "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=yes",
            "-i", "~/.ssh/machine-bridge-" + value["tenant"], "--", value["ssh_target"], "machine-bridge-mcp"]}}}
    return {"mcpServers": {"machine-bridge": {"command": "python3", "args": args}}}


def compose_args(prefix):
    return ["docker", "compose", "--ansi", "never", "--project-directory", str(prefix), "-f", str(prefix / "compose.json")]


def run(args, *, timeout=60, json_output=False):
    result = subprocess.run(args, capture_output=True, timeout=timeout)
    if result.returncode:
        fail()
    return json.loads(result.stdout) if json_output else result.stdout


def synchronize_configuration(prefix, value):
    atomic_json(prefix / "compose.json", compose_configuration(prefix, value), uid=value["uid"], gid=value["gid"])
    atomic_json(prefix / "mcp-config.json", client_configuration(prefix, value), uid=value["uid"], gid=value["gid"])


def verify_compose(prefix, value):
    # Refuse edited/stale service privileges before the reader enters Docker.
    descriptor = os.open(prefix / "compose.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o077
                or info.st_size > 65536):
            fail("cloud_compose_invalid")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            if json.load(stream) != compose_configuration(prefix, value):
                fail("cloud_compose_invalid")
    finally:
        os.close(descriptor)


@contextmanager
def control_lock(prefix):
    descriptor = os.open(prefix / ".control.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try: fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError: fail("cloud_busy")
        yield
    finally:
        os.close(descriptor)


def helper_args(value):
    return ["docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges:true", "--pids-limit", "64", "--memory", "512m",
            "--log-driver", "none", "--user", f'{value["uid"]}:{value["gid"]}',
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m,mode=1777"]


def mount(source, target, readonly=False):
    # Docker --mount has no escaping for commas; reject rather than reinterpret.
    if "," in str(source): fail("cloud_prefix_invalid")
    return ["--mount", f'type=bind,src={source},dst={target}' + (",readonly" if readonly else "")]


def create_backup(prefix, value):
    candidate = prefix / "backups/.candidate.tar"
    if candidate.exists() or candidate.is_symlink(): fail("cloud_backup_incomplete")
    run([*helper_args(value), *mount(prefix / value["state_directory"], "/state"),
         *mount(prefix / "backups", "/backups"), value["image_id"], "backup-create", "--state", "/state",
         "--tenant", value["tenant"], "--out", "/backups/.candidate.tar"], timeout=60, json_output=True)
    latest, previous = prefix / "backups/latest.tar", prefix / "backups/previous.tar"
    for path in (latest, previous):
        if path.is_symlink() or path.exists() and (not path.is_file() or path.stat().st_mode & 0o077):
            fail("cloud_backup_incomplete")
    if latest.exists(): os.replace(latest, previous)
    os.replace(candidate, latest)
    return {"ok": True, "backup": "backups/latest.tar", "retained_slots": 2, "contains_private_key": True, "contains_oauth_tokens": False}


def restore_backup(prefix, value, source):
    destination = prefix / "restored-state"
    if destination.exists() or destination.is_symlink(): fail("cloud_restore_destination_exists")
    backup = prefix / "backups" / (source + ".tar")
    if backup.is_symlink() or not backup.is_file(): fail("cloud_backup_missing")
    was_running = bool(run([*compose_args(prefix), "ps", "-q", "processor"]).strip())
    run([*compose_args(prefix), "stop", "processor"])
    try:
        result = run([*helper_args(value), *mount(prefix, "/recovery"), *mount(prefix / "backups", "/backups", True),
                      value["image_id"], "backup-restore", "--file", "/backups/" + source + ".tar", "--state", "/recovery/restored-state",
                      "--tenant", value["tenant"], "--mode", value["mode"]], timeout=60, json_output=True)
        value = {**value, "state_directory": "restored-state"}
        atomic_json(prefix / MARKER, value, uid=value["uid"], gid=value["gid"])
        synchronize_configuration(prefix, value)
    finally:
        if was_running:
            run([*compose_args(prefix), "up", "-d", "processor"])
    return {"ok": True, "restored": True, "previous_state_retained": True,
            "requires_authorization": result["requires_authorization"]}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Owner controls for Машинный мост")
    parser.add_argument("--prefix", required=True, type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("start", "stop", "status", "panel", "mcp", "backup"):
        commands.add_parser(name)
    restore = commands.add_parser("restore")
    restore.add_argument("--source", choices=["latest", "previous"], default="latest")
    args = parser.parse_args(argv)
    try:
        prefix, value = configuration(args.prefix)
        if args.command == "mcp":
            # No trusted private-state/config mounts enter this service.
            verify_compose(prefix, value)
            os.execvp("docker", [*compose_args(prefix), "run", "--rm", "--no-deps", "-T", "analyst"])
        with control_lock(prefix):
            synchronize_configuration(prefix, value)
            if args.command == "start":
                run([*compose_args(prefix), "up", "-d", "processor"])
                result = {"ok": True, "started": True}
            elif args.command == "stop":
                run([*compose_args(prefix), "down"])
                result = {"ok": True, "stopped": True}
            elif args.command == "status":
                running = bool(run([*compose_args(prefix), "ps", "-q", "processor"]).strip())
                result = {"ok": True, "running": running, "mode": value["mode"], "tenant": value["tenant"]}
            elif args.command == "panel":
                result = {"ok": True, "panel_link_file": str(prefix / value["state_directory"] / "private" / value["tenant"] / "setup-link.json")}
            elif args.command == "backup": result = create_backup(prefix, value)
            else: result = restore_backup(prefix, value, args.source)
        print(json.dumps(result))
        return 0
    except CloudError as error:
        print(json.dumps({"ok": False, "error": str(error)}), file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        print('{"ok":false,"error":"cloud_operation_failed"}', file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
