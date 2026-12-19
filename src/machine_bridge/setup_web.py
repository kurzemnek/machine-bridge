"""Private local setup panel. No credentials in URLs, logs or analytics tools.

The bootstrap key is placed in a private file as a URL fragment for the owner.
Only static assets are public on loopback; every API call checks Host, Origin
and an in-memory bearer. Invitation network destinations are pinned by CLI.
"""

import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from importlib.util import find_spec
import json
import os
from pathlib import Path
import re
import secrets
import sys
import threading
from urllib.parse import parse_qs, urlsplit

from .core import analytics_path, private_directory, _tenant
from .errors import BridgeError
from .private_files import read_private_json, write_private_json
from .runtime import initialize_runtime, run_once, runtime_status, serve_worker, import_manual
from .worker import _metadata, claim_installation, installation_progress

_OPAQUE = re.compile(r"[A-Za-z0-9_-]{32,256}\Z")
_IMPORT_ERRORS = {"csv_invalid", "csv_too_large", "csv_mapping_invalid", "csv_invalid_money",
                  "csv_invalid_dates", "csv_unknown_stage", "manual_binding_mismatch",
                  "runtime_busy", "setup_busy", "runtime_configuration_mismatch"}


def _auth_origin(value):
    if value is None:
        return None
    try:
        parsed = urlsplit(value)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
                or parsed.path or parsed.query or parsed.fragment or parsed.netloc != parsed.netloc.lower()
                or any(ord(char) < 33 or ord(char) > 126 for char in value)):
            raise ValueError
        parsed.port
        return value
    except (ValueError, TypeError):
        raise BridgeError("setup_auth_origin_invalid") from None


def _json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError
            result[key] = value
        return result
    def invalid(_):
        raise ValueError
    result = json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)
    if not isinstance(result, dict):
        raise ValueError
    return result


def mcp_configuration(database):
    """Public client configuration; no invitation, state-directory or token args."""
    entry = Path(sys.argv[0]).resolve()
    if entry.suffix == ".pyz" and entry.is_file():
        command, args = sys.executable, [str(entry)]
    else:
        source_wrapper = Path(__file__).resolve().parents[2] / "bridge"
        if source_wrapper.is_file() and os.access(source_wrapper, os.X_OK):
            command, args = str(source_wrapper), []
        else:
            command, args = sys.executable, ["-m", "machine_bridge"]
    return {"mcpServers": {"machine-bridge": {
        "command": command, "args": [*args, "mcp", "--database", str(Path(database).resolve())],
    }}}


class SetupPanel:
    def __init__(self, root, tenant, *, mode="demo", interval_seconds=900, auth_origin=None,
                 transport=None):
        self.root, self.tenant = Path(root).absolute(), _tenant(tenant)
        self.auth_origin = _auth_origin(auth_origin)
        self.transport = transport
        initialize_runtime(self.root, tenant, mode=mode, interval_seconds=interval_seconds)
        self.private = private_directory(self.root, tenant)
        self.invitation_path = self.private / "invitation.json"
        self._gate = threading.Lock()
        self._notice = "none"
        self._action = None
        self._thread = None
        self._stop = threading.Event()
        self._runtime_thread = None
        self._runtime_failed = False

    def start_runtime(self):
        if self._runtime_thread is not None or runtime_status(self.root, self.tenant)["mode"] == "manual":
            return
        def run():
            try:
                serve_worker(self.root, self.tenant, stop_event=self._stop, transport=self.transport)
            except BridgeError as error:
                self._runtime_failed = error.code != "runtime_busy"
            except Exception:
                self._runtime_failed = True
        self._runtime_thread = threading.Thread(target=run, daemon=True)
        self._runtime_thread.start()

    def close(self):
        self._stop.set()
        for thread in (self._runtime_thread, self._thread):
            if thread is not None:
                thread.join(timeout=2)

    def status(self):
        result = runtime_status(self.root, self.tenant)
        result["job"] = {"busy": self._gate.locked(), "action": self._action, "notice": self._notice}
        result["can_import_invitation"] = result["mode"] == "live" and self.auth_origin is not None
        result["can_pair"] = result["can_import_invitation"]
        result["invitation_present"] = self.invitation_path.is_file()
        result["installed"] = (self.private / "worker.json").is_file()
        result["analyst_available"] = find_spec("mcp") is not None
        result["local_pilot"] = True
        result["scheduler_failed"] = self._runtime_failed
        return result

    def analyst_configuration(self):
        database = analytics_path(self.root, self.tenant)
        if not database.is_file():
            raise BridgeError("setup_snapshot_missing")
        return mcp_configuration(database)

    def _check_invitation(self, value):
        expected_keys = {"version", "installation_id", "proof", "subdomain", "tenant", "currency",
                         "client_id", "redirect_uri", "service_origin", "connect_url"}
        try:
            if (not isinstance(value, dict) or set(value) != expected_keys
                    or self.auth_origin is None or value["service_origin"] != self.auth_origin
                    or value["tenant"] != self.tenant or type(value["version"]) is not int
                    or value["version"] != 1 or not _OPAQUE.fullmatch(value["installation_id"])
                    or not _OPAQUE.fullmatch(value["proof"])):
                raise ValueError
            _metadata(value)
            if value["redirect_uri"] != self.auth_origin + "/callback":
                raise ValueError
            url = urlsplit(value["connect_url"])
            params = parse_qs(url.query, strict_parsing=True, keep_blank_values=True, max_num_fields=1)
            if (url.scheme + "://" + url.netloc != self.auth_origin or url.path != "/connect"
                    or url.fragment or set(params) != {"ticket"} or len(params["ticket"]) != 1
                    or not _OPAQUE.fullmatch(params["ticket"][0])):
                raise ValueError
        except (KeyError, ValueError, TypeError, BridgeError):
            raise BridgeError("setup_invitation_invalid") from None
        return value

    def import_invitation(self, value):
        if not self._gate.acquire(blocking=False):
            raise BridgeError("setup_busy")
        try:
            if runtime_status(self.root, self.tenant)["mode"] != "live":
                raise BridgeError("setup_mode_mismatch")
            value = self._check_invitation(value)
            write_private_json(self.invitation_path, value)
            self._notice = "none"
            return {"ok": True}
        finally:
            self._gate.release()

    def pair(self, code, currency):
        if not self._gate.acquire(blocking=False):
            raise BridgeError("setup_busy")
        try:
            from .pairing_client import redeem_invitation
            result = redeem_invitation(self.root, self.tenant, self.auth_origin, code, currency,
                                       transport=self.transport)
            self._notice = "paired"
            return result
        finally:
            self._gate.release()

    def authorization(self):
        if not self._gate.acquire(blocking=False):
            raise BridgeError("setup_busy")
        try:
            value = self._check_invitation(read_private_json(self.invitation_path))
            return {"authorization_url": value["connect_url"]}
        finally:
            self._gate.release()

    def import_csv(self, raw, mapping):
        if not self._gate.acquire(blocking=False):
            raise BridgeError("setup_busy")
        try:
            if runtime_status(self.root, self.tenant)["mode"] != "manual":
                raise BridgeError("setup_mode_mismatch")
            from .manual_csv import csv_to_package
            self._action, self._notice = "manual-import", "none"
            package = csv_to_package(raw, mapping)
            import_manual(self.root, self.tenant, package)
            self._notice = "imported"
            return {"ok": True}
        except BridgeError:
            self._notice = "import_failed"
            raise
        finally:
            self._action = None
            self._gate.release()

    def start(self, action):
        if action not in {"sync", "connect"}:
            raise BridgeError("setup_action_invalid")
        if not self._gate.acquire(blocking=False):
            raise BridgeError("setup_busy")
        try:
            if runtime_status(self.root, self.tenant)["mode"] == "manual":
                raise BridgeError("setup_mode_mismatch")
            if action == "connect" and runtime_status(self.root, self.tenant)["mode"] != "live":
                raise BridgeError("setup_mode_mismatch")
            self._action, self._notice = action, "none"
            self._thread = threading.Thread(target=self._execute, args=(action,), daemon=True)
            self._thread.start()
        except Exception:
            self._action = None
            self._gate.release()
            raise
        return {"ok": True, "accepted": True}

    def _execute(self, action):
        try:
            if action == "connect":
                self._check_invitation(read_private_json(self.invitation_path))
                progress = installation_progress(self.invitation_path, transport=self.transport)
                if progress["phase"] == "waiting":
                    self._notice = "waiting_authorization"
                    return
                if progress["phase"] != "ready":
                    self._notice = "authorization_failed"
                    return
                claim_installation(self.invitation_path, self.root, transport=self.transport)
                # Only our own private invitation is removed, after successful
                # durable install. No arbitrary user-supplied path is unlinked.
                self.invitation_path.unlink()
            result = run_once(self.root, self.tenant, transport=self.transport)
            self._notice = ("connected" if action == "connect" else "updated") if result["phase"] == "ready" else "operation_failed"
        except BridgeError as error:
            self._notice = {
                "runtime_busy": "busy", "installation_progress_unavailable": "connection_unavailable",
                "installation_reauthorization_required": "authorization_failed",
                "setup_invitation_invalid": "invitation_invalid",
            }.get(error.code, "operation_failed")
        except Exception:
            self._notice = "operation_failed"
        finally:
            self._action = None
            self._gate.release()


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, panel, *, public_origin=None):
        self.panel = panel
        self.setup_key = secrets.token_urlsafe(32)
        self._slots = threading.BoundedSemaphore(8)
        super().__init__(address, _Handler)
        self.expected_host = "127.0.0.1:" + str(self.server_port)
        self.origin = "http://" + self.expected_host
        if public_origin is not None:
            self.origin = public_origin
            self.expected_host = urlsplit(public_origin).netloc

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            self.shutdown_request(request)

    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(5)
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def handle_error(self, request, client_address):
        pass

    def server_close(self):
        self.panel.close()
        super().server_close()


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version, sys_version = "MachineBridge", ""

    def log_message(self, format, *args):
        pass

    def _reply(self, status, payload, kind="application/json; charset=utf-8"):
        if not isinstance(payload, bytes):
            payload = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)
        self.close_connection = True

    def send_error(self, code, message=None, explain=None):
        self._reply(code, {"ok": False, "error": "setup_request_rejected"})

    def _route(self):
        if (len(self.path) > 2048 or len(self.headers.get_all("Host", [])) != 1
                or self.headers["Host"] != self.server.expected_host):
            raise BridgeError("setup_request_rejected")
        parsed = urlsplit(self.path)
        if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment:
            raise BridgeError("setup_request_rejected")
        return parsed.path

    def _authorized(self, *, mutation=False):
        if len(self.headers.get_all("Authorization", [])) != 1:
            raise BridgeError("setup_request_rejected")
        expected = "Bearer " + self.server.setup_key
        if not hmac.compare_digest(self.headers["Authorization"], expected):
            raise BridgeError("setup_request_rejected")
        origins = self.headers.get_all("Origin", [])
        if len(origins) > 1 or (origins and origins != [self.server.origin]) or (mutation and not origins):
            raise BridgeError("setup_request_rejected")
        if self.headers.get("Sec-Fetch-Site") not in (None, "same-origin", "none"):
            raise BridgeError("setup_request_rejected")

    def do_GET(self):
        try:
            route = self._route()
            if route == "/favicon.ico":
                self._reply(204, b"", "image/x-icon")
                return
            assets = {"/": ("setup.html", "text/html; charset=utf-8"),
                      "/setup.js": ("setup.js", "text/javascript; charset=utf-8"),
                      "/setup.css": ("setup.css", "text/css; charset=utf-8")}
            if route in assets:
                name, kind = assets[route]
                self._reply(200, files("machine_bridge").joinpath("data", name).read_bytes(), kind)
                return
            self._authorized()
            if route == "/api/status":
                self._reply(200, self.server.panel.status())
            elif route == "/api/mcp-config":
                self._reply(200, self.server.panel.analyst_configuration())
            else:
                self._reply(404, {"ok": False, "error": "setup_not_found"})
        except BridgeError:
            self._reply(400, {"ok": False, "error": "setup_request_rejected"})
        except Exception:
            self._reply(500, {"ok": False, "error": "setup_operation_failed"})

    def do_POST(self):
        route = None
        try:
            route = self._route()
            self._authorized(mutation=True)
            if (self.headers.get_all("Transfer-Encoding")
                    or len(self.headers.get_all("Content-Type", [])) != 1
                    or self.headers.get_content_type() != "application/json"
                    or len(self.headers.get_all("Content-Length", [])) != 1):
                raise BridgeError("setup_request_rejected")
            length = int(self.headers["Content-Length"])
            maximum = 32 * 1024 * 1024 if route == "/api/manual-import" else 65536
            if not 1 <= length <= maximum:
                raise BridgeError("setup_request_rejected")
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise BridgeError("setup_request_rejected")
            value = _json(raw)
            if route == "/api/invitation" and set(value) == {"invitation"}:
                result = self.server.panel.import_invitation(value["invitation"])
            elif route == "/api/pair" and set(value) == {"code", "currency"}:
                result = self.server.panel.pair(value["code"], value["currency"])
            elif route == "/api/authorize" and not value:
                result = self.server.panel.authorization()
            elif route == "/api/connect" and not value:
                result = self.server.panel.start("connect")
            elif route == "/api/sync" and not value:
                result = self.server.panel.start("sync")
            elif route == "/api/manual-import" and set(value) == {"csv", "mapping"}:
                if type(value["csv"]) is not str or type(value["mapping"]) is not dict:
                    raise BridgeError("setup_request_rejected")
                result = self.server.panel.import_csv(value["csv"].encode("utf-8"), value["mapping"])
            else:
                raise BridgeError("setup_request_rejected")
            self._reply(200, result)
        except BridgeError as error:
            code = error.code if route == "/api/manual-import" and error.code in _IMPORT_ERRORS else "setup_request_rejected"
            if route == "/api/pair" and error.code in {"pairing_new_code_required", "pairing_invalid_request", "setup_busy", "setup_mode_mismatch"}:
                code = error.code
            self._reply(400, {"ok": False, "error": code})
        except (ValueError, TypeError, UnicodeError, RecursionError):
            self._reply(400, {"ok": False, "error": "setup_request_rejected"})
        except Exception:
            self._reply(500, {"ok": False, "error": "setup_operation_failed"})


def make_setup_server(panel, *, port=8766, auto_sync=True, bind_host="127.0.0.1", public_origin=None):
    if bind_host not in {"127.0.0.1", "0.0.0.0"}:
        raise BridgeError("setup_bind_invalid")
    if public_origin is not None:
        try:
            parsed = urlsplit(public_origin)
            if (parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or parsed.port is None
                    or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment
                    or public_origin != "http://127.0.0.1:" + str(parsed.port)
                    or not 1 <= parsed.port <= 65535):
                raise ValueError
        except (ValueError, TypeError):
            raise BridgeError("setup_bind_invalid") from None
    if bind_host == "0.0.0.0" and public_origin is None:
        raise BridgeError("setup_bind_invalid")
    server = _Server((bind_host, port), panel, public_origin=public_origin)
    if auto_sync:
        panel.start_runtime()
    return server


def serve_setup(root, tenant, *, mode="demo", interval_seconds=900, auth_origin=None,
                port=8766, open_browser=False):
    panel = SetupPanel(root, tenant, mode=mode, interval_seconds=interval_seconds, auth_origin=auth_origin)
    server = make_setup_server(panel, port=port)
    # The fragment never reaches HTTP request logs. Do not print it in stdout.
    link_path = panel.private / "setup-link.json"
    link = server.origin + "/#setup_key=" + server.setup_key
    try:
        write_private_json(link_path, {"url": link})
        print(json.dumps({"ok": True, "panel_link_file": str(link_path), "mode": mode}))
        if open_browser:
            import webbrowser
            webbrowser.open(link, new=2)
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        # A different process may already have written a new bootstrap link.
        try:
            if read_private_json(link_path).get("url") == link:
                link_path.unlink()
        except (BridgeError, OSError):
            pass
