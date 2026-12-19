"""Private processor panel plus bounded, credential-free analyst publication.

The deployment mounts /state only into this trusted processor. The separately
launched analyst mounts /share read-only, without a network or Docker socket.
"""
from pathlib import Path
import threading

from .core import analytics_path
from .errors import BridgeError
from .private_files import read_private_json, write_private_json
from .setup_web import SetupPanel, make_setup_server


class CloudPanel(SetupPanel):
    def __init__(self, root, tenant, *, share, client_config, **options):
        super().__init__(root, tenant, **options)
        self.share = Path(share)
        self.client_config = Path(client_config)
        self._publisher_thread = None
        self._publication = {"phase": "waiting", "snapshot_at": None, "deal_count": None}
        self._last_signature = None

    def publish_once(self):
        from .share import publish_share
        source = analytics_path(self.root, self.tenant)
        try:
            info = source.lstat()
            signature = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
            if signature == self._last_signature and (self.share / "analytics.sqlite3").is_file():
                return
            summary = publish_share(self.root, self.tenant, self.share)
            self._publication = {"phase": "ready", "snapshot_at": summary["snapshot_at"],
                                 "deal_count": summary["deal_count"]}
            self._last_signature = signature
        except FileNotFoundError:
            self._publication = {**self._publication, "phase": "waiting"}
        except Exception:
            # No file paths, source labels or arbitrary error details in status.
            self._publication = {**self._publication, "phase": "error"}

    def start_runtime(self):
        super().start_runtime()
        if self._publisher_thread is not None:
            return
        def loop():
            while not self._stop.is_set():
                self.publish_once()
                self._stop.wait(5)
        self._publisher_thread = threading.Thread(target=loop, daemon=True)
        self._publisher_thread.start()

    def status(self):
        result = super().status()
        result["cloud_mode"] = True
        result["analyst_share"] = dict(self._publication)
        result["analyst_ready"] = (self._publication["snapshot_at"] is not None
                                   and (self.share / "analytics.sqlite3").is_file())
        return result

    def analyst_configuration(self):
        if not self.status()["analyst_ready"]:
            raise BridgeError("setup_snapshot_missing")
        value = read_private_json(self.client_config)
        try:
            entry = value["mcpServers"]["machine-bridge"]
            if (set(value) != {"mcpServers"} or set(value["mcpServers"]) != {"machine-bridge"}
                    or set(entry) != {"command", "args"} or type(entry["command"]) is not str
                    or not entry["command"] or type(entry["args"]) is not list
                    or any(type(arg) is not str for arg in entry["args"])):
                raise ValueError
        except (KeyError, TypeError, ValueError):
            raise BridgeError("cloud_configuration_invalid") from None
        return value

    def close(self):
        super().close()
        if self._publisher_thread is not None:
            self._publisher_thread.join(timeout=3)


def serve_cloud(root, tenant, *, mode, share, client_config, panel_port=8766,
                interval_seconds=900, auth_origin=None):
    if not Path("/.dockerenv").is_file():
        raise BridgeError("cloud_container_required")
    if type(panel_port) is not int or not 1 <= panel_port <= 65535:
        raise BridgeError("cloud_configuration_invalid")
    panel = CloudPanel(root, tenant, mode=mode, interval_seconds=interval_seconds,
                       auth_origin=auth_origin, share=share, client_config=client_config)
    origin = "http://127.0.0.1:" + str(panel_port)
    server = make_setup_server(panel, port=8766, bind_host="0.0.0.0", public_origin=origin)
    linkfile = panel.private / "setup-link.json"
    link = origin + "/#setup_key=" + server.setup_key
    try:
        write_private_json(linkfile, {"url": link})
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        try:
            if read_private_json(linkfile).get("url") == link:
                linkfile.unlink()
        except (BridgeError, OSError):
            pass
