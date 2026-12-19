"""Owner-only local widget pilot panel; use the frozen pyz on PYTHONPATH.

No automatic sync, external bind, request log, or public bootstrap URL.
The private HTML opens the browser without putting its bearer in process argv.
"""
import html
import json
import os
from pathlib import Path
import tempfile

from machine_bridge.private_files import read_private_json, write_private_json
from machine_bridge.errors import BridgeError
from machine_bridge.setup_web import SetupPanel, make_setup_server

STATE = Path('/home/pulsius/.secrets/kurzemnek/machine-bridge/widget-live-state')
TENANT = 'amo_widget_technical'


def main():
    panel = SetupPanel(STATE, TENANT, mode='live', auth_origin='https://amo.kurzemnek.ru')
    server = make_setup_server(panel, port=8768, auto_sync=False)
    link = server.origin + '/#setup_key=' + server.setup_key
    link_file = panel.private / 'setup-link.json'
    entry = panel.private / 'open.html'
    payload = ('<!doctype html><meta charset="utf-8"><meta name="referrer" content="no-referrer">'
               '<meta http-equiv="refresh" content="0;url=' + html.escape(link, quote=True) + '">'
               '<title>Машинный мост — частная панель</title>').encode()
    temporary = None
    try:
        write_private_json(link_file, {'url': link})
        fd, temporary = tempfile.mkstemp(prefix='.entry-', dir=panel.private)
        with os.fdopen(fd, 'wb') as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, entry)
        temporary = None
        print(json.dumps({'ok': True, 'panel_port': 8768, 'auto_sync': False,
                          'private_entry': str(entry)}), flush=True)
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if temporary is not None:
            Path(temporary).unlink(missing_ok=True)
        try:
            if read_private_json(link_file).get('url') == link:
                link_file.unlink()
            # Only remove this launch's regular entry, never follow a link or FIFO.
            if entry.is_file() and not entry.is_symlink() and entry.read_bytes() == payload:
                entry.unlink()
        except (OSError, BridgeError):
            pass


if __name__ == '__main__':
    main()
