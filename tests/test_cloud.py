import copy
from http.client import HTTPConnection
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from machine_bridge.cloud import CloudPanel
from machine_bridge.core import analytics_path, ingest_snapshot
from machine_bridge.demo import synthetic_snapshot
from machine_bridge.errors import BridgeError
from machine_bridge.private_files import write_private_json
from machine_bridge.runtime import run_once
from machine_bridge.setup_web import make_setup_server

ROOT = Path(__file__).resolve().parents[1]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    loaded = importlib.util.module_from_spec(spec)
    sys.modules[name] = loaded
    spec.loader.exec_module(loaded)
    return loaded


control = module('cloud_control', ROOT / 'deploy/cloud_control.py')
installer = module('cloud_installer', ROOT / 'deploy/install-cloud.py')


class CloudTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.root = self.work / 'state'
        self.client = self.work / 'client.json'
        self.config = {'mcpServers': {'machine-bridge': {'command': 'python3', 'args': ['/owner/cloud_control.py', '--prefix', '/owner/cloud', 'mcp']}}}
        write_private_json(self.client, self.config)
        self.panel = CloudPanel(self.root, 'pilot', mode='manual', share=self.work / 'share', client_config=self.client)
        self.addCleanup(self.panel.close)

    def value(self):
        return {'format': 'machine-bridge.cloud', 'version': '0.8.0', 'image_id': 'sha256:' + 'a' * 64,
                'tenant': 'pilot', 'mode': 'manual', 'port': 18766, 'uid': 1000, 'gid': 1000,
                'state_directory': 'state', 'auth_origin': None, 'ssh_target': None}

    def test_panel_exports_only_isolated_client_after_share_publication(self):
        self.panel.publish_once()
        self.assertFalse(self.panel.status()['analyst_ready'])
        with self.assertRaisesRegex(BridgeError, '^setup_snapshot_missing$'):
            self.panel.analyst_configuration()
        ingest_snapshot(self.root, 'pilot', synthetic_snapshot())
        self.panel.publish_once()
        state = self.panel.status()
        self.assertTrue(state['cloud_mode'])
        self.assertTrue(state['analyst_ready'])
        self.assertEqual(state['analyst_share']['deal_count'], 8)
        self.assertEqual(self.panel.analyst_configuration(), self.config)
        with patch('machine_bridge.share.publish_share', side_effect=AssertionError('unchanged source must not rebuild')):
            self.panel.publish_once()

    def test_failed_new_publication_keeps_previous_share_and_retries(self):
        ingest_snapshot(self.root, 'pilot', synthetic_snapshot())
        self.panel.publish_once()
        before = (self.work / 'share/analytics.sqlite3').read_bytes()
        source = synthetic_snapshot(); source['leads'].pop()
        ingest_snapshot(self.root, 'pilot', source)
        with patch('machine_bridge.share.publish_share', side_effect=BridgeError('RAW_PRIVATE_CANARY')):
            self.panel.publish_once()
        state = self.panel.status()
        self.assertEqual(state['analyst_share']['phase'], 'error')
        self.assertTrue(state['analyst_ready'])
        self.assertEqual(state['analyst_share']['deal_count'], 8)
        self.assertNotIn('RAW_PRIVATE_CANARY', json.dumps(state))
        self.assertEqual((self.work / 'share/analytics.sqlite3').read_bytes(), before)
        self.panel.publish_once()
        self.assertEqual(self.panel.status()['analyst_share']['deal_count'], 7)

    def test_removed_share_rebuilds_without_changing_source(self):
        ingest_snapshot(self.root, 'pilot', synthetic_snapshot()); self.panel.publish_once()
        target = self.work / 'share/analytics.sqlite3'
        target.unlink()
        self.assertFalse(self.panel.status()['analyst_ready'])
        self.panel.publish_once()
        self.assertTrue(target.is_file())
        self.assertTrue(self.panel.status()['analyst_ready'])

    def test_forwarded_panel_checks_external_host_origin_and_exports_override(self):
        ingest_snapshot(self.root, 'pilot', synthetic_snapshot()); self.panel.publish_once()
        server = make_setup_server(self.panel, port=0, auto_sync=False, public_origin='http://127.0.0.1:18766')
        thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01}); thread.start()
        try:
            for host, expected in [('127.0.0.1:18766', 200), ('attacker.invalid', 400)]:
                connection = HTTPConnection('127.0.0.1', server.server_port)
                try:
                    connection.request('GET', '/api/mcp-config', headers={'Host': host, 'Authorization': 'Bearer ' + server.setup_key})
                    response = connection.getresponse(); body = response.read()
                    self.assertEqual(response.status, expected)
                    if expected == 200: self.assertEqual(json.loads(body), self.config)
                finally: connection.close()
        finally:
            server.shutdown(); server.server_close(); thread.join(3)

    def test_network_bind_requires_exact_loopback_public_origin(self):
        for kwargs in [{'bind_host': '0.0.0.0'}, {'bind_host': '::'},
                       {'public_origin': 'http://attacker.invalid:8766'},
                       {'public_origin': 'http://127.0.0.1:8766/'}, {'public_origin': 'http://127.0.0.1:0'}]:
            with self.subTest(kwargs=kwargs), self.assertRaisesRegex(BridgeError, '^setup_bind_invalid$'):
                make_setup_server(self.panel, port=0, auto_sync=False, **kwargs)

    def test_analyst_compose_has_only_readonly_share_and_no_network_or_secrets(self):
        value = self.value()
        document = control.compose_configuration(self.work / 'deployment', value)
        analyst = document['services']['analyst']; processor = document['services']['processor']
        self.assertEqual(analyst['network_mode'], 'none')
        self.assertTrue(analyst['read_only'])
        self.assertEqual(analyst['logging']['driver'], 'none')
        self.assertEqual(analyst['cap_drop'], ['ALL'])
        self.assertEqual(analyst['security_opt'], ['no-new-privileges:true'])
        self.assertNotEqual(analyst['user'].split(':')[0], '0')
        self.assertEqual(len(analyst['volumes']), 1)
        self.assertTrue(analyst['volumes'][0]['read_only'])
        self.assertEqual(analyst['volumes'][0]['target'], '/analytics')
        self.assertNotIn('state', json.dumps(analyst))
        self.assertNotIn('docker.sock', json.dumps(document))
        self.assertEqual(processor['ports'][0]['host_ip'], '127.0.0.1')
        self.assertEqual(processor['logging']['options']['max-file'], '3')

    def test_remote_client_uses_dedicated_key_and_strict_host_check(self):
        value = self.value(); value['ssh_target'] = 'owner@example.invalid'
        config = control.client_configuration(self.work, value)['mcpServers']['machine-bridge']
        self.assertEqual(config['command'], 'ssh')
        self.assertIn('IdentitiesOnly=yes', config['args'])
        self.assertIn('StrictHostKeyChecking=yes', config['args'])
        self.assertIn('~/.ssh/machine-bridge-pilot', config['args'])
        self.assertNotIn(str(self.root), json.dumps(config))

    def test_remote_ssh_ignores_foreign_identity_config_and_agent(self):
        value = self.value(); value['ssh_target'] = 'owner@synthetic.invalid'
        args = control.client_configuration(self.work, value)['mcpServers']['machine-bridge']['args']
        hostile = self.work / 'ssh-config'
        hostile.write_text('Host *\n IdentityFile /private/owner-admin-key\n IdentityAgent /private/owner-agent\n')
        effective = subprocess.run(['ssh', '-G', '-F', str(hostile), *args], capture_output=True, check=True, text=True).stdout
        identities = [line for line in effective.splitlines() if line.startswith('identityfile ')]
        # OpenSSH discards a missing -i path. Explicit "none" prevents its
        # default administrative id_rsa/id_ed25519 identities in that case.
        self.assertEqual(identities, ['identityfile none'])
        self.assertIn('identityagent none\n', effective)
        self.assertNotIn('owner-admin-key', effective)

    def test_mcp_refuses_tampered_or_unsafe_compose_before_docker_exec(self):
        prefix = self.work / 'deployment'; prefix.mkdir(mode=0o700)
        for name in ['share', 'backups']: (prefix / name).mkdir(mode=0o700)
        value = self.value(); control.atomic_json(prefix / control.MARKER, value)
        expected = control.compose_configuration(prefix, value)
        for field, replacement in [('network_mode', 'host'), ('read_only', False), ('volumes', [{'source': '/state', 'target': '/state'}])]:
            altered = copy.deepcopy(expected); altered['services']['analyst'][field] = replacement
            control.atomic_json(prefix / 'compose.json', altered)
            with self.subTest(field=field), patch.object(control.os, 'execvp', side_effect=AssertionError('must not execute')):
                self.assertEqual(control.main(['--prefix', str(prefix), 'mcp']), 2)
        control.atomic_json(prefix / 'compose.json', expected)
        (prefix / 'compose.json').chmod(0o644)
        with self.assertRaisesRegex(control.CloudError, '^cloud_compose_invalid$'):
            control.verify_compose(prefix, value)
        (prefix / 'compose.json').unlink()
        (prefix / 'compose.json').symlink_to(self.client)
        with self.assertRaises(OSError): control.verify_compose(prefix, value)
        (prefix / 'compose.json').unlink(); control.atomic_json(prefix / 'compose.json', expected)
        control.verify_compose(prefix, value)

    def test_repeat_installer_regenerates_compose_before_start(self):
        prefix = self.work / 'deployment'; prefix.mkdir(mode=0o700)
        for name in ['share', 'backups']: (prefix / name).mkdir(mode=0o700)
        value = self.value(); control.atomic_json(prefix / control.MARKER, value)
        for name in ['cloud_control.py', 'ssh_access.py']: (prefix / name).write_bytes(b'synthetic')
        digest = installer.digest(prefix / 'cloud_control.py')
        calls = []
        def fake(args, **kwargs):
            calls.append(args)
            if 'version' in args: return b'2.40.0'
            control.verify_compose(prefix, value)
            return b''
        with patch.object(installer, 'verify_bundle', return_value=({'image_id': value['image_id']}, {'cloud_control.py': digest, 'ssh_access.py': digest})), patch.object(installer, 'run', side_effect=fake):
            installer.install(prefix, port=value['port'], start=True)
        self.assertTrue(any('up' in args for args in calls))

    def test_restore_uses_private_backup_directory_and_preserves_old_state(self):
        prefix = self.work / 'deployment'; prefix.mkdir(mode=0o700)
        for name in ['state', 'share', 'backups']: (prefix / name).mkdir(mode=0o700)
        backup = prefix / 'backups/latest.tar'; backup.write_bytes(b'synthetic'); backup.chmod(0o600)
        value = self.value(); calls = []
        def fake(args, **kwargs):
            calls.append(args)
            if 'ps' in args: return b'processor-id\n'
            if 'backup-restore' in args:
                self.assertIn('/backups/latest.tar', args)
                self.assertNotIn('/backup.tar', args)
                (prefix / 'restored-state').mkdir(mode=0o700)
                return {'requires_authorization': False}
            return b''
        with patch.object(control, 'run', side_effect=fake):
            result = control.restore_backup(prefix, value, 'latest')
        self.assertTrue(result['previous_state_retained'])
        self.assertTrue((prefix / 'state').is_dir())
        self.assertEqual(json.loads((prefix / control.MARKER).read_text())['state_directory'], 'restored-state')
        self.assertTrue(any('up' in args for args in calls))
        with patch.object(control, 'run', side_effect=AssertionError('must refuse before Docker')):
            with self.assertRaisesRegex(control.CloudError, '^cloud_restore_destination_exists$'):
                control.restore_backup(prefix, value, 'latest')

    def test_invalid_bundle_fails_before_creating_installation_or_docker_call(self):
        bundle = self.work / 'bundle'; bundle.mkdir(mode=0o700)
        (bundle / 'SHA256SUMS').write_text('0' * 64 + '  foreign.txt\n')
        destination = self.work / 'new-install'
        with patch.object(installer, 'run', side_effect=AssertionError('no Docker for invalid bundle')):
            with self.assertRaises(control.CloudError): installer.install(destination, bundle=bundle)
        self.assertFalse(destination.exists())


if __name__ == '__main__':
    unittest.main()
