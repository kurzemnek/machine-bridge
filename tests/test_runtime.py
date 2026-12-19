from contextlib import closing
from datetime import datetime, timedelta, timezone
import fcntl
import json
import multiprocessing
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import threading
import unittest
from unittest.mock import patch

from machine_bridge.core import analytics_path, ingest_snapshot
from machine_bridge.demo import synthetic_snapshot
from machine_bridge.errors import BridgeError
from machine_bridge.private_files import read_private_json, write_private_json
from machine_bridge.runtime import initialize_runtime, runtime_status, run_once, serve_worker


def hold_lock_in_child(path, ready, release):
    descriptor = os.open(path, os.O_RDWR)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        ready.set()
        release.wait(5)
    finally:
        os.close(descriptor)


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / 'state'
        self.tenant = 'demo-one'
        self.now = datetime.now(timezone.utc).replace(microsecond=0)

    @property
    def private(self):
        return self.root / 'private' / self.tenant

    def initialize(self, mode='demo', interval=60):
        return initialize_runtime(self.root, self.tenant, mode=mode, interval_seconds=interval)

    def installed_marker(self):
        write_private_json(self.private / 'worker.json', {'ignored': 'RAW_CANARY_SECRET'})
        write_private_json(self.private / 'tokens.json', {'access_token': 'synthetic', 'refresh_token': 'synthetic'})

    def test_restored_live_without_tokens_keeps_snapshot_and_waits_before_network(self):
        self.initialize('live')
        self.installed_marker()
        ingest_snapshot(self.root, self.tenant, synthetic_snapshot())
        (self.private / 'tokens.json').unlink()
        before = analytics_path(self.root, self.tenant).read_bytes()
        with patch('machine_bridge.runtime.sync_installed', side_effect=AssertionError('no stale credential retry')):
            status = run_once(self.root, self.tenant)
        self.assertEqual(status['phase'], 'waiting_authorization')
        self.assertEqual(status['last_error'], 'authorization_required')
        self.assertEqual(status['deal_count'], 8)
        self.assertEqual(analytics_path(self.root, self.tenant).read_bytes(), before)

    def fake_sync(self, root, tenant, *, transport=None):
        return ingest_snapshot(root, tenant, synthetic_snapshot())

    def test_status_is_readonly_and_unconfigured_has_no_state(self):
        status = runtime_status(self.root, self.tenant)
        self.assertEqual(status['phase'], 'unconfigured')
        self.assertIsNone(status['mode'])
        self.assertFalse(self.root.exists())
        with self.assertRaisesRegex(BridgeError, '^runtime_not_configured$'):
            run_once(self.root, self.tenant)
        self.assertFalse(self.root.exists())

    def test_initialize_idempotent_config_private_and_no_clobber(self):
        self.initialize()
        config = (self.private/'runtime.json').read_bytes()
        self.initialize()
        self.assertEqual((self.private/'runtime.json').read_bytes(), config)
        for mode, interval in [('live', 60), ('demo', 61)]:
            with self.assertRaisesRegex(BridgeError, '^runtime_configuration_mismatch$'):
                self.initialize(mode, interval)
        self.assertEqual((self.private/'runtime.json').read_bytes(), config)
        for value in [True, 59, 86401, 1.5, '900']:
            with self.assertRaisesRegex(BridgeError, '^runtime_configuration_invalid$'):
                self.initialize(interval=value)
        for file in self.private.iterdir():
            self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
        self.assertEqual(set(json.loads(config)), {'schema_version', 'tenant', 'mode', 'interval_seconds'})

    def test_initialize_rejects_existing_loose_or_symlinked_directories_without_chmod(self):
        self.root.mkdir(mode=0o755)
        self.root.chmod(0o755)
        with self.assertRaisesRegex(BridgeError, '^runtime_configuration_invalid$'):
            self.initialize()
        self.assertEqual(stat.S_IMODE(self.root.stat().st_mode), 0o755)
        self.assertFalse((self.root/'private').exists())
        self.root.chmod(0o700)
        (self.root/'private').mkdir(mode=0o755)
        (self.root/'private').chmod(0o755)
        with self.assertRaisesRegex(BridgeError, '^runtime_configuration_invalid$'):
            self.initialize()
        self.assertEqual(stat.S_IMODE((self.root/'private').stat().st_mode), 0o755)
        (self.root/'private').rmdir()
        other = Path(self.temporary.name)/'other'
        other.mkdir(mode=0o700)
        (self.root/'private').symlink_to(other, target_is_directory=True)
        with self.assertRaisesRegex(BridgeError, '^runtime_configuration_invalid$'):
            self.initialize()
        self.assertEqual(list(other.iterdir()), [])

    def test_live_waiting_authorization_never_contacts_network_or_exposes_old_data(self):
        status = self.initialize('live')
        self.assertEqual(status['phase'], 'waiting_authorization')
        with patch('machine_bridge.runtime.sync_installed', side_effect=AssertionError('must not call')):
            status = run_once(self.root, self.tenant, transport=lambda *args: self.fail('network'))
        self.assertEqual(status['phase'], 'waiting_authorization')
        self.assertIsNone(status['snapshot_at'])
        self.assertIsNone(status['last_success'])
        self.assertFalse(analytics_path(self.root, self.tenant).exists())

    def test_demo_publishes_only_requested_tenant_and_is_explicit(self):
        self.initialize()
        with patch('machine_bridge.runtime.sync_installed', side_effect=AssertionError('live call')):
            result = run_once(self.root, self.tenant, now=self.now)
        self.assertEqual(result['phase'], 'ready')
        self.assertEqual(result['mode'], 'demo')
        self.assertEqual(result['deal_count'], 8)
        self.assertEqual(result['last_attempt'], result['last_success'])
        self.assertFalse(result['worker_running'])
        self.assertFalse(result['stale'])
        self.assertFalse(analytics_path(self.root, 'demo').exists())
        self.assertEqual(read_private_json(self.private/'runtime-status.json')['phase'], 'ready')
        with closing(sqlite3.connect(analytics_path(self.root, self.tenant))) as db:
            self.assertEqual(db.execute('SELECT sum(budget_minor) FROM deals').fetchone(), (3335160,))
        raw = json.dumps(result) + (self.private/'runtime-status.json').read_text()
        for canary in synthetic_snapshot()['synthetic_canaries'].values():
            self.assertNotIn(canary, raw)

    def test_demo_cannot_overwrite_live_state_or_rebrand_existing_database(self):
        self.initialize('live')
        self.installed_marker()
        with self.assertRaisesRegex(BridgeError, '^runtime_configuration_mismatch$'):
            self.initialize('demo')
        other = 'existing'
        ingest_snapshot(self.root, other, synthetic_snapshot())
        for mode in ['live', 'demo']:
            with self.assertRaisesRegex(BridgeError, '^runtime_configuration_mismatch$'):
                initialize_runtime(self.root, other, mode=mode)
        fresh = 'installed'
        private = self.root/'private'/fresh
        private.mkdir(mode=0o700)
        write_private_json(private/'tokens.json', {'secret': 'CANARY'})
        with self.assertRaisesRegex(BridgeError, '^runtime_configuration_mismatch$'):
            initialize_runtime(self.root, fresh, mode='demo')

    def test_live_success_and_failure_preserve_last_success_and_database(self):
        self.initialize('live')
        self.installed_marker()
        with patch('machine_bridge.runtime.sync_installed', side_effect=self.fake_sync):
            success = run_once(self.root, self.tenant, now=self.now)
        before = analytics_path(self.root, self.tenant).read_bytes()
        with patch('machine_bridge.runtime.sync_installed', side_effect=BridgeError('amo_network_error')):
            failed = run_once(self.root, self.tenant, now=self.now + timedelta(seconds=60))
        self.assertEqual(failed['phase'], 'error')
        self.assertEqual(failed['last_error'], 'connection_failed')
        self.assertEqual(failed['last_success'], success['last_success'])
        self.assertEqual(failed['snapshot_at'], success['snapshot_at'])
        self.assertEqual(analytics_path(self.root, self.tenant).read_bytes(), before)
        self.assertTrue(failed['stale'])
        self.assertEqual(failed['next_attempt'], (self.now+timedelta(seconds=120)).strftime('%Y-%m-%dT%H:%M:%SZ'))

    def test_unknown_exception_and_unknown_error_code_never_escape_into_status(self):
        self.initialize('live')
        self.installed_marker()
        for error in [RuntimeError('CANARY_SOURCE_URL_TOKEN'), BridgeError('CANARY_SOURCE_URL_TOKEN')]:
            with self.subTest(error=type(error).__name__), patch('machine_bridge.runtime.sync_installed', side_effect=error):
                result = run_once(self.root, self.tenant, now=self.now)
            self.assertEqual(result['last_error'], 'sync_failed')
            for path in [self.private/'runtime.json', self.private/'runtime-status.json']:
                self.assertNotIn('CANARY_SOURCE_URL_TOKEN', path.read_text())
            self.assertNotIn('CANARY_SOURCE_URL_TOKEN', json.dumps(result))

    def test_syncing_is_durable_and_busy_caller_does_not_change_status(self):
        self.initialize('live')
        self.installed_marker()
        entered, release = threading.Event(), threading.Event()
        def blocking(root, tenant, **kwargs):
            self.assertEqual(read_private_json(self.private/'runtime-status.json')['phase'], 'syncing')
            entered.set()
            if not release.wait(5):
                self.fail('timeout')
            return self.fake_sync(root, tenant)
        result = []
        with patch('machine_bridge.runtime.sync_installed', side_effect=blocking):
            thread = threading.Thread(target=lambda: result.append(run_once(self.root, self.tenant)))
            thread.start()
            try:
                self.assertTrue(entered.wait(3))
                before = (self.private/'runtime-status.json').read_bytes()
                status = runtime_status(self.root, self.tenant)
                self.assertEqual(status['phase'], 'syncing')
                self.assertTrue(status['worker_running'])
                with self.assertRaisesRegex(BridgeError, '^runtime_busy$'):
                    run_once(self.root, self.tenant)
                self.assertEqual((self.private/'runtime-status.json').read_bytes(), before)
            finally:
                release.set()
                thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(result[0]['phase'], 'ready')

    def test_actual_external_lock_is_nonblocking(self):
        self.initialize()
        descriptor = os.open(self.private/'.runtime.lock', os.O_RDWR)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            before = (self.private/'runtime-status.json').read_bytes()
            with self.assertRaisesRegex(BridgeError, '^runtime_busy$'):
                run_once(self.root, self.tenant)
            self.assertEqual((self.private/'runtime-status.json').read_bytes(), before)
        finally:
            os.close(descriptor)

    def test_sync_lock_is_shared_between_processes(self):
        self.initialize()
        ready, release = multiprocessing.Event(), multiprocessing.Event()
        process = multiprocessing.Process(target=hold_lock_in_child,
                                          args=(str(self.private/'.runtime.lock'), ready, release))
        process.start()
        try:
            self.assertTrue(ready.wait(3))
            before = (self.private/'runtime-status.json').read_bytes()
            with self.assertRaisesRegex(BridgeError, '^runtime_busy$'):
                run_once(self.root, self.tenant)
            self.assertEqual((self.private/'runtime-status.json').read_bytes(), before)
        finally:
            release.set()
            process.join(5)
            if process.is_alive():
                process.terminate()
                process.join(2)
        self.assertEqual(process.exitcode, 0)

    def test_interrupted_sync_never_reports_old_ready_and_can_restart(self):
        self.initialize()
        run_once(self.root, self.tenant, now=self.now)
        saved = read_private_json(self.private/'runtime-status.json')
        saved['phase'] = 'syncing'
        write_private_json(self.private/'runtime-status.json', saved)
        before = (self.private/'runtime-status.json').read_bytes()
        status = runtime_status(self.root, self.tenant)
        self.assertEqual(status['phase'], 'error')
        self.assertEqual(status['last_error'], 'runtime_interrupted')
        self.assertFalse(status['worker_running'])
        self.assertTrue(status['stale'])
        self.assertEqual((self.private/'runtime-status.json').read_bytes(), before)
        self.assertEqual(run_once(self.root, self.tenant)['phase'], 'ready')

    def test_old_success_marks_stale_without_losing_metadata(self):
        self.initialize()
        run_once(self.root, self.tenant, now=self.now-timedelta(seconds=181))
        result = runtime_status(self.root, self.tenant)
        self.assertEqual(result['phase'], 'ready')
        self.assertTrue(result['stale'])
        self.assertEqual(result['deal_count'], 8)

    def test_config_and_status_tampering_does_not_echo_unknown_fields(self):
        self.initialize()
        saved = read_private_json(self.private/'runtime-status.json')
        saved['last_error'] = 'CANARY_PRIVATE'
        write_private_json(self.private/'runtime-status.json', saved)
        result = runtime_status(self.root, self.tenant)
        self.assertEqual(result['phase'], 'error')
        self.assertNotIn('CANARY_PRIVATE', json.dumps(result))
        config = read_private_json(self.private/'runtime.json')
        config['tenant'] = 'other'
        config['secret'] = 'CANARY_PRIVATE'
        write_private_json(self.private/'runtime.json', config)
        result = runtime_status(self.root, self.tenant)
        self.assertEqual(result['last_error'], 'configuration_invalid')
        self.assertNotIn('CANARY_PRIVATE', json.dumps(result))
        with self.assertRaisesRegex(BridgeError, '^runtime_configuration_invalid$'):
            run_once(self.root, self.tenant)

    def test_serve_worker_runs_immediately_then_interruptible_bounded_wait(self):
        self.initialize(interval=60)
        class Event:
            stopped = False
            waits = []
            def is_set(self):
                return self.stopped
            def wait(self, seconds):
                self.waits.append(seconds)
                self.stopped = True
                return True
        event = Event()
        with patch('machine_bridge.runtime.run_once', return_value={'phase':'error'}) as once:
            serve_worker(self.root, self.tenant, stop_event=event)
        self.assertEqual(once.call_count, 1)
        self.assertEqual(event.waits, [60])
        event = Event()
        event.waits = []
        with patch('machine_bridge.runtime.run_once', side_effect=BridgeError('runtime_busy')) as once:
            serve_worker(self.root, self.tenant, stop_event=event)
        self.assertEqual(once.call_count, 1)
        self.assertEqual(event.waits, [60])

    def test_service_lock_lifetime_and_shutdown_release(self):
        self.initialize()
        entered, release, stopped = threading.Event(), threading.Event(), threading.Event()
        failures = []
        class Event:
            def is_set(self):
                return stopped.is_set()
            def wait(self, seconds):
                entered.set()
                release.wait(5)
                stopped.set()
        def service():
            try:
                serve_worker(self.root, self.tenant, stop_event=Event())
            except Exception as error:
                failures.append(error)
        thread = threading.Thread(target=service)
        thread.start()
        try:
            self.assertTrue(entered.wait(3))
            status = runtime_status(self.root, self.tenant)
            self.assertTrue(status['scheduler_running'])
            self.assertFalse(status['worker_running'])
            with self.assertRaisesRegex(BridgeError, '^runtime_busy$'):
                serve_worker(self.root, self.tenant)
        finally:
            release.set()
            thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(failures, [])
        self.assertFalse(runtime_status(self.root, self.tenant)['scheduler_running'])

    def test_service_rechecks_manual_sync_deadline_after_wait(self):
        self.initialize()
        private = self.private
        current = [self.now]
        attempts, waits = [], []
        stopped = [False]
        def mock_run(root, tenant, **kwargs):
            attempts.append(current[0])
            saved = read_private_json(private/'runtime-status.json')
            saved['next_attempt'] = (current[0]+timedelta(seconds=60)).strftime('%Y-%m-%dT%H:%M:%SZ')
            write_private_json(private/'runtime-status.json', saved)
            if len(attempts) == 2:
                stopped[0] = True
            return {}
        class Event:
            def is_set(self):
                return stopped[0]
            def wait(self, seconds):
                waits.append(seconds)
                current[0] += timedelta(seconds=seconds)
                if len(waits) == 1:
                    # Another caller just completed a manual sync; its persisted
                    # due time supersedes the scheduler's previous deadline.
                    saved = read_private_json(private/'runtime-status.json')
                    saved['next_attempt'] = (current[0]+timedelta(seconds=60)).strftime('%Y-%m-%dT%H:%M:%SZ')
                    write_private_json(private/'runtime-status.json', saved)
                return False
        with patch('machine_bridge.runtime._clock', side_effect=lambda value=None: current[0]), patch('machine_bridge.runtime.run_once', side_effect=mock_run):
            serve_worker(self.root, self.tenant, stop_event=Event())
        self.assertEqual(waits, [60, 60])
        self.assertEqual(attempts, [self.now, self.now+timedelta(seconds=120)])

    def test_service_unexpected_failure_has_safe_code_and_releases_scheduler(self):
        self.initialize()
        with patch('machine_bridge.runtime.run_once', side_effect=RuntimeError('CANARY_SECRET_URL')):
            with self.assertRaisesRegex(BridgeError, '^runtime_worker_failed$'):
                serve_worker(self.root, self.tenant)
        self.assertFalse(runtime_status(self.root, self.tenant)['scheduler_running'])
        stopped = threading.Event()
        stopped.set()
        with patch('machine_bridge.runtime.run_once', side_effect=AssertionError('should not run')):
            serve_worker(self.root, self.tenant, stop_event=stopped)

    def test_demo_rejects_credentials_added_after_initialization(self):
        self.initialize()
        run_once(self.root, self.tenant)
        before = analytics_path(self.root, self.tenant).read_bytes()
        self.installed_marker()
        result = run_once(self.root, self.tenant)
        self.assertEqual(result['phase'], 'error')
        self.assertEqual(result['last_error'], 'configuration_invalid')
        self.assertEqual(analytics_path(self.root, self.tenant).read_bytes(), before)


if __name__ == '__main__':
    unittest.main()
