import copy
from contextlib import closing
from decimal import Decimal
from importlib.resources import files
import json
from pathlib import Path
import sqlite3
import stat
import tempfile
import unittest
from unittest.mock import patch

from machine_bridge.core import analytics_path, ingest_snapshot, private_directory
from machine_bridge.errors import BridgeError


def fixture():
    return json.loads(files('machine_bridge').joinpath('data/amocrm.synthetic.json').read_text(encoding='utf-8'))


class CoreTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / 'state'
        self.snapshot = fixture()

    def publish(self, tenant='demo', snapshot=None):
        return ingest_snapshot(self.root, tenant, self.snapshot if snapshot is None else snapshot)

    def rows(self, sql, tenant='demo'):
        with closing(sqlite3.connect(analytics_path(self.root, tenant))) as db:
            return db.execute(sql).fetchall()

    def assertRejected(self, snapshot, code=None):
        self.publish()
        before = analytics_path(self.root, 'demo').read_bytes()
        with self.assertRaises(BridgeError) as caught:
            self.publish(snapshot=snapshot)
        if code:
            self.assertEqual(caught.exception.code, code)
        self.assertEqual(analytics_path(self.root, 'demo').read_bytes(), before)
        self.assertEqual(str(caught.exception), caught.exception.code)

    def test_fixture_analytics_and_allowlisted_schema(self):
        summary = self.publish()
        self.assertEqual(summary['deal_count'], 8)
        self.assertEqual(summary['currency'], 'RUB')
        self.assertEqual(self.rows('SELECT count(*) FROM deals'), [(8,)])
        self.assertEqual(self.rows("SELECT outcome, count(*) FROM deals JOIN stages USING(stage_key) GROUP BY outcome ORDER BY outcome"), [('lost', 2), ('open', 3), ('won', 3)])
        self.assertEqual(self.rows("SELECT sum(budget_minor) FROM deals JOIN stages USING(stage_key) WHERE outcome='won'"), [(3000100,)])
        self.assertEqual(self.rows('SELECT sum(budget_minor) FROM deals'), [(3335160,)])
        self.assertEqual(self.rows('PRAGMA foreign_key_check'), [])
        self.assertEqual(self.rows("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"), [('deals',), ('pipelines',), ('snapshot_info',), ('stages',)])
        self.assertEqual(self.rows('SELECT count(*) FROM snapshot_info'), [(1,)])
        self.assertEqual(self.rows("SELECT count(*) FROM deals WHERE created_at >= 1793491200 AND created_at < 1796083200"), [(8,)])

    def test_idempotent_identity_and_replacement_removes_deleted_rows(self):
        self.publish()
        before = self.rows('SELECT * FROM deals ORDER BY deal_key')
        key_before = (self.root / 'private/demo/identity.key').read_bytes()
        self.publish()
        self.assertEqual(self.rows('SELECT * FROM deals ORDER BY deal_key'), before)
        changed = copy.deepcopy(self.snapshot)
        changed['leads'][0]['price'] = '2.35'
        changed['leads'][0]['updated_at'] += 10
        changed['leads'].pop()
        self.publish(snapshot=changed)
        after = self.rows('SELECT * FROM deals ORDER BY deal_key')
        self.assertEqual(len(after), 7)
        self.assertTrue({row[0] for row in after} < {row[0] for row in before})
        modified = next(row for row in after if row[6] == 235)
        self.assertIn(modified[0], {row[0] for row in before})
        self.assertEqual((self.root / 'private/demo/identity.key').read_bytes(), key_before)
        changed['leads'] = []
        self.publish(snapshot=changed)
        self.assertEqual(self.rows('SELECT count(*) FROM deals'), [(0,)])
        self.assertEqual(self.rows('SELECT deal_count FROM snapshot_info'), [(0,)])

    def test_tenant_and_account_isolation_even_with_same_private_key(self):
        self.publish('first')
        self.publish('second')
        self.assertNotEqual(self.rows('SELECT deal_key FROM deals ORDER BY deal_key', 'first'), self.rows('SELECT deal_key FROM deals ORDER BY deal_key', 'second'))
        shared = (self.root / 'private/first/identity.key').read_bytes()
        (self.root / 'private/second/identity.key').write_bytes(shared)
        self.publish('second')
        self.assertNotEqual(self.rows('SELECT deal_key FROM deals ORDER BY deal_key', 'first'), self.rows('SELECT deal_key FROM deals ORDER BY deal_key', 'second'))
        old = self.rows('SELECT deal_key FROM deals ORDER BY deal_key', 'first')
        changed = copy.deepcopy(self.snapshot)
        changed['account']['id'] += 1
        self.publish('first', changed)
        self.assertNotEqual(self.rows('SELECT deal_key FROM deals ORDER BY deal_key', 'first'), old)

    def test_no_source_names_custom_fields_contacts_or_identifiers_are_published(self):
        self.publish()
        output = analytics_path(self.root, 'demo').read_bytes()
        output += repr(self.rows('SELECT * FROM pipelines')).encode()
        output += repr(self.rows('SELECT * FROM stages')).encode()
        for secret in self.snapshot['synthetic_canaries'].values():
            self.assertNotIn(secret.encode(), output)
        self.assertNotIn(b'custom_fields_values', output)
        self.assertNotIn(b'account_id', output)
        self.assertNotIn(b'pipeline_id', output)
        for file in self.root.rglob('*'):
            if file.is_file():
                for secret in self.snapshot['synthetic_canaries'].values():
                    self.assertNotIn(secret.encode(), file.read_bytes())
        names_changed = copy.deepcopy(self.snapshot)
        for pipeline in names_changed['pipelines']:
            pipeline['name'] = 'Another arbitrary secret'
        for lead in names_changed['leads']:
            lead['name'] = 'Another arbitrary person'
        old = self.rows('SELECT * FROM pipelines')
        self.publish(snapshot=names_changed)
        self.assertEqual(self.rows('SELECT * FROM pipelines'), old)

    def test_private_directory_prepares_permissions_and_rejects_symlinks(self):
        private = private_directory(self.root, 'demo')
        self.assertEqual(private, self.root / 'private/demo')
        for directory in [self.root, self.root/'private', private]:
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
            directory.chmod(0o755)
        self.assertEqual(private_directory(self.root, 'demo'), private)
        for directory in [self.root, self.root/'private', private]:
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
        target = self.root / 'other'
        target.mkdir(mode=0o755)
        target.chmod(0o755)
        private.rmdir()
        private.symlink_to(target, target_is_directory=True)
        with self.assertRaisesRegex(BridgeError, '^unsafe_state_path$'):
            private_directory(self.root, 'demo')
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o755)
        with self.assertRaisesRegex(BridgeError, '^invalid_tenant$'):
            private_directory(self.root, '../outside')

    def test_private_permissions_and_no_saved_payload_or_temporary_database(self):
        self.publish()
        for directory in [self.root, self.root/'private', self.root/'private/demo', self.root/'analytics']:
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
        for file in self.root.rglob('*'):
            if file.is_file():
                self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
        self.assertEqual(sorted(p.name for p in (self.root/'analytics').iterdir()), ['demo.sqlite3'])
        self.assertEqual(sorted(p.name for p in (self.root/'private/demo').iterdir()), ['.publish.lock', 'identity.key'])

    def test_exact_money_including_max_sqlite_integer_and_trailing_zeroes(self):
        for price, expected in [('0.01', 1), ('1.2300', 123), (Decimal('1E+3'), 100000), (Decimal('0.290'), 29), (12, 1200), ('92233720368547758.07', 9223372036854775807)]:
            with self.subTest(price=price):
                snapshot = copy.deepcopy(self.snapshot)
                snapshot['leads'] = [snapshot['leads'][0]]
                snapshot['leads'][0]['price'] = price
                self.publish(snapshot=snapshot)
                self.assertEqual(self.rows('SELECT budget_minor FROM deals'), [(expected,)])

    def test_ambiguous_or_out_of_range_money_rejects_without_rounding(self):
        for price in [0.29, True, '-1', '0.001', Decimal('NaN'), Decimal('Infinity'), '1e3', ' 1', None, '92233720368547758.08', Decimal('1E+1000000')]:
            with self.subTest(price=price):
                changed = copy.deepcopy(self.snapshot)
                changed['leads'][0]['price'] = price
                self.assertRejected(changed, 'invalid_money')
        changed = copy.deepcopy(self.snapshot)
        changed['leads'][0]['price'] = '92233720368547758.07'
        self.assertRejected(changed, 'invalid_money')

    def test_partial_duplicate_and_broken_references_preserve_previous_snapshot(self):
        for mutate, code in [
            (lambda s: s.update(complete=False), 'incomplete_snapshot'),
            (lambda s: s['leads'].append(copy.deepcopy(s['leads'][0])), 'duplicate_id'),
            (lambda s: s['pipelines'].append(copy.deepcopy(s['pipelines'][0])), 'duplicate_id'),
            (lambda s: s['pipelines'][0]['_embedded']['statuses'].append(copy.deepcopy(s['pipelines'][0]['_embedded']['statuses'][0])), 'duplicate_id'),
            (lambda s: s['leads'][0].update(pipeline_id=999999), 'broken_reference'),
            (lambda s: s['leads'][0].update(status_id=999999), 'broken_reference'),
        ]:
            with self.subTest(code=code):
                changed = copy.deepcopy(self.snapshot)
                mutate(changed)
                self.assertRejected(changed, code)

    def test_invalid_dates_ids_and_technical_metadata_are_not_published(self):
        for mutate in [
            lambda s: s.update(fetched_at='secret@example.invalid'),
            lambda s: s.update(fetched_at='2026-02-30T00:00:00Z'),
            lambda s: s['leads'][0].update(created_at=True),
            lambda s: s['leads'][0].update(created_at=-1),
            lambda s: s['leads'][0].update(updated_at=1793491200),
            lambda s: s['leads'][0].update(closed_at=1793491200),
            lambda s: s['leads'][0].update(id='2001'),
            lambda s: s['leads'][0].update(id=0),
            lambda s: s['account'].update(timezone='secret@example.invalid'),
            lambda s: s['account'].update(currency='FAKE_SECRET'),
        ]:
            changed = copy.deepcopy(self.snapshot)
            mutate(changed)
            self.assertRejected(changed)

    def test_publication_and_database_failure_roll_back_and_clean_temporary_files(self):
        self.publish()
        before = analytics_path(self.root, 'demo').read_bytes()
        for target, failure in [('machine_bridge.core._write_database', sqlite3.OperationalError('RAW_SECRET')), ('machine_bridge.core.os.replace', OSError('RAW_SECRET'))]:
            with self.subTest(target=target), patch(target, side_effect=failure):
                with self.assertRaisesRegex(BridgeError, '^publication_failed$'):
                    self.publish()
            self.assertEqual(analytics_path(self.root, 'demo').read_bytes(), before)
            self.assertEqual(sorted(p.name for p in (self.root/'analytics').iterdir()), ['demo.sqlite3'])

    def test_invalid_tenant_and_corrupt_private_identity_are_safe(self):
        for tenant in ['../other', '', 'UPPER', 'x'*49, 'secret@example.invalid']:
            with self.subTest(tenant=tenant), self.assertRaisesRegex(BridgeError, '^invalid_tenant$'):
                self.publish(tenant)
        self.publish()
        before = analytics_path(self.root, 'demo').read_bytes()
        (self.root/'private/demo/identity.key').write_bytes(b'bad')
        with self.assertRaisesRegex(BridgeError, '^invalid_private_state$'):
            self.publish()
        self.assertEqual(analytics_path(self.root, 'demo').read_bytes(), before)

    def test_symlinked_identity_is_rejected_without_reading_target(self):
        self.publish()
        target = self.root/'outside.key'
        target.write_bytes(b'x'*32)
        identity = self.root/'private/demo/identity.key'
        identity.unlink()
        identity.symlink_to(target)
        with self.assertRaisesRegex(BridgeError, '^publication_failed$'):
            self.publish()
        self.assertEqual(target.read_bytes(), b'x'*32)


if __name__ == '__main__':
    unittest.main()
