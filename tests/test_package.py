from contextlib import closing
import copy
from decimal import Decimal
import hashlib
import hmac
import json
from pathlib import Path
import sqlite3
import stat
import tempfile
import unittest
from unittest.mock import patch

from machine_bridge.core import analytics_path, ingest_snapshot, private_directory
from machine_bridge.demo import synthetic_snapshot
from machine_bridge.errors import BridgeError
from machine_bridge.package import ingest_package, validate_package


def manual_package():
    return {
        'format': 'machine-bridge.snapshot', 'version': 1, 'source': 'manual',
        'complete': True, 'snapshot_at': '2026-11-07T12:00:00Z',
        'scope': 'RAWSECRET_SCOPE_90001', 'currency': 'RUB', 'timezone': 'Europe/Moscow',
        'pipelines': [
            {'id': 'RAWSECRET_PIPELINE_101', 'stages': [
                {'id': 'RAWSECRET_STAGE_OPEN', 'sort_order': 10, 'outcome': 'open'},
                {'id': 'RAWSECRET_STAGE_WON', 'sort_order': 20, 'outcome': 'won'},
            ]},
            {'id': 'RAWSECRET_PIPELINE_102', 'stages': [
                {'id': 'RAWSECRET_STAGE_OPEN', 'sort_order': 10, 'outcome': 'open'},
                {'id': 'RAWSECRET_STAGE_WON', 'sort_order': 20, 'outcome': 'lost'},
            ]},
        ],
        'deals': [
            {'id': 'RAWSECRET_DEAL_1', 'pipeline_id': 'RAWSECRET_PIPELINE_101',
             'stage_id': 'RAWSECRET_STAGE_OPEN', 'created_at': 1793494800,
             'updated_at': 1793581200, 'closed_at': None, 'budget_minor': 123},
            {'id': 'RAWSECRET_DEAL_2', 'pipeline_id': 'RAWSECRET_PIPELINE_101',
             'stage_id': 'RAWSECRET_STAGE_WON', 'created_at': 1793498400,
             'updated_at': 1793584800, 'closed_at': 1793584800, 'budget_minor': 9999},
            {'id': 'RAWSECRET_DEAL_3', 'pipeline_id': 'RAWSECRET_PIPELINE_102',
             'stage_id': 'RAWSECRET_STAGE_WON', 'created_at': 1793502000,
             'updated_at': 1793588400, 'closed_at': 1793588400, 'budget_minor': 0},
        ],
    }


class PackageTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)/'state'
        self.package = manual_package()

    def publish(self, package=None, tenant='manual'):
        return ingest_package(self.root, tenant, self.package if package is None else package)

    def rows(self, sql, tenant='manual'):
        with closing(sqlite3.connect(analytics_path(self.root, tenant))) as connection:
            return connection.execute(sql).fetchall()

    def rejected(self, package, code=None):
        self.publish()
        before = analytics_path(self.root, 'manual').read_bytes()
        with self.assertRaises(BridgeError) as caught:
            self.publish(package)
        self.assertEqual(analytics_path(self.root, 'manual').read_bytes(), before)
        if code:
            self.assertEqual(caught.exception.code, code)
        self.assertNotIn('RAWSECRET', str(caught.exception))
        return caught.exception.code

    def test_validate_has_no_writes_and_returns_only_safe_summary(self):
        before = copy.deepcopy(self.package)
        summary = validate_package(self.package)
        self.assertEqual(summary, {
            'format': 'machine-bridge.snapshot', 'version': 1, 'source': 'manual',
            'currency': 'RUB', 'snapshot_at': '2026-11-07T12:00:00Z',
            'pipeline_count': 2, 'stage_count': 4, 'deal_count': 3,
        })
        self.assertEqual(self.package, before)
        self.assertFalse(self.root.exists())
        self.assertNotIn('RAWSECRET', json.dumps(summary))

    def test_publication_uses_same_four_table_schema_and_manual_source(self):
        result = self.publish()
        self.assertEqual(result['source'], 'manual')
        self.assertEqual(result['deal_count'], 3)
        self.assertEqual(self.rows('SELECT source,deal_count FROM snapshot_info'), [('manual', 3)])
        self.assertEqual(self.rows('SELECT sum(budget_minor) FROM deals'), [(10122,)])
        self.assertEqual(self.rows('SELECT outcome,count(*) FROM deals JOIN stages USING(stage_key) GROUP BY outcome ORDER BY outcome'), [('lost', 1), ('open', 1), ('won', 1)])
        self.assertEqual(self.rows("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"), [('deals',), ('pipelines',), ('snapshot_info',), ('stages',)])
        self.assertEqual(self.rows('PRAGMA foreign_key_check'), [])
        self.assertEqual(self.rows('SELECT count(DISTINCT stage_key) FROM stages'), [(4,)])

    def test_all_source_references_and_scope_are_absent_from_all_state_files(self):
        self.publish()
        refs = {self.package['scope']}
        for pipeline in self.package['pipelines']:
            refs.add(pipeline['id'])
            refs.update(s['id'] for s in pipeline['stages'])
        refs.update(d['id'] for d in self.package['deals'])
        for path in self.root.rglob('*'):
            if path.is_file():
                data = path.read_bytes()
                for value in refs:
                    self.assertNotIn(value.encode(), data)
                self.assertNotIn(b'RAWSECRET', data)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(sorted(path.name for path in (self.root/'private/manual').iterdir()), ['.publish.lock', 'identity.key'])
        self.assertEqual(sorted(path.name for path in (self.root/'analytics').iterdir()), ['manual.sqlite3'])

    def test_stable_identities_updates_deletions_and_full_empty_replacement(self):
        self.publish()
        before = self.rows('SELECT * FROM deals ORDER BY deal_key')
        self.publish()
        self.assertEqual(self.rows('SELECT * FROM deals ORDER BY deal_key'), before)
        changed = copy.deepcopy(self.package)
        changed['deals'][0]['budget_minor'] = 235
        changed['deals'][0]['updated_at'] += 5
        changed['deals'].pop()
        self.publish(changed)
        after = self.rows('SELECT * FROM deals ORDER BY deal_key')
        self.assertEqual(len(after), 2)
        self.assertTrue({r[0] for r in after} < {r[0] for r in before})
        changed_deal = next(row for row in after if row[6] == 235)
        self.assertIn(changed_deal[0], {row[0] for row in before})
        changed['deals'] = []
        changed['pipelines'] = []
        self.publish(changed)
        for table in ['deals', 'stages', 'pipelines']:
            self.assertEqual(self.rows('SELECT count(*) FROM ' + table), [(0,)])
        self.assertEqual(self.rows('SELECT deal_count FROM snapshot_info'), [(0,)])

    def test_scope_and_tenant_separate_identity_even_with_identical_private_key(self):
        self.publish(tenant='one')
        original = self.rows('SELECT deal_key FROM deals ORDER BY deal_key', 'one')
        self.publish(tenant='two')
        shared = (self.root/'private/one/identity.key').read_bytes()
        (self.root/'private/two/identity.key').write_bytes(shared)
        self.publish(tenant='two')
        self.assertNotEqual(self.rows('SELECT deal_key FROM deals ORDER BY deal_key', 'two'), original)
        changed = copy.deepcopy(self.package)
        changed['scope'] = 'DIFFERENT_SCOPE'
        self.publish(changed, 'one')
        self.assertNotEqual(self.rows('SELECT deal_key FROM deals ORDER BY deal_key', 'one'), original)

    def test_source_domains_differ_and_legacy_amo_hmac_is_unchanged(self):
        tenant = 'fixed'
        private = private_directory(self.root, tenant)
        secret = bytes(range(32))
        (private/'identity.key').write_bytes(secret)
        (private/'identity.key').chmod(0o600)
        ingest_snapshot(self.root, tenant, synthetic_snapshot())
        old_expected = 'p_' + hmac.new(secret, b'machine-bridge-v1:fixed:90001:p:101', hashlib.sha256).hexdigest()
        self.assertIn((old_expected,), self.rows('SELECT pipeline_key FROM pipelines', tenant))
        package = copy.deepcopy(self.package)
        package['scope'] = '90001'
        package['pipelines'] = [{'id':'101', 'stages':[{'id':'1011','sort_order':10,'outcome':'open'}]}]
        package['deals'] = []
        self.publish(package, tenant)
        new_expected = 'p_' + hmac.new(secret, b'machine-bridge-manual-v1:fixed:90001:p:101', hashlib.sha256).hexdigest()
        self.assertEqual(self.rows('SELECT pipeline_key FROM pipelines', tenant), [(new_expected,)])
        self.assertNotEqual(old_expected, new_expected)

    def test_extra_fields_are_rejected_at_every_level_without_echo(self):
        for target in ['root', 'pipeline', 'stage', 'deal']:
            with self.subTest(target=target):
                package = copy.deepcopy(self.package)
                obj = {'root':package, 'pipeline':package['pipelines'][0], 'stage':package['pipelines'][0]['stages'][0], 'deal':package['deals'][0]}[target]
                obj['name'] = 'RAWSECRET_PERSON_EMAIL_TOKEN'
                self.rejected(package, 'package_invalid')

    def test_missing_fields_are_rejected_at_every_level(self):
        for target in ['root', 'pipeline', 'stage', 'deal']:
            package = copy.deepcopy(self.package)
            obj = {'root':package, 'pipeline':package['pipelines'][0], 'stage':package['pipelines'][0]['stages'][0], 'deal':package['deals'][0]}[target]
            obj.pop(next(iter(obj)))
            with self.subTest(target=target):
                self.rejected(package, 'package_invalid')
        for invalid in [None, [], 'RAWSECRET', {'format':'machine-bridge.snapshot'}]:
            with self.assertRaisesRegex(BridgeError, '^package_invalid$'):
                validate_package(invalid)

    def test_unknown_format_source_version_and_partial_snapshot_are_rejected(self):
        for field, value, code in [
            ('format','other','package_invalid'), ('source','amocrm','package_invalid'),
            ('version',2,'package_version_unsupported'), ('version',True,'package_invalid'),
            ('version',1.0,'package_invalid'), ('complete',False,'incomplete_snapshot'),
            ('complete',1,'incomplete_snapshot'),
        ]:
            package = copy.deepcopy(self.package)
            package[field] = value
            with self.subTest(field=field, value=value):
                self.rejected(package, code)

    def test_opaque_references_are_bounded_ascii_tokens(self):
        for value in ['', 'x'*129, '../tenant', 'name@example.invalid', 'First Name', 'Имя', 'a:b', 1, True, None]:
            for field in ['scope', 'pipeline', 'stage', 'deal']:
                package = copy.deepcopy(self.package)
                if field == 'scope':
                    package['scope'] = value
                elif field == 'pipeline':
                    package['pipelines'][0]['id'] = value
                elif field == 'stage':
                    package['pipelines'][0]['stages'][0]['id'] = value
                else:
                    package['deals'][0]['id'] = value
                with self.subTest(value=value, field=field):
                    self.rejected(package, 'package_invalid')
        package = copy.deepcopy(self.package)
        package['scope'] = 'A_z-9' * 25
        self.assertEqual(validate_package(package)['deal_count'], 3)

    def test_money_is_exact_integer_minor_units_with_snapshot_int64_bound(self):
        for value in [True, 0.01, Decimal('1'), '100', -1, 9223372036854775808, None]:
            package = copy.deepcopy(self.package)
            package['deals'][0]['budget_minor'] = value
            with self.subTest(value=value):
                self.rejected(package, 'invalid_money')
        package = copy.deepcopy(self.package)
        package['deals'] = [package['deals'][0]]
        package['deals'][0]['budget_minor'] = 9223372036854775807
        self.publish(package)
        self.assertEqual(self.rows('SELECT budget_minor FROM deals'), [(9223372036854775807,)])
        package['deals'].append(copy.deepcopy(self.package['deals'][1]))
        self.rejected(package, 'invalid_money')

    def test_timestamps_and_order_are_strict(self):
        for field, value in [('created_at',True),('created_at',1793494800.0),('created_at',946684799),('updated_at',4133980800),('closed_at',0),('updated_at',1793491200),('closed_at',1793491200)]:
            package = copy.deepcopy(self.package)
            package['deals'][0][field] = value
            with self.subTest(field=field, value=value):
                self.rejected(package, 'invalid_dates')
        for value in ['2026-02-30T12:00:00Z','2026-11-07T12:00:00+00:00','1999-12-31T23:59:59Z','2101-01-01T00:00:00Z','RAWSECRET']:
            package = copy.deepcopy(self.package)
            package['snapshot_at'] = value
            self.rejected(package, 'invalid_dates')

    def test_duplicate_ids_and_broken_links_preserve_previous_database(self):
        for mutate, code in [
            (lambda p:p['pipelines'].append(copy.deepcopy(p['pipelines'][0])), 'duplicate_id'),
            (lambda p:p['pipelines'][0]['stages'].append(copy.deepcopy(p['pipelines'][0]['stages'][0])), 'duplicate_id'),
            (lambda p:p['deals'].append(copy.deepcopy(p['deals'][0])), 'duplicate_id'),
            (lambda p:p['deals'][0].update(pipeline_id='UNKNOWN'), 'broken_reference'),
            (lambda p:p['deals'][0].update(stage_id='UNKNOWN'), 'broken_reference'),
        ]:
            package = copy.deepcopy(self.package)
            mutate(package)
            self.rejected(package, code)

    def test_enums_sort_and_resource_limits(self):
        for value in [True,1.5,-1,1000000001,'10']:
            package = copy.deepcopy(self.package)
            package['pipelines'][0]['stages'][0]['sort_order'] = value
            self.rejected(package, 'package_invalid')
        for field,value,code in [('currency','BTC','unsupported_currency'),('timezone','RAWSECRET','invalid_timezone')]:
            package = copy.deepcopy(self.package)
            package[field] = value
            self.rejected(package, code)
        package = copy.deepcopy(self.package)
        package['pipelines'][0]['stages'][0]['outcome'] = 'RAWSECRET'
        self.rejected(package, 'package_invalid')
        package = copy.deepcopy(self.package)
        package['pipelines'][0]['stages'] = []
        self.rejected(package, 'package_invalid')
        package = copy.deepcopy(self.package)
        package['pipelines'][0]['stages'] *= 101
        self.rejected(package, 'package_invalid')
        package = copy.deepcopy(self.package)
        package['pipelines'] *= 51
        self.rejected(package, 'snapshot_too_large')
        package = copy.deepcopy(self.package)
        package['deals'] = [package['deals'][0]] * 100001
        self.rejected(package, 'snapshot_too_large')

    def test_publication_failure_and_temp_cleanup_preserve_previous_source_and_snapshot(self):
        ingest_snapshot(self.root, 'manual', synthetic_snapshot())
        before = analytics_path(self.root, 'manual').read_bytes()
        for target,error in [('machine_bridge.core._write_database',sqlite3.OperationalError('RAWSECRET')),('machine_bridge.core.os.replace',OSError('RAWSECRET'))]:
            with self.subTest(target=target), patch(target,side_effect=error):
                with self.assertRaisesRegex(BridgeError, '^publication_failed$'):
                    self.publish()
            self.assertEqual(analytics_path(self.root,'manual').read_bytes(), before)
            self.assertEqual(sorted(p.name for p in (self.root/'analytics').iterdir()), ['manual.sqlite3'])
            self.assertEqual(self.rows('SELECT source FROM snapshot_info'), [('amocrm',)])


if __name__ == '__main__':
    unittest.main()
