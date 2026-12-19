from contextlib import closing
import copy
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import stat
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from machine_bridge.backup import backup_tenant, restore_tenant
from machine_bridge.core import analytics_path, ingest_snapshot
from machine_bridge.demo import synthetic_snapshot
from machine_bridge.errors import BridgeError
from machine_bridge.manual_csv import csv_to_package
from machine_bridge.private_files import read_private_json, write_private_json
from machine_bridge.runtime import initialize_runtime, import_manual, run_once, runtime_status

PROJECT = Path(__file__).parents[1]


def manual_package():
    return csv_to_package((PROJECT/'examples/monster.input.synthetic.csv').read_bytes(),
                          json.loads((PROJECT/'src/machine_bridge/data/manual.mapping.example.json').read_text()))


def archive_items(path):
    with tarfile.open(path, 'r:') as archive:
        return [(copy.copy(member), archive.extractfile(member).read()) for member in archive]


def write_archive(path, items):
    with tarfile.open(path, 'w', format=tarfile.USTAR_FORMAT) as archive:
        for member, data in items:
            member = copy.copy(member)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data) if member.isreg() else None)
    path.chmod(0o600)


def rehash_manifest(items):
    manifest = json.loads(items[0][1])
    for member, data in items[1:]:
        if member.name in manifest['files']:
            manifest['files'][member.name] = {'size':len(data),'sha256':hashlib.sha256(data).hexdigest()}
    first, _ = items[0]
    return [(first,json.dumps(manifest).encode())] + items[1:]


class BackupTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.parent = Path(self.temporary.name)
        self.root = self.parent/'state'
        self.output = self.parent/'tenant.tar'
        self.destination = self.parent/'restored'
        self.tenant = 'fixture'

    def create(self, mode='manual'):
        if mode == 'manual':
            import_manual(self.root, self.tenant, manual_package())
        else:
            initialize_runtime(self.root, self.tenant, mode=mode)
            if mode == 'demo':
                run_once(self.root, self.tenant)
            else:
                private = self.root/'private'/self.tenant
                write_private_json(private/'worker.json', {
                    'subdomain':'synthetic-test','tenant':self.tenant,'currency':'RUB',
                    'client_id':'11111111-1111-4111-8111-111111111111',
                    'redirect_uri':'https://synthetic.example/callback','account_id':90001})
                ingest_snapshot(self.root, self.tenant, synthetic_snapshot())
                state=read_private_json(private/'runtime-status.json')
                state.update(phase='ready',last_success='2026-11-07T12:00:00Z')
                write_private_json(private/'runtime-status.json',state)
        return self.root/'private'/self.tenant

    def keys(self, root=None):
        with closing(sqlite3.connect(analytics_path(self.root if root is None else root,self.tenant))) as connection:
            return connection.execute('SELECT deal_key FROM deals ORDER BY deal_key').fetchall()

    def assertNoStaging(self):
        self.assertEqual(list(self.parent.glob('.restored.restore-*')), [])
        self.assertEqual(list(self.parent.glob('.bridge-backup-*')), [])

    def reject_restore(self, items, code=None):
        bad=self.parent/'bad.tar'
        write_archive(bad,items)
        with self.assertRaises(BridgeError) as caught:
            restore_tenant(bad,self.destination)
        if code:
            self.assertEqual(caught.exception.code,code)
        self.assertNotIn('RAWSECRET',str(caught.exception))
        self.assertFalse(self.destination.exists())
        self.assertNoStaging()

    def test_manual_roundtrip_preserves_identity_binding_and_future_imports(self):
        private=self.create()
        before=self.keys()
        identity=(private/'identity.key').read_bytes()
        summary=backup_tenant(self.root,self.tenant,self.output)
        self.assertEqual(summary['mode'],'manual')
        self.assertEqual(summary['deal_count'],8)
        self.assertFalse(summary['requires_authorization'])
        restored=restore_tenant(self.output,self.destination)
        self.assertEqual(restored['mode'],'manual')
        self.assertEqual(self.keys(self.destination),before)
        self.assertEqual((self.destination/'private'/self.tenant/'identity.key').read_bytes(),identity)
        package=manual_package()
        package['deals'][0]['budget_minor'] += 100
        import_manual(self.destination,self.tenant,package)
        self.assertEqual(self.keys(self.destination),before)
        self.assertEqual(runtime_status(self.destination,self.tenant)['mode'],'manual')
        for path in self.destination.rglob('*'):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o700 if path.is_dir() else 0o600)
        self.assertNoStaging()

    def test_demo_roundtrip_and_future_sync_preserve_keys(self):
        self.create('demo')
        before=self.keys()
        backup_tenant(self.root,self.tenant,self.output)
        restore_tenant(self.output,self.destination)
        run_once(self.destination,self.tenant)
        self.assertEqual(self.keys(self.destination),before)
        self.assertEqual(runtime_status(self.destination,self.tenant)['mode'],'demo')
        self.assertEqual({m.name for m,_ in archive_items(self.output)}, {
            'manifest.json','analytics.sqlite3','identity.key','runtime.json','runtime-status.json'})

    def test_live_excludes_every_credential_and_requires_reauthorization(self):
        private=self.create('live')
        secrets=['RAWSECRET_ACCESS_TOKEN','RAWSECRET_INVITATION','RAWSECRET_RAW_RECORD']
        for name,value in zip(['tokens.json','claim-pending.json','arbitrary.raw'],secrets):
            write_private_json(private/name,{'value':value})
        before=self.keys()
        backup_tenant(self.root,self.tenant,self.output)
        data=self.output.read_bytes()
        for value in secrets:
            self.assertNotIn(value.encode(),data)
        names={m.name for m,_ in archive_items(self.output)}
        self.assertIn('worker.json',names)
        self.assertNotIn('tokens.json',names)
        self.assertNotIn('.publish.lock',names)
        result=restore_tenant(self.output,self.destination)
        self.assertTrue(result['requires_authorization'])
        restored=self.destination/'private'/self.tenant
        self.assertFalse((restored/'tokens.json').exists())
        self.assertEqual(read_private_json(restored/'worker.json')['account_id'],90001)
        saved=read_private_json(restored/'runtime-status.json')
        self.assertEqual(saved['phase'],'waiting_authorization')
        self.assertIsNone(saved['next_attempt'])
        self.assertEqual(self.keys(self.destination),before)
        self.assertNotIn('account_id',json.dumps(result))

    def test_restore_checks_expected_tenant_and_mode_before_publication(self):
        self.create()
        backup_tenant(self.root,self.tenant,self.output)
        for expected in [{'expected_tenant':'another'}, {'expected_mode':'live'}]:
            with self.assertRaisesRegex(BridgeError,'^backup_binding_mismatch$'):
                restore_tenant(self.output,self.destination,**expected)
            self.assertFalse(self.destination.exists())
            self.assertNoStaging()
        result=restore_tenant(self.output,self.destination,expected_tenant=self.tenant,expected_mode='manual')
        self.assertEqual(result['tenant'],self.tenant)
        self.assertEqual(result['mode'],'manual')

    def test_no_overwrite_existing_backup_or_destination(self):
        self.create()
        backup_tenant(self.root,self.tenant,self.output)
        before=self.output.read_bytes()
        with self.assertRaisesRegex(BridgeError,'^backup_exists$'):
            backup_tenant(self.root,self.tenant,self.output)
        self.assertEqual(self.output.read_bytes(),before)
        self.destination.mkdir(mode=0o700)
        sentinel=self.destination/'sentinel'
        sentinel.write_text('untouched')
        with self.assertRaisesRegex(BridgeError,'^backup_destination_exists$'):
            restore_tenant(self.output,self.destination)
        self.assertEqual(sentinel.read_text(),'untouched')
        self.assertNoStaging()

    def test_loose_paths_and_symlinks_are_refused_without_chmod(self):
        private=self.create()
        loose=self.parent/'loose'
        loose.mkdir(mode=0o755)
        loose.chmod(0o755)
        with self.assertRaisesRegex(BridgeError,'^backup_unsafe_path$'):
            backup_tenant(self.root,self.tenant,loose/'backup.tar')
        self.assertEqual(stat.S_IMODE(loose.stat().st_mode),0o755)
        self.output.symlink_to(self.parent/'missing')
        with self.assertRaisesRegex(BridgeError,'^backup_exists$'):
            backup_tenant(self.root,self.tenant,self.output)
        self.output.unlink()
        identity=private/'identity.key'
        actual=self.parent/'actual-key'
        identity.rename(actual)
        identity.symlink_to(actual)
        with self.assertRaisesRegex(BridgeError,'^backup_invalid$'):
            backup_tenant(self.root,self.tenant,self.output)
        self.assertFalse(self.output.exists())
        self.assertNoStaging()

    def test_runtime_and_publish_lock_busy_do_not_create_backup(self):
        private=self.create()
        for filename in ['.runtime.lock','.publish.lock']:
            descriptor=os.open(private/filename,os.O_RDWR)
            try:
                fcntl.flock(descriptor,fcntl.LOCK_EX|fcntl.LOCK_NB)
                with self.assertRaisesRegex(BridgeError,'^runtime_busy$'):
                    backup_tenant(self.root,self.tenant,self.output)
            finally:
                os.close(descriptor)
        saved=read_private_json(private/'runtime-status.json')
        saved['phase']='syncing'
        write_private_json(private/'runtime-status.json',saved)
        with self.assertRaisesRegex(BridgeError,'^runtime_busy$'):
            backup_tenant(self.root,self.tenant,self.output)
        self.assertFalse(self.output.exists())
        self.assertNoStaging()

    def test_damaged_payload_key_or_digest_never_creates_destination(self):
        self.create()
        backup_tenant(self.root,self.tenant,self.output)
        original=archive_items(self.output)
        for name,new in [('identity.key',b'short'),('runtime.json',b'RAWSECRET_INVALID'),('analytics.sqlite3',b'not-sqlite')]:
            items=[(m,new if m.name==name else data) for m,data in original]
            self.reject_restore(items)
            # Even re-hashing corrupt payloads cannot bypass their own validators.
            self.reject_restore(rehash_manifest(items))

    def test_manifest_unknown_version_tenant_mismatch_and_extra_fields(self):
        self.create()
        backup_tenant(self.root,self.tenant,self.output)
        original=archive_items(self.output)
        for update,code in [({'version':2},'backup_version_unsupported'),({'tenant':'other'},'backup_invalid'),({'raw':'RAWSECRET'},'backup_invalid'),({'version':True},'backup_invalid')]:
            manifest=json.loads(original[0][1]);manifest.update(update)
            self.reject_restore([(original[0][0],json.dumps(manifest).encode())]+original[1:],code)
        first,data=original[0]
        duplicate=data[:-1]+b',"tenant":"other"}'
        self.reject_restore([(first,duplicate)]+original[1:])

    def test_tar_duplicates_traversal_links_extra_files_and_trailers_rejected(self):
        self.create()
        backup_tenant(self.root,self.tenant,self.output)
        original=archive_items(self.output)
        self.reject_restore(original+[original[-1]])
        for name in ['../outside','/absolute','tokens.json','analytics.sqlite3-wal','RAWSECRET']:
            member=tarfile.TarInfo(name);member.mode=0o600
            self.reject_restore(original+[(member,b'')])
        for kind in [tarfile.SYMTYPE,tarfile.LNKTYPE,tarfile.DIRTYPE,tarfile.FIFOTYPE]:
            items=copy.deepcopy(original)
            items[1][0].type=kind
            items[1][0].linkname='../RAWSECRET'
            self.reject_restore(items)
        bad=self.parent/'bad.tar'
        bad.write_bytes(self.output.read_bytes()+b'RAWSECRET'+b'\x00'*503)
        bad.chmod(0o600)
        with self.assertRaisesRegex(BridgeError,'^backup_invalid$'):
            restore_tenant(bad,self.destination)
        self.assertFalse(self.destination.exists())
        self.assertNoStaging()

    def test_compressed_and_oversized_archives_are_rejected(self):
        self.create()
        backup_tenant(self.root,self.tenant,self.output)
        items=archive_items(self.output)
        gzip=self.parent/'compressed.tar.gz'
        with tarfile.open(gzip,'w:gz') as archive:
            for member,data in items:
                archive.addfile(member,io.BytesIO(data))
        gzip.chmod(0o600)
        with self.assertRaisesRegex(BridgeError,'^backup_invalid$'):
            restore_tenant(gzip,self.destination)
        manifest=json.loads(items[0][1])
        manifest['files']['analytics.sqlite3']['size']=128*1024*1024+1
        self.reject_restore([(items[0][0],json.dumps(manifest).encode())]+items[1:])

    def test_raw_pax_or_gnu_bodies_and_oversized_size_headers_are_rejected_before_parse(self):
        self.create()
        backup_tenant(self.root,self.tenant,self.output)
        raw=bytearray(self.output.read_bytes())
        for kind in [tarfile.XHDTYPE,tarfile.GNUTYPE_LONGNAME,tarfile.GNUTYPE_SPARSE]:
            corrupted=bytearray(raw)
            corrupted[156:157]=kind
            corrupted[124:136]=b'77777777777\x00'
            bad=self.parent/'hostile.tar'
            bad.write_bytes(corrupted);bad.chmod(0o600)
            with self.assertRaisesRegex(BridgeError,'^backup_invalid$'):
                restore_tenant(bad,self.destination)
            self.assertFalse(self.destination.exists())
            self.assertNoStaging()
        # Padding is part of the strict bounded envelope, not a covert payload.
        corrupted=bytearray(raw)
        manifest_size=len(archive_items(self.output)[0][1])
        padding_start=512+manifest_size
        self.assertNotEqual(padding_start%512,0)
        corrupted[padding_start]=ord('X')
        bad.write_bytes(corrupted)
        with self.assertRaisesRegex(BridgeError,'^backup_invalid$'):
            restore_tenant(bad,self.destination)
        self.assertNoStaging()

    def test_untrusted_database_schema_and_bindings_are_rejected(self):
        private=self.create()
        database=analytics_path(self.root,self.tenant)
        for sql in [
            'CREATE TABLE raw_secret(value TEXT)',
            'CREATE VIEW unexpected AS SELECT * FROM deals',
            'CREATE TRIGGER unexpected AFTER INSERT ON deals BEGIN SELECT 1; END',
            'CREATE INDEX unexpected ON deals(currency)',
        ]:
            import_manual(self.root,self.tenant,manual_package())
            with closing(sqlite3.connect(database)) as connection:
                connection.execute(sql)
                connection.commit()
            with self.assertRaisesRegex(BridgeError,'^backup_invalid$'):
                backup_tenant(self.root,self.tenant,self.output)
            self.assertFalse(self.output.exists())
        import_manual(self.root,self.tenant,manual_package())
        binding=read_private_json(private/'manual.json')
        binding['timezone']='Europe/Moscow'
        write_private_json(private/'manual.json',binding)
        with self.assertRaisesRegex(BridgeError,'^backup_invalid$'):
            backup_tenant(self.root,self.tenant,self.output)

    def test_failed_final_publication_cleans_staging_and_preserves_existing_target(self):
        self.create()
        backup_tenant(self.root,self.tenant,self.output)
        with patch('machine_bridge.backup._rename_no_replace',side_effect=BridgeError('backup_publish_failed')):
            with self.assertRaisesRegex(BridgeError,'^backup_publish_failed$'):
                restore_tenant(self.output,self.destination)
        self.assertFalse(self.destination.exists())
        self.assertNoStaging()
        def raced(source,destination):
            destination.mkdir(mode=0o700)
            (destination/'keep').write_text('unchanged')
            from machine_bridge.backup import _rename_no_replace
            return original(source,destination)
        from machine_bridge.backup import _rename_no_replace as original
        with patch('machine_bridge.backup._rename_no_replace',side_effect=raced):
            with self.assertRaisesRegex(BridgeError,'^backup_destination_exists$'):
                restore_tenant(self.output,self.destination)
        self.assertEqual((self.destination/'keep').read_text(),'unchanged')
        self.assertNoStaging()


if __name__=='__main__':
    unittest.main()
