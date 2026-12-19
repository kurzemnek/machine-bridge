import copy
from contextlib import closing
import fcntl
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import unittest
from unittest.mock import patch

from machine_bridge.core import analytics_path, ingest_snapshot
from machine_bridge.demo import synthetic_snapshot
from machine_bridge.errors import BridgeError
from machine_bridge import share


CANARY = "SHARE_RAW_CONTACT_CANARY_726c"


class ShareTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.work = Path(self.temporary.name)
        self.root = self.work / "processor"
        self.destination = self.work / "reader"
        self.snapshot = synthetic_snapshot()
        self.publish_source()
        self.source = analytics_path(self.root, "chosen")

    def publish_source(self, snapshot=None, tenant="chosen", root=None):
        return ingest_snapshot(root or self.root, tenant, snapshot or self.snapshot)

    def export(self):
        return share.publish_share(self.root, "chosen", self.destination)

    def rows(self, path, sql):
        with closing(sqlite3.connect(path)) as connection:
            return connection.execute(sql).fetchall()

    def change(self, sql, parameters=()):
        with closing(sqlite3.connect(self.source)) as connection:
            connection.execute(sql, parameters)
            connection.commit()

    def assertSafeFailure(self, function, code):
        with self.assertRaises(BridgeError) as caught:
            function()
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), code)
        self.assertNotIn(CANARY, str(caught.exception))
        self.assertNotIn(str(self.root), str(caught.exception))

    def test_selected_tenant_only_and_safe_metadata(self):
        self.publish_source(tenant="other")
        private_canary = self.root / "private/chosen/source-secret.txt"
        private_canary.write_text(CANARY)
        original = share.verify_analytics(self.source)
        result = self.export()
        self.assertEqual(result, {"status": "published", **original})
        self.assertEqual(set(original), {"snapshot_at", "loaded_at", "deal_count", "currency", "source"})
        target = self.destination / "analytics.sqlite3"
        selected = self.rows(self.source, "SELECT deal_key FROM deals ORDER BY deal_key")
        other = self.rows(analytics_path(self.root, "other"), "SELECT deal_key FROM deals ORDER BY deal_key")
        self.assertEqual(self.rows(target, "SELECT deal_key FROM deals ORDER BY deal_key"), selected)
        self.assertNotEqual(selected, other)
        self.assertNotIn(CANARY.encode(), b"".join(p.read_bytes() for p in self.destination.iterdir()))

    def test_permissions_no_sidecars_and_readonly_validation(self):
        before = self.source.read_bytes()
        share.verify_analytics(self.source)
        self.assertEqual(self.source.read_bytes(), before)
        self.export()
        self.assertEqual(stat.S_IMODE(self.destination.stat().st_mode), 0o700)
        self.assertEqual({p.name for p in self.destination.iterdir()},
                         {"analytics.sqlite3", ".share.json", ".share.lock"})
        for path in self.destination.iterdir():
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual((self.destination / ".share.lock").read_bytes(), b"")
        self.assertEqual((self.destination / ".share.json").read_bytes(), share._MARKER)
        self.assertEqual({p.name for p in self.source.parent.iterdir()}, {"chosen.sqlite3"})

    def test_schema_changes_rejected_before_any_table_queries(self):
        mutations = [
            "ALTER TABLE deals ADD COLUMN raw_contact TEXT",
            "CREATE TABLE raw_contacts (contact TEXT)",
            "CREATE VIEW raw_view AS SELECT readfile('/private/" + CANARY + "')",
            "CREATE TRIGGER raw_trigger AFTER INSERT ON deals BEGIN SELECT '" + CANARY + "'; END",
            "CREATE INDEX raw_index ON deals(currency)",
        ]
        for mutation in mutations:
            with self.subTest(mutation=mutation.split()[1]):
                self.publish_source()
                self.change(mutation)
                self.assertSafeFailure(lambda: share.verify_analytics(self.source), "invalid_analytics")

    def test_unknown_strings_and_invalid_values_rejected(self):
        mutations = [
            ("UPDATE pipelines SET pipeline_label=?", (CANARY,)),
            ("UPDATE stages SET stage_label=?", (CANARY,)),
            ("UPDATE snapshot_info SET source=?", (CANARY,)),
            ("UPDATE snapshot_info SET source_timezone=?", (CANARY,)),
            ("UPDATE snapshot_info SET schema_version='2'", ()),
            ("UPDATE snapshot_info SET snapshot_at='2026-02-30T12:00:00Z'", ()),
            ("UPDATE snapshot_info SET loaded_at='2026-11-07T12:00:00+00:00'", ()),
            ("UPDATE snapshot_info SET deal_count=0", ()),
            ("UPDATE snapshot_info SET currency='EUR'", ()),
            ("UPDATE stages SET sort_order=-1", ()),
            ("UPDATE deals SET deal_key=? WHERE rowid=1", (CANARY,)),
            ("UPDATE deals SET created_at=? WHERE rowid=1", (CANARY,)),
            ("UPDATE deals SET updated_at=created_at-1 WHERE rowid=1", ()),
            ("UPDATE deals SET closed_at=updated_at+1 WHERE rowid=1", ()),
            ("UPDATE deals SET budget_minor=9223372036854775807", ()),
        ]
        for mutation, parameters in mutations:
            with self.subTest(mutation=mutation):
                self.publish_source()
                self.change(mutation, parameters)
                self.assertSafeFailure(lambda: share.verify_analytics(self.source), "invalid_analytics")

    def test_foreign_keys_snapshot_cardinality_and_pipeline_stage_limits(self):
        self.change("UPDATE deals SET stage_key=? WHERE rowid=1", ("s_" + "a" * 64,))
        self.assertSafeFailure(lambda: share.verify_analytics(self.source), "invalid_analytics")
        self.publish_source()
        self.change("INSERT INTO snapshot_info SELECT * FROM snapshot_info")
        self.assertSafeFailure(lambda: share.verify_analytics(self.source), "invalid_analytics")
        self.publish_source()
        with closing(sqlite3.connect(self.source)) as connection:
            pipeline = connection.execute("SELECT pipeline_key FROM pipelines LIMIT 1").fetchone()[0]
            for number in range(201):
                key = "s_" + format(number, "064x")
                connection.execute("INSERT INTO stages VALUES (?,?,?,?,?)",
                                   (key, pipeline, "Stage " + key[2:14], number, "open"))
            connection.commit()
        self.assertSafeFailure(lambda: share.verify_analytics(self.source), "invalid_analytics")

    def test_incomplete_empty_scope_and_manual_source(self):
        empty = copy.deepcopy(self.snapshot)
        empty["pipelines"] = []
        empty["leads"] = []
        self.publish_source(empty)
        self.change("UPDATE snapshot_info SET source='manual'")
        summary = self.export()
        self.assertEqual(summary["deal_count"], 0)
        self.assertEqual(summary["source"], "manual")

    def test_deleted_cells_and_trailing_bytes_cannot_reach_share(self):
        with closing(sqlite3.connect(self.source)) as connection:
            connection.execute("PRAGMA secure_delete=OFF")
            connection.execute("CREATE TABLE discarded (raw TEXT)")
            connection.execute("INSERT INTO discarded VALUES (?)", (CANARY * 3000,))
            connection.commit()
            connection.execute("DROP TABLE discarded")
            connection.commit()
        with self.source.open("ab") as stream:
            stream.write(CANARY.encode())
        self.assertIn(CANARY.encode(), self.source.read_bytes())
        original = share.verify_analytics(self.source)
        self.assertEqual(self.export(), {"status": "published", **original})
        for path in self.destination.iterdir():
            self.assertNotIn(CANARY.encode(), path.read_bytes())
        self.assertEqual(share.verify_analytics(self.destination / "analytics.sqlite3"), original)

    def test_failure_preserves_previous_bytes_and_snapshot(self):
        self.export()
        target = self.destination / "analytics.sqlite3"
        before, metadata = target.read_bytes(), share.verify_analytics(target)
        self.change("UPDATE pipelines SET pipeline_label=?", (CANARY,))
        self.assertSafeFailure(self.export, "invalid_analytics")
        self.assertEqual(target.read_bytes(), before)
        self.assertEqual(share.verify_analytics(target), metadata)
        self.publish_source()
        with patch.object(share, "_canonical", side_effect=OSError(CANARY)):
            self.assertSafeFailure(self.export, "share_publication_failed")
        self.assertEqual(target.read_bytes(), before)
        self.assertEqual({p.name for p in self.destination.iterdir()}, share._ALLOWED)

    def test_replace_failure_is_atomic_and_cleans_temporary(self):
        self.export()
        target = self.destination / "analytics.sqlite3"
        before = target.read_bytes()
        changed = copy.deepcopy(self.snapshot)
        changed["leads"].pop()
        self.publish_source(changed)
        with patch.object(share.os, "replace", side_effect=OSError(CANARY)):
            self.assertSafeFailure(self.export, "share_publication_failed")
        self.assertEqual(target.read_bytes(), before)
        self.assertEqual({p.name for p in self.destination.iterdir()}, share._ALLOWED)

    def test_real_crash_staging_is_recovered_on_restart(self):
        self.export()
        target = self.destination / "analytics.sqlite3"
        before, old_metadata = target.read_bytes(), share.verify_analytics(target)
        changed = copy.deepcopy(self.snapshot)
        changed["leads"].pop()
        self.publish_source(changed)
        child = os.fork()
        if child == 0:
            with patch.object(share, "_canonical", side_effect=lambda *args: os._exit(71)):
                self.export()
            os._exit(72)
        _, status = os.waitpid(child, 0)
        self.assertTrue(os.WIFEXITED(status))
        self.assertEqual(os.WEXITSTATUS(status), 71)
        self.assertEqual(target.read_bytes(), before)
        self.assertEqual(share.verify_analytics(target), old_metadata)
        leftovers = [p for p in self.destination.iterdir() if share._STAGING.fullmatch(p.name)]
        self.assertEqual(len(leftovers), 1)
        self.assertEqual(stat.S_IMODE(leftovers[0].stat().st_mode), 0o600)
        self.assertEqual(self.export()["deal_count"], 7)
        self.assertEqual(self.export()["deal_count"], 7)
        self.assertEqual({p.name for p in self.destination.iterdir()}, share._ALLOWED)

    def test_first_publication_marker_crash_is_recoverable(self):
        for phase in ("before_marker_write", "before_marker_rename"):
            with self.subTest(phase=phase):
                self.destination = self.work / phase
                child = os.fork()
                if child == 0:
                    if phase == "before_marker_write":
                        with patch.object(share.os, "write", side_effect=lambda *args: os._exit(73)):
                            self.export()
                    else:
                        real_replace = share.os.replace

                        def stop_before_marker(*args, **kwargs):
                            if args[1] == ".share.json":
                                os._exit(73)
                            return real_replace(*args, **kwargs)

                        with patch.object(share.os, "replace", side_effect=stop_before_marker):
                            self.export()
                    os._exit(74)
                _, status = os.waitpid(child, 0)
                self.assertTrue(os.WIFEXITED(status))
                self.assertEqual(os.WEXITSTATUS(status), 73)
                self.assertFalse((self.destination / ".share.json").exists())
                self.assertFalse((self.destination / "analytics.sqlite3").exists())
                leftovers = [p for p in self.destination.iterdir() if share._STAGING.fullmatch(p.name)]
                self.assertEqual(len(leftovers), 2)
                self.assertEqual(self.export()["deal_count"], 8)
                self.assertEqual({p.name for p in self.destination.iterdir()}, share._ALLOWED)

    def test_unsafe_or_foreign_staging_is_never_deleted(self):
        self.export()
        staging = self.destination / (".share-" + "a" * 24 + ".sqlite3")
        staging.write_text(CANARY)
        staging.chmod(0o600)
        foreign = self.destination / "foreign.txt"
        foreign.write_text(CANARY)
        self.assertSafeFailure(self.export, "share_unsafe_destination")
        self.assertEqual(staging.read_text(), CANARY)
        foreign.unlink()
        staging.chmod(0o644)
        self.assertSafeFailure(self.export, "share_unsafe_destination")
        self.assertEqual(staging.read_text(), CANARY)
        staging.chmod(0o600)
        with patch.object(share.os, "geteuid", return_value=os.geteuid() + 1):
            self.assertSafeFailure(self.export, "share_unsafe_destination")
        self.assertEqual(staging.read_text(), CANARY)
        staging.unlink()
        outside = self.work / "outside.sqlite3"
        outside.write_text(CANARY)
        outside.chmod(0o600)
        staging.symlink_to(outside)
        self.assertSafeFailure(self.export, "share_unsafe_destination")
        self.assertTrue(staging.is_symlink())
        self.assertEqual(outside.read_text(), CANARY)
        staging.unlink()
        os.link(outside, staging)
        self.assertSafeFailure(self.export, "share_unsafe_destination")
        self.assertEqual(staging.read_text(), CANARY)
        staging.unlink()
        unknown = self.destination / ".share-unknown.sqlite3"
        unknown.write_text(CANARY)
        unknown.chmod(0o600)
        self.assertSafeFailure(self.export, "share_unsafe_destination")
        self.assertEqual(unknown.read_text(), CANARY)

    def test_source_concurrent_rename_stays_on_one_snapshot(self):
        original = share.verify_analytics(self.source)
        original_keys = self.rows(self.source, "SELECT deal_key FROM deals ORDER BY deal_key")
        changed = copy.deepcopy(self.snapshot)
        changed["fetched_at"] = "2026-11-07T13:00:00Z"
        changed["leads"].pop()
        other_root = self.work / "new-source"
        self.publish_source(changed, root=other_root)
        replacement = analytics_path(other_root, "chosen")
        real_open = share._open_regular
        renamed = False

        def rename_after_open(path):
            nonlocal renamed
            descriptor = real_open(path)
            if Path(path) == self.source and not renamed:
                renamed = True
                os.replace(replacement, self.source)
            return descriptor

        with patch.object(share, "_open_regular", side_effect=rename_after_open):
            self.assertEqual(self.export(), {"status": "published", **original})
        self.assertTrue(renamed)
        self.assertEqual(share.verify_analytics(self.source)["deal_count"], 7)
        self.assertEqual(self.rows(self.destination / "analytics.sqlite3",
                                   "SELECT deal_key FROM deals ORDER BY deal_key"), original_keys)

    def test_atomic_commit_and_stale_share_truthful(self):
        self.export()
        target = self.destination / "analytics.sqlite3"
        old_metadata = share.verify_analytics(target)
        changed = copy.deepcopy(self.snapshot)
        changed["fetched_at"] = "2026-11-07T13:00:00Z"
        changed["leads"].pop()
        self.publish_source(changed)
        self.assertEqual(share.verify_analytics(target), old_metadata)
        real_replace = share.os.replace
        observations = []

        def observe(*args, **kwargs):
            observations.append(share.verify_analytics(target))
            return real_replace(*args, **kwargs)

        with patch.object(share.os, "replace", side_effect=observe):
            new_metadata = self.export()
        self.assertEqual(observations, [old_metadata])
        self.assertEqual(new_metadata["deal_count"], 7)
        self.assertEqual(new_metadata["snapshot_at"], changed["fetched_at"])
        self.assertEqual(new_metadata["loaded_at"], share.verify_analytics(self.source)["loaded_at"])

    def test_symlink_sources_destinations_and_ancestors_refused(self):
        source_link = self.work / "source.sqlite3"
        source_link.symlink_to(self.source)
        self.assertSafeFailure(lambda: share.verify_analytics(source_link), "invalid_analytics")
        source_parent = self.work / "source-parent"
        source_parent.symlink_to(self.root, target_is_directory=True)
        self.assertSafeFailure(lambda: share.verify_analytics(source_parent / "analytics/chosen.sqlite3"),
                               "invalid_analytics")
        outside = self.work / "outside"
        outside.mkdir()
        self.destination.symlink_to(outside, target_is_directory=True)
        self.assertSafeFailure(self.export, "share_unsafe_destination")
        self.assertEqual(list(outside.iterdir()), [])
        self.destination.unlink()
        parent_link = self.work / "destination-parent"
        parent_link.symlink_to(outside, target_is_directory=True)
        self.assertSafeFailure(lambda: share.publish_share(self.root, "chosen", parent_link / "share"),
                               "share_unsafe_destination")
        self.assertEqual(list(outside.iterdir()), [])

    def test_foreign_files_marker_and_hardlinks_refused(self):
        self.destination.mkdir()
        foreign = self.destination / "notes.txt"
        foreign.write_text(CANARY)
        self.assertSafeFailure(self.export, "share_unsafe_destination")
        self.assertEqual(list(self.destination.iterdir()), [foreign])
        foreign.unlink()
        unmarked = self.destination / "analytics.sqlite3"
        unmarked.write_text(CANARY)
        self.assertSafeFailure(self.export, "share_unsafe_destination")
        self.assertEqual(unmarked.read_text(), CANARY)
        unmarked.unlink()
        marker = self.destination / ".share.json"
        marker.write_text('{"format":"machine-bridge.analytics-share","version":1,"raw":"' + CANARY + '"}')
        self.assertSafeFailure(self.export, "share_unsafe_destination")
        marker.unlink()
        lock = self.destination / ".share.lock"
        lock.unlink(missing_ok=True)
        os.link(self.source, lock)
        self.assertSafeFailure(self.export, "share_unsafe_destination")

    def test_nonblocking_lock_and_lock_contents(self):
        self.destination.mkdir()
        lock = self.destination / ".share.lock"
        with lock.open("wb") as stream:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            # A running publisher may already have a safe staging file.
            pending = self.destination / ".share-active.sqlite3"
            pending.touch()
            self.assertSafeFailure(self.export, "share_busy")
            pending.unlink()
        lock.write_text(CANARY)
        self.assertSafeFailure(self.export, "share_unsafe_destination")

    def test_nonregular_oversized_and_corrupt_sources_refused(self):
        path = self.work / "oversized.sqlite3"
        with path.open("wb") as stream:
            stream.truncate(share.MAX_DATABASE_BYTES + 1)
        self.assertSafeFailure(lambda: share.verify_analytics(path), "invalid_analytics")
        path.write_text(CANARY)
        self.assertSafeFailure(lambda: share.verify_analytics(path), "invalid_analytics")
        path.unlink()
        os.mkfifo(path)
        self.assertSafeFailure(lambda: share.verify_analytics(path), "invalid_analytics")
        self.assertSafeFailure(lambda: share.verify_analytics(self.work), "invalid_analytics")


if __name__ == "__main__":
    unittest.main()
