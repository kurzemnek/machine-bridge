import contextlib
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import tempfile
import unittest
from unittest.mock import patch

from importlib.resources import files
from machine_bridge.core import _publish_validated, analytics_path, ingest_snapshot
from machine_bridge.demo import synthetic_snapshot
from machine_bridge.doctor import MAX_DATABASE_BYTES, _Database, run_doctor
from machine_bridge.errors import BridgeError
from machine_bridge.hosted import HostedStore
from machine_bridge.money_spine import SPINE_SUFFIX, ingest_spine, spine_path
from machine_bridge.onec import bind_onec, import_onec_snapshot, load_settings
from machine_bridge.private_files import write_private_json
from machine_bridge.runtime import import_manual, initialize_runtime

UTC = timezone.utc
HOUR, DAY = 3600, 86400
SNAPSHOT_TS = int(datetime(2026, 11, 7, 12, tzinfo=UTC).timestamp())
NOW = SNAPSHOT_TS + HOUR
CLIENT_ID = "11111111-2222-3333-4444-555555555555"


def moment(text):
    return int(datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC).timestamp())


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sql(path, *statements):
    with contextlib.closing(sqlite3.connect(path)) as connection:
        for statement in statements:
            connection.execute(statement)
        connection.commit()


def demo_spine():
    return {"format": "machine-bridge.money-spine", "version": 1, "complete": True,
            "account_id": synthetic_snapshot()["account"]["id"], "snapshot_at": "2026-11-07T12:00:00Z", "currency": "RUB",
            "payments": [{"id": "p1", "deal": 2003, "kind": "payment", "amount": "777.77", "vat_mode": "incl",
                          "paid_at": SNAPSHOT_TS - HOUR}],
            "transitions": []}


def live_files(root, tenant, *, phase="ready", last_success="2026-11-07T12:00:00Z", last_error=None):
    private = root / "private" / tenant
    write_private_json(private / "worker.json", {
        "subdomain": "pilotdemo", "tenant": tenant, "currency": "RUB", "client_id": CLIENT_ID,
        "redirect_uri": "https://amo.example.invalid/callback", "account_id": 90001})
    write_private_json(private / "tokens.json", {"access_token": "CANARY_RAW_ACCESS", "refresh_token": "CANARY_RAW_REFRESH"})
    write_private_json(private / "runtime-status.json", {
        "schema_version": 1, "phase": phase, "last_attempt": "2026-11-07T12:00:00Z", "last_success": last_success,
        "next_attempt": "2026-11-07T12:15:00Z", "last_error": last_error})


class DoctorCase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.root = self.base / "state"
        ingest_snapshot(self.root, "demo", synthetic_snapshot())
        self.db = analytics_path(self.root, "demo")
        self.private = self.root / "private" / "demo"

    def doctor(self, **options):
        return run_doctor(self.root, **{"now_ts": NOW, **options})

    def named(self, report, name):
        return [check for check in report["checks"] if check["name"] == name]

    def codes(self, report, status=None):
        return {check["code"] for check in report["checks"] if status is None or check["status"] == status}

    def restore(self, original):
        self.db.write_bytes(original)
        self.db.chmod(0o600)

    def hosted(self, name="grants"):
        directory = self.base / name
        directory.mkdir(mode=0o700)
        clock = [1_800_000_000.0]
        path = directory / "hosted.sqlite3"
        return path, HostedStore(path, clock=lambda: clock[0]), clock


class PermissionTests(DoctorCase):
    def test_healthy_installation_reports_ok(self):
        report = self.doctor()
        self.assertTrue(report["ok"])
        self.assertEqual(set(report), {"ok", "checks", "summary"})
        self.assertEqual(self.codes(report, "fail"), set())
        self.assertEqual(self.codes(report, "warning"), set())
        self.assertEqual([check["name"] for check in report["checks"]],
                         ["root", "private_directory", "analytics_directory", "tenant:demo", "snapshot:demo", "hosted_store"])
        snapshot = self.named(report, "snapshot:demo")[0]
        self.assertEqual((snapshot["code"], snapshot["deal_count"], snapshot["age_sec"]), ("snapshot_ok", 8, HOUR))
        self.assertEqual(self.named(report, "hosted_store"), [{"name": "hosted_store", "status": "skipped", "code": "hosted_skipped"}])
        self.assertEqual(report["summary"], {"checks": 6, "failed": 0, "warnings": 0, "now_ts": NOW, "max_staleness_sec": DAY,
                                             "tenants": 1, "snapshots": 1, "stale": 0, "spines": 0, "hosted": None})
        encoded = json.dumps(report, ensure_ascii=False)
        for secret in ((self.private / "identity.key").read_bytes().hex(), "SYNTHETIC_SECRET_NEVER_EXPORT_7cf1",
                       "bridge-canary@example.invalid", "90001", "FAKE_CANARY", str(self.base)):
            self.assertNotIn(secret, encoded)

    def test_secret_with_0644_fails_without_leaking(self):
        write_private_json(self.private / "tokens.json", {"access_token": "CANARY_RAW_ACCESS", "refresh_token": "CANARY_RAW_REFRESH"})
        for name in ("identity.key", "tokens.json"):
            (self.private / name).chmod(0o644)
        report = self.doctor()
        self.assertFalse(report["ok"])
        self.assertEqual(report["summary"]["failed"], 2)
        self.assertEqual([(check["code"], check["entry"], check["mode"]) for check in self.named(report, "tenant:demo")],
                         [("private_permissions", "identity.key", "0644"), ("private_permissions", "tokens.json", "0644")])
        self.assertNotIn("CANARY_RAW", json.dumps(report))
        for name in ("identity.key", "tokens.json"):
            (self.private / name).chmod(0o600)
        self.assertTrue(self.doctor()["ok"])

    def test_loose_directories_fail_and_are_still_inspected(self):
        self.private.chmod(0o750)
        report = self.doctor()
        self.assertEqual([(check["status"], check["code"], check["mode"]) for check in self.named(report, "tenant:demo")],
                         [("fail", "private_permissions", "0750")])
        self.assertEqual(report["summary"]["failed"], 1)
        self.assertFalse(report["ok"])
        self.assertEqual(report["summary"]["snapshots"], 1)
        self.private.chmod(0o700)
        (self.root / "analytics").chmod(0o755)
        report = self.doctor()
        self.assertEqual([(check["code"], check["mode"]) for check in self.named(report, "analytics_directory")],
                         [("analytics_directory_permissions", "0755")])
        (self.root / "analytics").chmod(0o700)
        (self.root / "private").chmod(0o711)
        self.assertEqual([check["code"] for check in self.named(self.doctor(), "private_directory")],
                         ["private_directory_permissions"])
        (self.root / "private").chmod(0o700)
        self.root.chmod(0o755)
        report = self.doctor()
        self.assertEqual([check["code"] for check in self.named(report, "root")], ["root_permissions"])
        self.assertEqual(report["summary"]["snapshots"], 1)
        self.root.chmod(0o700)
        self.assertTrue(self.doctor()["ok"])

    def test_symlinks_are_rejected_without_reading_targets(self):
        key = self.private / "identity.key"
        material = key.read_bytes()
        key.unlink()
        outside = self.base / "outside.key"
        outside.write_bytes(b"CANARY_OUTSIDE_KEY_0123456789abcdef")
        key.symlink_to(outside)
        report = self.doctor()
        self.assertIn(("fail", "private_symlink", "identity.key"),
                      [(c["status"], c["code"], c["entry"]) for c in self.named(report, "tenant:demo")])
        self.assertNotIn("CANARY_OUTSIDE_KEY", json.dumps(report))
        self.assertEqual(outside.read_bytes(), b"CANARY_OUTSIDE_KEY_0123456789abcdef")
        key.unlink()
        key.write_bytes(material)
        key.chmod(0o600)
        moved = self.base / "moved.sqlite3"
        os.replace(self.db, moved)
        self.db.symlink_to(moved)
        report = self.doctor()
        self.assertEqual([check["code"] for check in report["checks"] if check["code"] == "analytics_symlink"],
                         ["analytics_symlink"])
        self.assertTrue(all(check["status"] == "fail" for check in self.named(report, "snapshot:demo")))
        self.assertFalse(report["ok"])
        self.db.unlink()
        shutil.copyfile(moved, self.db)
        self.db.chmod(0o600)
        target = self.base / "elsewhere"
        target.mkdir()
        shutil.move(str(self.private), str(target / "demo"))
        self.private.symlink_to(target / "demo", target_is_directory=True)
        report = self.doctor()
        self.assertEqual([check["code"] for check in self.named(report, "tenant:demo")], ["private_symlink"])
        self.assertNotIn("tenant_private_missing", self.codes(report))
        self.private.unlink()
        shutil.move(str(target / "demo"), str(self.private))
        self.assertTrue(self.doctor()["ok"])

    def test_hardlinked_secret_and_broken_identity_are_reported(self):
        link = self.base / "copy.key"
        os.link(self.private / "identity.key", link)
        try:
            report = self.doctor()
            self.assertEqual([(c["code"], c["entry"]) for c in self.named(report, "tenant:demo")], [("private_hardlink", "identity.key")])
            self.assertFalse(report["ok"])
        finally:
            link.unlink()
        (self.private / "identity.key").write_bytes(b"short")
        self.assertEqual([c["code"] for c in self.named(self.doctor(), "tenant:demo")], ["identity_invalid"])
        (self.private / "identity.key").write_bytes(b"x" * 32)
        write_private_json(self.private / "operator-notes.json", {"note": "x"})
        report = self.doctor()
        self.assertEqual([(c["status"], c["code"], c["entry"]) for c in self.named(report, "tenant:demo")],
                         [("warning", "private_unexpected_file",
                           "sha256:" + hashlib.sha256(b"operator-notes.json").hexdigest()[:12])])
        self.assertTrue(report["ok"])
        self.assertEqual(report["summary"]["warnings"], 1)
        (self.private / "nested").mkdir(mode=0o700)
        report = self.doctor()
        self.assertEqual(sorted((c["status"], c["code"], c["entry"]) for c in self.named(report, "tenant:demo")),
                         [("fail", "private_unexpected_entry",
                           "sha256:" + hashlib.sha256(b"nested").hexdigest()[:12]),
                          ("warning", "private_unexpected_file",
                           "sha256:" + hashlib.sha256(b"operator-notes.json").hexdigest()[:12])])
        self.assertFalse(report["ok"])
        (self.private / "nested").rmdir()
        (self.private / "operator-notes.json").unlink()
        self.assertTrue(self.doctor()["ok"])

    def test_unexpected_tenant_like_filenames_are_hashed_and_never_leaked(self):
        # Even filenames matching _TENANT ([a-z][a-z0-9_-]{0,47}) inside private/<tenant>/,
        # private/, or analytics/ MUST be SHA-256 hashed, never echoed verbatim!
        priv_tenant_file = self.private / "client_ivanov"
        priv_root_file = self.root / "private" / "inn_7701234567"
        analytics_file = self.root / "analytics" / "client_ivanov"
        for target in (priv_tenant_file, priv_root_file, analytics_file):
            target.write_bytes(b"secret")
            target.chmod(0o600)
        try:
            report = self.doctor()
            serialized = json.dumps(report, ensure_ascii=False)
            self.assertNotIn("client_ivanov", serialized)
            self.assertNotIn("inn_7701234567", serialized)
            expected_client_hash = "sha256:" + hashlib.sha256(b"client_ivanov").hexdigest()[:12]
            expected_inn_hash = "sha256:" + hashlib.sha256(b"inn_7701234567").hexdigest()[:12]
            self.assertIn(("private_unexpected_file", expected_client_hash),
                          [(c["code"], c.get("entry")) for c in self.named(report, "tenant:demo")])
            self.assertIn(("private_unexpected_entry", expected_inn_hash),
                          [(c["code"], c.get("entry")) for c in self.named(report, "private_directory")])
            self.assertIn(("unexpected_file", expected_client_hash),
                          [(c["code"], c.get("entry")) for c in self.named(report, "analytics_directory")])
        finally:
            for target in (priv_tenant_file, priv_root_file, analytics_file):
                target.unlink()

    def test_root_symlink_or_file_never_raises(self):
        link = self.base / "link"
        link.symlink_to(self.root, target_is_directory=True)
        report = run_doctor(link, now_ts=NOW)
        self.assertEqual([check["code"] for check in report["checks"]], ["root_symlink", "hosted_skipped"])
        plain = self.base / "plain.txt"
        plain.write_text("x")
        self.assertEqual(run_doctor(plain, now_ts=NOW)["checks"][0]["code"], "root_not_directory")
        report = run_doctor(self.base / "absent", now_ts=NOW)
        self.assertEqual((report["ok"], report["checks"][0]["code"]), (False, "root_missing"))


class SnapshotTests(DoctorCase):
    def test_stale_snapshot_warns_for_demo_and_fails_for_live(self):
        initialize_runtime(self.root, "sample", mode="demo")
        ingest_snapshot(self.root, "sample", synthetic_snapshot())
        initialize_runtime(self.root, "livepilot", mode="live")
        ingest_snapshot(self.root, "livepilot", synthetic_snapshot())
        live_files(self.root, "livepilot")
        report = run_doctor(self.root, now_ts=SNAPSHOT_TS + 3 * DAY)
        self.assertEqual([(check["name"], check["status"]) for check in report["checks"] if check["code"] == "snapshot_stale"],
                         [("snapshot:demo", "warning"), ("snapshot:livepilot", "fail"), ("snapshot:sample", "warning")])
        self.assertEqual([check["age_sec"] for check in report["checks"] if check["name"] == "snapshot:livepilot"], [3 * DAY])
        self.assertFalse(report["ok"])
        self.assertEqual((report["summary"]["stale"], report["summary"]["tenants"], report["summary"]["snapshots"]), (3, 3, 0))
        fresh = run_doctor(self.root, now_ts=NOW)
        self.assertTrue(fresh["ok"])
        self.assertEqual((fresh["summary"]["stale"], fresh["summary"]["snapshots"]), (0, 3))
        self.assertEqual([(c["mode"], c["phase"]) for c in fresh["checks"] if c["name"] == "snapshot:livepilot"], [("live", "ready")])
        self.assertEqual([(c["mode"], c["phase"]) for c in fresh["checks"] if c["name"] == "tenant:livepilot"], [("live", "ready")])
        self.assertNotIn("CANARY_RAW", json.dumps(fresh))

    def test_threshold_and_future_snapshot(self):
        report = run_doctor(self.root, now_ts=SNAPSHOT_TS + 2 * DAY, max_staleness_sec=3 * DAY)
        self.assertTrue(report["ok"])
        report = run_doctor(self.root, now_ts=SNAPSHOT_TS + 2 * DAY, max_staleness_sec=DAY)
        self.assertIn("snapshot_stale", self.codes(report, "warning"))
        report = run_doctor(self.root, now_ts=SNAPSHOT_TS - 600)
        self.assertEqual([(c["code"], c["age_sec"]) for c in self.named(report, "snapshot:demo")], [("snapshot_in_future", -600)])
        self.assertTrue(report["ok"])
        report = run_doctor(self.root, now_ts=SNAPSHOT_TS + 1, max_staleness_sec=0)
        self.assertIn("snapshot_stale", self.codes(report, "warning"))

    def test_corrupted_databases_are_reported_not_raised(self):
        original = self.db.read_bytes()
        for index, content in enumerate((b"not a database at all" * 50, original[:len(original) // 2], original[:-4096],
                                         original[:-100], b"", b"\x00" * 4096)):
            with self.subTest(index=index):
                self.db.write_bytes(content)
                report = self.doctor()
                self.assertEqual([(c["status"], c["code"]) for c in self.named(report, "snapshot:demo")], [("fail", "database_corrupt")])
                self.assertFalse(report["ok"])
        self.restore(original)
        self.assertTrue(self.doctor()["ok"])

    def test_schema_damage_and_forbidden_columns_fail(self):
        original = self.db.read_bytes()
        sql(self.db, "CREATE TABLE contacts(phone TEXT, email TEXT, full_name TEXT)")
        report = self.doctor()
        self.assertEqual(sorted((c["status"], c["code"]) for c in self.named(report, "snapshot:demo")),
                         [("fail", "forbidden_column"), ("fail", "schema_unexpected_object")])
        self.assertNotIn("contacts", json.dumps(report))
        self.restore(original)
        sql(self.db, "ALTER TABLE deals ADD COLUMN contact_phone TEXT")
        self.assertEqual(sorted((c["code"], c.get("marker")) for c in self.named(self.doctor(), "snapshot:demo")),
                         [("forbidden_column", "contact"), ("schema_mismatch", None)])
        self.restore(original)
        sql(self.db, "UPDATE snapshot_info SET deal_count = 7")
        self.assertEqual([c["code"] for c in self.named(self.doctor(), "snapshot:demo")], ["snapshot_inconsistent"])
        self.restore(original)
        sql(self.db, "UPDATE snapshot_info SET snapshot_at = 'yesterday'")
        self.assertEqual([c["code"] for c in self.named(self.doctor(), "snapshot:demo")], ["snapshot_inconsistent"])
        self.restore(original)
        sql(self.db, "DROP TABLE stages", "CREATE VIEW stages AS SELECT 1 AS stage_key")
        report = self.doctor()
        self.assertTrue({"schema_unexpected_object", "schema_mismatch"} <= self.codes(report, "fail"))
        self.assertNotIn("CREATE VIEW", json.dumps(report))
        self.restore(original)
        sql(self.db, "UPDATE snapshot_info SET schema_version = '2'")
        self.assertIn("snapshot_inconsistent", self.codes(self.doctor(), "fail"))
        self.restore(original)
        self.assertTrue(self.doctor()["ok"])

    def test_missing_or_unpublished_snapshot(self):
        initialize_runtime(self.root, "gone", mode="demo")
        write_private_json(self.root / "private/gone/runtime-status.json", {
            "schema_version": 1, "phase": "ready", "last_attempt": "2026-11-07T12:00:00Z",
            "last_success": "2026-11-07T12:00:00Z", "next_attempt": None, "last_error": None})
        initialize_runtime(self.root, "waiting", mode="live")
        initialize_runtime(self.root, "broken", mode="demo")
        write_private_json(self.root / "private/broken/runtime-status.json", {
            "schema_version": 1, "phase": "error", "last_attempt": "2026-11-07T12:00:00Z", "last_success": None,
            "next_attempt": None, "last_error": "connection_failed"})
        report = self.doctor()
        self.assertFalse(report["ok"])
        by_name = {check["name"]: check for check in report["checks"]}
        self.assertEqual((by_name["snapshot:gone"]["status"], by_name["snapshot:gone"]["code"]), ("fail", "snapshot_missing"))
        self.assertEqual((by_name["snapshot:waiting"]["status"], by_name["snapshot:waiting"]["code"]),
                         ("warning", "snapshot_not_published"))
        self.assertEqual((by_name["snapshot:broken"]["code"], by_name["snapshot:broken"]["status"]), ("snapshot_missing", "fail"))
        self.assertEqual([(c["code"], c.get("last_error")) for c in report["checks"] if c["name"] == "tenant:broken"],
                         [("runtime_error", "connection_failed")])
        self.assertEqual([c["code"] for c in report["checks"] if c["name"] == "tenant:waiting"], ["authorization_required"])
        self.assertEqual(report["summary"]["tenants"], 4)

    def test_leftover_and_unexpected_files_are_warnings(self):
        leftover = self.root / "analytics" / ".demo.abc123.sqlite3"
        leftover.write_bytes(b"partial")
        leftover.chmod(0o600)
        journal = self.root / "analytics" / "demo.sqlite3-journal"
        journal.write_bytes(b"j")
        journal.chmod(0o600)
        notes = self.root / "analytics" / "notes.txt"
        notes.write_bytes(b"CANARY_NOTES")
        notes.chmod(0o600)
        (self.root / "private" / "README").write_bytes(b"x")
        report = self.doctor()
        self.assertTrue(report["ok"])
        analytics = self.named(report, "analytics_directory")
        self.assertEqual(sorted((c["code"], c["entry"]) for c in analytics if c["status"] == "warning"), [
            ("leftover_temporary", "sha256:" + hashlib.sha256(b".demo.abc123.sqlite3").hexdigest()[:12]),
            ("unexpected_file", "sha256:" + hashlib.sha256(b"notes.txt").hexdigest()[:12])])
        self.assertEqual([c["code"] for c in self.named(report, "snapshot:demo") if c["status"] == "warning"], ["database_sidecar"])
        self.assertIn(("private_unexpected_entry", "sha256:" + hashlib.sha256(b"README").hexdigest()[:12]),
                      [(c["code"], c["entry"]) for c in self.named(report, "private_directory") if c["status"] == "warning"])
        self.assertNotIn("CANARY_NOTES", json.dumps(report))
        for path in (leftover, journal, notes, self.root / "private" / "README"):
            path.unlink()
        self.assertEqual(self.doctor()["summary"]["warnings"], 0)


class SpineTests(DoctorCase):
    def test_spine_sidecar_is_checked(self):
        ingest_spine(self.root, "demo", demo_spine())
        report = self.doctor()
        self.assertTrue(report["ok"])
        self.assertEqual(self.named(report, "spine:demo"), [{"name": "spine:demo", "status": "ok", "code": "spine_ok",
                                                            "age_sec": HOUR, "payments": 1, "transitions": 0}])
        self.assertEqual((report["summary"]["spines"], report["summary"]["snapshots"]), (1, 1))
        changed = synthetic_snapshot()
        changed["leads"] = [lead for lead in changed["leads"] if lead["id"] != 2003]
        ingest_snapshot(self.root, "demo", changed)
        report = self.doctor()
        self.assertEqual([(c["status"], c["code"], c["deals"]) for c in self.named(report, "spine:demo")],
                         [("warning", "spine_orphans", 1)])
        self.assertTrue(report["ok"])
        ingest_snapshot(self.root, "demo", synthetic_snapshot())
        ingest_spine(self.root, "demo", {**demo_spine(), "snapshot_at": "2026-11-01T00:00:00Z",
                                         "payments": [{**demo_spine()["payments"][0], "deal": 2001,
                                                       "paid_at": moment("2026-10-30T00:00:00Z")}]})
        report = self.doctor()
        self.assertEqual([c["code"] for c in self.named(report, "spine:demo")], ["spine_stale"])
        sql(spine_path(self.root, "demo"), "ALTER TABLE payments ADD COLUMN client_phone TEXT")
        report = self.doctor()
        self.assertEqual(sorted((c["code"], c.get("marker")) for c in self.named(report, "spine:demo")),
                         [("forbidden_column", "client"), ("schema_mismatch", None), ("spine_stale", None)])
        self.assertFalse(report["ok"])

    def test_spine_without_vitrine_or_with_loose_permissions_fails(self):
        ingest_spine(self.root, "demo", demo_spine())
        spine_path(self.root, "demo").chmod(0o644)
        report = self.doctor()
        self.assertEqual([c["code"] for c in self.named(report, "spine:demo")], ["spine_permissions"])
        spine_path(self.root, "demo").chmod(0o600)
        lonely = self.root / "analytics" / ("lonely" + SPINE_SUFFIX)
        os.replace(spine_path(self.root, "demo"), lonely)
        report = self.doctor()
        self.assertEqual([(c["status"], c["code"]) for c in self.named(report, "spine:lonely")], [("fail", "spine_without_snapshot")])
        self.assertFalse(report["ok"])
        os.replace(lonely, spine_path(self.root, "demo"))
        material = spine_path(self.root, "demo").read_bytes()
        spine_path(self.root, "demo").write_bytes(b"broken spine")
        self.assertIn("database_corrupt", self.codes(self.doctor(), "fail"))
        spine_path(self.root, "demo").write_bytes(material)
        self.assertTrue(self.doctor()["ok"])


class MultiSourceDoctorTests(DoctorCase):
    def _setup_b24_and_onec_tenants(self):
        # 1. Healthy Bitrix24 tenant + Spine
        b24_scope = "member_b24_secret\0portal.bitrix24.ru"
        _publish_validated(self.root, "b24", {
            "source": "bitrix24",
            "scope": b24_scope,
            "currency": "RUB",
            "source_timezone": "Europe/Moscow",
            "snapshot_at": "2026-11-07T12:00:00Z",
            "pipelines": ["1"],
            "stages": [("1", "C1:NEW", 10, "open"), ("1", "C1:WON", 20, "won")],
            "deals": [("701", "1", "C1:WON", SNAPSHOT_TS - DAY, SNAPSHOT_TS - HOUR, SNAPSHOT_TS - HOUR, 250000)],
        })
        b24_priv = self.root / "private" / "b24"
        write_private_json(b24_priv / "b24.json", {
            "version": 1,
            "portal": "https://portal.bitrix24.ru",
            "portal_pin": {"member_id": "member_b24_secret", "domain": "portal.bitrix24.ru"},
            "auth_type": "oauth",
            "currency": "RUB",
            "source_timezone": "Europe/Moscow",
            "pagination": "keyset",
            "client_id": "local.123456.abcdef",
            "redirect_uri": "https://bridge.example.invalid/b24/callback",
        })
        write_private_json(b24_priv / "b24-auth.json", {"client_secret": "CANARY_B24_CLIENT_SECRET"})
        write_private_json(b24_priv / "b24-tokens.json", {"access_token": "CANARY_B24_ACCESS", "refresh_token": "CANARY_B24_REFRESH"})
        for lock_name in ("b24-auth.json.lock", "b24-tokens.json.lock"):
            lock_file = b24_priv / lock_name
            lock_file.write_bytes(b"")
            lock_file.chmod(0o600)
        write_private_json(b24_priv / "runtime.json", {
            "schema_version": 1, "tenant": "b24", "mode": "bitrix24", "interval_seconds": 900,
        })
        write_private_json(b24_priv / "runtime-status.json", {
            "schema_version": 1, "phase": "ready", "last_attempt": "2026-11-07T12:00:00Z",
            "last_success": "2026-11-07T12:00:00Z", "next_attempt": "2026-11-07T12:15:00Z", "last_error": None,
        })
        ingest_spine(self.root, "b24", {
            "format": "machine-bridge.money-spine", "version": 1, "complete": True,
            "source": "bitrix24", "portal": {"member_id": "member_b24_secret", "domain": "portal.bitrix24.ru"},
            "snapshot_at": "2026-11-07T12:00:00Z", "currency": "RUB",
            "payments": [{"id": "pay-b24-1", "deal": "701", "kind": "payment", "amount": "2500.00",
                          "vat_mode": "incl", "paid_at": SNAPSHOT_TS - HOUR}],
            "transitions": [],
        })

        # 2. Healthy 1C tenant + Spine
        onec_url = "https://onec.example.invalid/bp/odata/standard.odata"
        onec_settings = {
            "version": 1, "base_url": onec_url, "profile": "1c_bp_30", "currency": "RUB",
            "source_timezone": "Europe/Moscow",
            "outcomes": {"open": ["НеОплачен"], "won": ["Оплачен"], "lost": ["Отменен"]},
            "pagination": "skip",
        }
        onec_creds = {
            "version": 1, "base_url": onec_url,
            "auth": {"type": "basic", "username": "ОбменOData", "password": "CANARY_1C_PASSWORD"},
        }
        bind_onec(self.root, "onec", onec_settings, onec_creds)
        loaded = load_settings(onec_settings)
        cur_rub = "cafe0001-0000-4000-8000-000000000001"
        d1 = "0de0a100-0000-4000-8000-000000000001"
        import_onec_snapshot(self.root, "onec", {
            "source": "onec", "complete": True, "ib_pin": loaded.ib_pin,
            "fetched_at": "2026-11-07T12:00:00Z",
            "currencies": [{"Ref_Key": cur_rub, "DeletionMark": False, "Code": "643"}],
            "deals": [{"Ref_Key": d1, "DeletionMark": False, "Posted": True, "Date": "2026-11-07T10:00:00",
                       "СуммаДокумента": "12000.00", "ВалютаДокумента_Key": cur_rub, "СтатусОплаты": "Оплачен"}],
        })
        onec_priv = self.root / "private" / "onec"
        write_private_json(onec_priv / "runtime.json", {
            "schema_version": 1, "tenant": "onec", "mode": "onec", "interval_seconds": 900,
        })
        write_private_json(onec_priv / "runtime-status.json", {
            "schema_version": 1, "phase": "ready", "last_attempt": "2026-11-07T12:00:00Z",
            "last_success": "2026-11-07T12:00:00Z", "next_attempt": "2026-11-07T12:15:00Z", "last_error": None,
        })
        ingest_spine(self.root, "onec", {
            "format": "machine-bridge.money-spine", "version": 1, "complete": True,
            "source": "onec", "ib_pin": loaded.ib_pin,
            "snapshot_at": "2026-11-07T12:00:00Z", "currency": "RUB",
            "payments": [{"id": "22222222-0000-4000-8000-000000000001", "deal": d1, "kind": "payment",
                          "amount": "12000.00", "vat_mode": "incl", "paid_at": SNAPSHOT_TS - HOUR}],
            "transitions": [],
        })

    def test_healthy_bitrix24_and_onec_tenants_pass_doctor(self):
        self._setup_b24_and_onec_tenants()
        report = self.doctor()
        self.assertTrue(report["ok"])
        self.assertEqual(self.codes(report, "fail"), set())
        self.assertEqual(self.codes(report, "warning"), set())
        self.assertEqual((report["summary"]["tenants"], report["summary"]["snapshots"], report["summary"]["spines"]),
                         (3, 3, 2))
        self.assertEqual([(c["code"], c["mode"], c["phase"]) for c in self.named(report, "tenant:b24")],
                         [("tenant_ok", "bitrix24", "ready")])
        self.assertEqual([(c["code"], c["mode"], c["phase"]) for c in self.named(report, "tenant:onec")],
                         [("tenant_ok", "onec", "ready")])
        encoded = json.dumps(report, ensure_ascii=False)
        for secret in ("CANARY_B24_CLIENT_SECRET", "CANARY_B24_ACCESS", "CANARY_1C_PASSWORD",
                       "ОбменOData", "member_b24_secret", "portal.bitrix24.ru", "onec.example.invalid"):
            self.assertNotIn(secret, encoded)

    def test_loose_permissions_and_leaked_raw_secrets_fail_for_bitrix24_and_onec(self):
        self._setup_b24_and_onec_tenants()
        b24_auth = self.root / "private/b24/b24-auth.json"
        onec_auth = self.root / "private/onec/onec-auth.json"
        b24_auth.chmod(0o644)
        onec_auth.chmod(0o640)
        report = self.doctor()
        self.assertFalse(report["ok"])
        self.assertIn(("private_permissions", "b24-auth.json", "0644"),
                      [(c["code"], c.get("entry"), c.get("mode")) for c in self.named(report, "tenant:b24")])
        self.assertIn(("private_permissions", "onec-auth.json", "0640"),
                      [(c["code"], c.get("entry"), c.get("mode")) for c in self.named(report, "tenant:onec")])
        for secret in ("CANARY_B24_CLIENT_SECRET", "CANARY_1C_PASSWORD"):
            self.assertNotIn(secret, json.dumps(report))
        b24_auth.chmod(0o600)
        onec_auth.chmod(0o600)
        self.assertTrue(self.doctor()["ok"])

        # Leaked raw JWT or raw unhashed secret in analytics / spine databases fails doctor without echoing it.
        onec_db = analytics_path(self.root, "onec")
        onec_original = onec_db.read_bytes()
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJDQU5BUllfQklUUklYX0pXVCJ9.c2lnbmF0dXJlX2NhbmFyeV8xMjM0NTY"
        sql(onec_db, f"UPDATE pipelines SET pipeline_label = '{jwt}'")
        report = self.doctor()
        self.assertFalse(report["ok"])
        self.assertTrue({"analytics_raw_secret", "snapshot_inconsistent"} <= {
            c["code"] for c in self.named(report, "snapshot:onec") if c["status"] == "fail"
        })
        self.assertNotIn(jwt, json.dumps(report))
        onec_db.write_bytes(onec_original)
        onec_db.chmod(0o600)

        b24_spine = spine_path(self.root, "b24")
        spine_original = b24_spine.read_bytes()
        sql(b24_spine, "UPDATE payments SET payment_key = 'RAW_1C_INVOICE_SECRET_0042'")
        report = self.doctor()
        self.assertFalse(report["ok"])
        self.assertEqual([c["code"] for c in self.named(report, "spine:b24")], ["spine_invalid"])
        self.assertNotIn("RAW_1C_INVOICE_SECRET_0042", json.dumps(report))
        b24_spine.write_bytes(spine_original)
        b24_spine.chmod(0o600)
        self.assertTrue(self.doctor()["ok"])

    def test_stale_snapshots_fail_for_bitrix24_and_odata_onec_but_warn_for_file_export_and_manual(self):
        self._setup_b24_and_onec_tenants()
        # Add a file_export 1C tenant and a manual tenant with the same SNAPSHOT_TS timestamp.
        fe_url = "https://closed-1c.example.invalid/bp/odata/standard.odata"
        fe_settings = {
            "version": 1, "base_url": fe_url, "profile": "1c_bp_30", "currency": "RUB",
            "source_timezone": "Europe/Moscow",
            "outcomes": {"open": ["НеОплачен"], "won": ["Оплачен"], "lost": ["Отменен"]},
            "pagination": "skip",
        }
        bind_onec(self.root, "onec_export", fe_settings, credentials=None)
        fe_loaded = load_settings(fe_settings)
        cur_rub = "cafe0001-0000-4000-8000-000000000001"
        d1 = "0de0a100-0000-4000-8000-000000000001"
        import_onec_snapshot(self.root, "onec_export", {
            "source": "onec", "complete": True, "ib_pin": fe_loaded.ib_pin,
            "fetched_at": "2026-11-07T12:00:00Z",
            "currencies": [{"Ref_Key": cur_rub, "DeletionMark": False, "Code": "643"}],
            "deals": [{"Ref_Key": d1, "DeletionMark": False, "Posted": True, "Date": "2026-11-07T10:00:00",
                       "СуммаДокумента": "12000.00", "ВалютаДокумента_Key": cur_rub, "СтатусОплаты": "Оплачен"}],
        })
        initialize_runtime(self.root, "onec_export", mode="onec")

        manual_pkg = json.loads(files("machine_bridge").joinpath("data/manual.snapshot.example.json").read_text())
        manual_pkg["snapshot_at"] = "2026-11-07T12:00:00Z"
        import_manual(self.root, "manual_t", manual_pkg, now=SNAPSHOT_TS)

        stale_report = run_doctor(self.root, now_ts=SNAPSHOT_TS + 3 * DAY)
        self.assertFalse(stale_report["ok"])
        stale_by_name = {c["name"]: c["status"] for c in stale_report["checks"] if c["code"] == "snapshot_stale"}
        self.assertEqual(stale_by_name, {
            "snapshot:b24": "fail",
            "snapshot:demo": "warning",
            "snapshot:manual_t": "warning",
            "snapshot:onec": "fail",
            "snapshot:onec_export": "warning",
        })

        # Verify file_export + manual + demo alone stay ok=True when stale.
        for live_db in (analytics_path(self.root, "b24"), analytics_path(self.root, "onec")):
            sql(live_db, "UPDATE snapshot_info SET snapshot_at = '2026-11-10T11:00:00Z'")
        only_offline_stale = run_doctor(self.root, now_ts=SNAPSHOT_TS + 3 * DAY)
        self.assertTrue(only_offline_stale["ok"])
        self.assertEqual(
            {c["name"]: c["status"] for c in only_offline_stale["checks"] if c["code"] == "snapshot_stale"},
            {"snapshot:demo": "warning", "snapshot:manual_t": "warning", "snapshot:onec_export": "warning"},
        )

    def test_oversized_and_symlinked_databases_are_rejected_via_bounded_o_nofollow(self):
        ingest_spine(self.root, "demo", demo_spine())
        hosted_path, store, clock = self.hosted()
        store.create_grant("client_a", ttl="30d")

        # 1) Direct _Database O_NOFOLLOW rejects symlinks without reading target.
        outside_db = self.base / "outside_target.sqlite3"
        shutil.copyfile(self.db, outside_db)
        symlink_db = self.base / "symlink.sqlite3"
        symlink_db.symlink_to(outside_db)
        with self.assertRaises(BridgeError) as ctx:
            _Database(symlink_db, prefix="analytics")
        self.assertEqual(ctx.exception.code, "analytics_symlink")

        # 2) Symlinked spine and hosted DBs fail doctor cleanly.
        spine_file = spine_path(self.root, "demo")
        spine_backup = self.base / "spine_backup.sqlite3"
        os.replace(spine_file, spine_backup)
        spine_file.symlink_to(spine_backup)
        hosted_backup = self.base / "hosted_backup.sqlite3"
        os.replace(hosted_path, hosted_backup)
        hosted_path.symlink_to(hosted_backup)
        report = self.doctor(hosted_db=hosted_path, now_ts=int(clock[0]))
        self.assertFalse(report["ok"])
        self.assertIn("spine_symlink", [c["code"] for c in self.named(report, "spine:demo")])
        self.assertIn("hosted_symlink", [c["code"] for c in self.named(report, "hosted_store")])
        spine_file.unlink()
        os.replace(spine_backup, spine_file)
        spine_file.chmod(0o600)
        hosted_path.unlink()
        os.replace(hosted_backup, hosted_path)
        hosted_path.chmod(0o600)
        self.assertTrue(self.doctor(hosted_db=hosted_path, now_ts=int(clock[0]))["ok"])

        # 3) Oversized analytics, spine, and hosted SQLite files (> MAX_DATABASE_BYTES) fail with database_too_large.
        for label, target in (("snapshot:demo", self.db), ("spine:demo", spine_file), ("hosted_store", hosted_path)):
            original = target.read_bytes()
            try:
                os.truncate(target, MAX_DATABASE_BYTES + 1)
                rep = self.doctor(hosted_db=hosted_path, now_ts=int(clock[0]))
                self.assertFalse(rep["ok"])
                self.assertIn(("fail", "database_too_large"),
                              [(c["status"], c["code"]) for c in self.named(rep, label)])
            finally:
                target.write_bytes(original)
                target.chmod(0o600)
        self.assertTrue(self.doctor(hosted_db=hosted_path, now_ts=int(clock[0]))["ok"])


class HostedTests(DoctorCase):
    def test_grant_summary_and_expired_grants(self):
        path, store, clock = self.hosted()
        active = store.create_grant("client_a", ttl="30d", label="Acme 30d")
        store.create_grant("client_b", ttl="1h")
        revoked = store.create_grant("client_c", ttl="30d")
        store.revoke_grant(revoked["grant_id"])
        clock[0] += 7200
        report = self.doctor(hosted_db=path, now_ts=int(clock[0]))
        self.assertTrue(report["ok"])
        self.assertEqual(report["summary"]["hosted"], {"active": 1, "expired": 1, "revoked": 1, "total": 3, "expiring_within_24h": 0})
        self.assertEqual(self.named(report, "hosted_grants"), [{"name": "hosted_grants", "status": "warning", "code": "hosted_grants_expired",
                                                                 "active": 1, "expired": 1, "revoked": 1, "total": 3, "expiring_within_24h": 0}])
        encoded = json.dumps(report)
        for secret in (active["access_token"], revoked["access_token"], "access_token", "token_hash", "Acme 30d", "client_a"):
            self.assertNotIn(secret, encoded)
        store.extend_grant(store.list_grants(status="expired")[0]["grant_id"], ttl="7d")
        report = self.doctor(hosted_db=path, now_ts=int(clock[0]))
        self.assertEqual(self.named(report, "hosted_grants")[0]["status"], "ok")
        self.assertEqual(report["summary"]["hosted"]["active"], 2)

    def test_raw_token_or_secret_in_store_fails(self):
        path, store, clock = self.hosted()
        grant = store.create_grant("client_a", ttl="30d")
        sql(path, "UPDATE hosted_grants SET label = '" + grant["access_token"] + "'")
        report = self.doctor(hosted_db=path, now_ts=int(clock[0]))
        self.assertEqual([(c["status"], c["code"], c["where"]) for c in self.named(report, "hosted_store")],
                         [("fail", "hosted_raw_token", "table")])
        self.assertNotIn(grant["access_token"], json.dumps(report))
        self.assertFalse(report["ok"])
        sql(path, "UPDATE hosted_grants SET label = 'eyJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJzeW50aGV0aWMifQ.c2lnbmF0dXJlLXN5bnRoZXRpYw'")
        report = self.doctor(hosted_db=path, now_ts=int(clock[0]))
        self.assertEqual([c["where"] for c in self.named(report, "hosted_store") if c["code"] == "hosted_raw_token"], ["file", "table"])
        sql(path, "UPDATE hosted_grants SET label = ''", "ALTER TABLE hosted_grants ADD COLUMN access_token TEXT")
        report = self.doctor(hosted_db=path, now_ts=int(clock[0]))
        self.assertEqual([(c["code"], c["marker"]) for c in self.named(report, "hosted_store")], [("hosted_secret_column", "access")])
        self.assertEqual([c["code"] for c in self.named(report, "hosted_grants")], ["hosted_grants_ok"])

    def test_hosted_permissions_and_damage(self):
        path, store, clock = self.hosted()
        store.create_grant("client_a", ttl="30d")
        inspect = lambda: self.doctor(hosted_db=path, now_ts=int(clock[0]))
        self.assertTrue(inspect()["ok"])
        path.chmod(0o644)
        self.assertEqual([c["code"] for c in self.named(inspect(), "hosted_store")], ["hosted_permissions"])
        path.chmod(0o640)
        path.parent.chmod(0o750)
        self.assertTrue(inspect()["ok"])
        path.parent.chmod(0o755)
        self.assertIn("hosted_directory", self.codes(inspect(), "fail"))
        path.parent.chmod(0o770)
        self.assertIn("hosted_directory", self.codes(inspect(), "fail"))
        path.parent.chmod(0o700)
        original = path.read_bytes()
        path.write_bytes(b"broken grant store")
        self.assertIn("database_corrupt", self.codes(inspect(), "fail"))
        path.write_bytes(original)
        path.chmod(0o600)
        self.assertTrue(inspect()["ok"])
        self.assertIn("hosted_missing", self.codes(self.doctor(hosted_db=self.base / "absent.sqlite3"), "fail"))
        (self.root / "hosted.sqlite3").write_bytes(original)
        (self.root / "hosted.sqlite3").chmod(0o600)
        self.assertEqual(self.doctor()["summary"]["hosted"]["total"], 1)

    def test_hosted_lifecycle_warnings(self):
        path, store, clock = self.hosted()
        store.create_grant("demo", ttl="1h")
        pending = store.create_grant("waiting", ttl="30d")
        store.mark_connected(pending["grant_id"], 12345, "alpha", "RUB")
        store.create_grant("soon", ttl="20h")
        inspect = lambda: self.doctor(hosted_db=path, now_ts=int(clock[0]))
        report = inspect()
        self.assertTrue(report["ok"])
        self.assertEqual({(check["code"], tuple(check.get("tenants", ()))) for check in report["checks"]
                          if check["name"] == "hosted_store" and check["status"] == "warning"},
                         {("hosted_grants_expiring", ()), ("hosted_tenant_without_snapshot", ("waiting",))})
        self.assertEqual(report["summary"]["hosted"]["expiring_within_24h"], 2)
        clock[0] += 7200
        report = inspect()
        self.assertEqual(sorted((check["code"], tuple(check.get("tenants", ()))) for check in report["checks"]
                                if check["name"] == "hosted_store" and check["status"] == "warning"),
                         [("hosted_grants_expiring", ()), ("hosted_inactive_tenant_retained", ("demo",)),
                          ("hosted_tenant_without_snapshot", ("waiting",))])
        self.assertEqual(report["summary"]["hosted"], {"active": 2, "expired": 1, "revoked": 0, "total": 3,
                                                       "expiring_within_24h": 1})
        self.assertEqual(self.named(report, "hosted_grants")[0]["code"], "hosted_grants_expired")


class ContractTests(DoctorCase):
    def fingerprint(self):
        return sorted((str(path.relative_to(self.base)), stat.S_IMODE(path.lstat().st_mode), path.lstat().st_mtime_ns,
                       digest(path) if path.is_file() else None) for path in self.base.rglob("*"))

    def test_doctor_is_read_only_and_deterministic(self):
        ingest_spine(self.root, "demo", demo_spine())
        path, store, clock = self.hosted()
        store.create_grant("client_a", ttl="30d")
        before = self.fingerprint()
        first = self.doctor(hosted_db=path, now_ts=int(clock[0]))
        self.assertEqual(first, self.doctor(hosted_db=path, now_ts=int(clock[0])))
        self.assertEqual(self.fingerprint(), before)
        self.assertEqual(first, json.loads(json.dumps(first)))
        (self.private / "identity.key").chmod(0o644)
        self.db.write_bytes(b"broken")
        broken = self.fingerprint()
        report = self.doctor(hosted_db=path, now_ts=int(clock[0]))
        self.assertEqual(self.fingerprint(), broken)
        self.assertFalse(report["ok"])
        with patch("machine_bridge.doctor._inspect", side_effect=OSError("CANARY_SECRET")):
            report = self.doctor(hosted_db=path, now_ts=int(clock[0]))
        self.assertEqual(report["checks"], [{"name": "doctor", "status": "fail", "code": "doctor_failed"}])
        self.assertFalse(report["ok"])
        self.assertNotIn("CANARY_SECRET", json.dumps(report))

    def test_empty_installation_and_argument_validation(self):
        empty = self.base / "empty"
        empty.mkdir(mode=0o700)
        report = run_doctor(empty, now_ts=NOW)
        self.assertEqual([(c["status"], c["code"]) for c in report["checks"]],
                         [("ok", "root_ok"), ("fail", "private_missing"), ("fail", "analytics_missing"),
                          ("warning", "installation_empty"), ("skipped", "hosted_skipped")])
        for bad in (True, -1, 1.5, "86400", None):
            with self.subTest(bad=bad), self.assertRaisesRegex(BridgeError, "^doctor_invalid_argument$"):
                run_doctor(self.root, max_staleness_sec=bad)
        for bad in (True, 1.5, "1796083200", -1, 10**12):
            with self.subTest(bad=bad), self.assertRaisesRegex(BridgeError, "^doctor_invalid_argument$"):
                run_doctor(self.root, now_ts=bad)
        self.assertEqual(run_doctor(self.root, max_staleness_sec=10**10, now_ts=SNAPSHOT_TS)["ok"], True)
        self.assertLess(abs(run_doctor(Path(self.root))["summary"]["now_ts"] - int(datetime.now(UTC).timestamp())), 5)


if __name__ == "__main__":
    unittest.main()
