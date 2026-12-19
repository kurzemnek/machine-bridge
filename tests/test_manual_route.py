"""Manual data route: source binding, atomic imports, real local HTTP and CLI."""
import contextlib
import copy
from datetime import datetime, timezone
from http.client import HTTPConnection
from importlib.resources import files
import io
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from machine_bridge.analyst import Analyst
from machine_bridge.cli import main
from machine_bridge.core import analytics_path
from machine_bridge.demo import QUESTIONS
from machine_bridge.errors import BridgeError
from machine_bridge.manual_csv import csv_to_package
from machine_bridge.private_files import read_private_json
from machine_bridge.runtime import initialize_runtime, import_manual, run_once, runtime_status, serve_worker
from machine_bridge.setup_web import SetupPanel, make_setup_server


class ManualRouteTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "state"
        self.data = files("machine_bridge").joinpath("data")
        self.raw = self.data.joinpath("manual.synthetic.csv").read_bytes()
        self.mapping = json.loads(self.data.joinpath("manual.mapping.example.json").read_text())
        self.package = csv_to_package(self.raw, self.mapping)
        self.instant = datetime(2026, 11, 8, 12, tzinfo=timezone.utc)

    def publish(self, package=None):
        return import_manual(self.root, "manual", self.package if package is None else package, now=self.instant)

    def test_manual_import_has_no_scheduler_and_preserves_source_freshness(self):
        initial = initialize_runtime(self.root, "manual", mode="manual")
        self.assertEqual(initial["phase"], "waiting_import")
        self.assertIsNone(initial["next_attempt"])
        result = self.publish()
        self.assertEqual((result["phase"], result["mode"], result["deal_count"]), ("ready", "manual", 8))
        self.assertEqual(result["snapshot_at"], "2026-11-07T12:00:00Z")
        self.assertEqual(result["last_success"], "2026-11-08T12:00:00Z")
        self.assertFalse(result["scheduler_running"])
        self.assertIsNone(result["next_attempt"])
        analyst = Analyst(analytics_path(self.root, "manual"))
        self.assertEqual(analyst.info()["source"], "manual")
        for question in QUESTIONS:
            self.assertEqual(analyst.query(question["sql"])["rows"], question["expected"])
        before = read_private_json(self.root / "private/manual/runtime-status.json")
        for action in (run_once, serve_worker):
            with self.assertRaisesRegex(BridgeError, "^runtime_manual_import_required$"):
                action(self.root, "manual")
        self.assertEqual(read_private_json(self.root / "private/manual/runtime-status.json"), before)

    def test_reimport_replaces_rows_and_keeps_identity(self):
        self.publish()
        analyst = Analyst(analytics_path(self.root, "manual"))
        keys = analyst.query("SELECT deal_key FROM deals ORDER BY deal_key")["rows"]
        self.publish()
        self.assertEqual(keys, analyst.query("SELECT deal_key FROM deals ORDER BY deal_key")["rows"])
        changed = copy.deepcopy(self.package)
        changed["deals"].pop()
        self.publish(changed)
        self.assertEqual(analyst.query("SELECT COUNT(*) FROM deals")["rows"], [[7]])
        changed["deals"] = []
        changed["pipelines"] = []
        self.assertEqual(self.publish(changed)["deal_count"], 0)

    def test_binding_cannot_change_scope_currency_or_timezone(self):
        self.publish()
        database = analytics_path(self.root, "manual")
        prior = database.read_bytes()
        status = runtime_status(self.root, "manual")
        for key, value in [("scope", "another-source"), ("currency", "USD"), ("timezone", "Europe/Moscow")]:
            changed = copy.deepcopy(self.package)
            changed[key] = value
            with self.subTest(key=key), self.assertRaisesRegex(BridgeError, "^manual_binding_mismatch$"):
                self.publish(changed)
            self.assertEqual(database.read_bytes(), prior)
            self.assertEqual(runtime_status(self.root, "manual"), status)

    def test_missing_binding_cannot_adopt_an_existing_database(self):
        self.publish()
        database = analytics_path(self.root, "manual")
        prior = database.read_bytes()
        (self.root / "private/manual/manual.json").unlink()
        changed = copy.deepcopy(self.package)
        changed["scope"] = "another-source"
        with self.assertRaisesRegex(BridgeError, "^runtime_configuration_invalid$"):
            self.publish(changed)
        self.assertEqual(database.read_bytes(), prior)

    def test_manual_cannot_replace_demo_or_live_and_modes_cannot_switch(self):
        for mode in ("demo", "live"):
            root = Path(self.temp.name) / mode
            initialize_runtime(root, "manual", mode=mode)
            with self.assertRaisesRegex(BridgeError, "^runtime_configuration_mismatch$"):
                import_manual(root, "manual", self.package)
            self.assertFalse(analytics_path(root, "manual").exists())
        self.publish()
        for mode in ("demo", "live"):
            with self.assertRaisesRegex(BridgeError, "^runtime_configuration_mismatch$"):
                initialize_runtime(self.root, "manual", mode=mode)

    def test_bad_package_and_failed_publication_keep_previous_database_and_success(self):
        self.publish()
        database = analytics_path(self.root, "manual")
        prior = database.read_bytes()
        success = runtime_status(self.root, "manual")["last_success"]
        bad = copy.deepcopy(self.package)
        bad["deals"][0]["budget_minor"] = -1
        with self.assertRaises(BridgeError):
            self.publish(bad)
        with patch("machine_bridge.core._write_database", side_effect=OSError("SECRET_CANARY")):
            with self.assertRaisesRegex(BridgeError, "^runtime_storage_failed$"):
                self.publish()
        status = runtime_status(self.root, "manual")
        self.assertEqual(status["last_success"], success)
        self.assertEqual(database.read_bytes(), prior)
        self.assertNotIn("SECRET_CANARY", json.dumps(status))

    def test_cli_inspection_validation_import_and_safe_json_failures(self):
        csv = Path(self.temp.name) / "input.csv"
        mapping = Path(self.temp.name) / "mapping.json"
        package = Path(self.temp.name) / "package.json"
        csv.write_bytes(self.raw)
        mapping.write_text(json.dumps(self.mapping, ensure_ascii=False))
        package.write_text(json.dumps(self.package))
        for args in [
            ["csv-inspect", "--file", str(csv)],
            ["package-validate", "--file", str(package)],
            ["package-schema"],
            ["csv-import", "--file", str(csv), "--mapping", str(mapping), "--state", str(self.root), "--tenant", "manual"],
            ["package-import", "--file", str(package), "--state", str(self.root), "--tenant", "manual"],
        ]:
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = main(args)
            self.assertEqual(code, 0, err.getvalue())
            self.assertIsInstance(json.loads(out.getvalue()), dict)
            self.assertNotIn("Основная", out.getvalue())
        for raw in ['{"version":1,"version":1}', '{"version":NaN}', '[' * 2000]:
            package.write_text(raw)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(main(["package-validate", "--file", str(package)]), 2)
            self.assertEqual(json.loads(err.getvalue())["error"], "input_invalid")

    def test_cli_symlink_input_rejected_without_reading_target(self):
        target = Path(self.temp.name) / "private.json"
        target.write_text(json.dumps(self.package))
        link = Path(self.temp.name) / "input.json"
        link.symlink_to(target)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(main(["package-validate", "--file", str(link)]), 2)
        self.assertEqual(json.loads(err.getvalue())["error"], "input_invalid")

    def test_real_http_manual_import_security_status_and_mcp_export(self):
        panel = SetupPanel(self.root, "manual", mode="manual")
        server = make_setup_server(panel, port=0)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        def stop():
            server.shutdown(); server.server_close(); thread.join(3)
            self.assertFalse(thread.is_alive())
        self.addCleanup(stop)
        def request(path, value=None, authorized=True, origin=None):
            headers = {"Host": server.expected_host, "Content-Type": "application/json", "Origin": origin or server.origin}
            if authorized:
                headers["Authorization"] = "Bearer " + server.setup_key
            connection = HTTPConnection("127.0.0.1", server.server_port, timeout=5)
            try:
                connection.request("GET" if value is None else "POST", path,
                                   None if value is None else json.dumps(value).encode(), headers)
                response = connection.getresponse()
                return response.status, response.read()
            finally:
                connection.close()
        value = {"csv": self.raw.decode("utf-8-sig"), "mapping": self.mapping}
        logs = io.StringIO()
        with contextlib.redirect_stdout(logs), contextlib.redirect_stderr(logs):
            self.assertEqual(request("/api/manual-import", value, authorized=False)[0], 400)
            self.assertEqual(request("/api/manual-import", value, origin="https://evil.invalid")[0], 400)
            self.assertEqual(request("/api/manual-import", value)[0], 200)
            status, raw = request("/api/status")
            state = json.loads(raw)
            self.assertEqual((status, state["phase"], state["mode"], state["deal_count"]), (200, "ready", "manual", 8))
            self.assertFalse(state["scheduler_running"])
            self.assertEqual(request("/api/sync", {})[0], 400)
            status, raw = request("/api/mcp-config")
            self.assertEqual(status, 200)
            self.assertNotIn(b"private", raw)
            self.assertNotIn(b"scope", raw)
            value["mapping"]["scope"] = "different-source"
            self.assertEqual(request("/api/manual-import", value)[0], 400)
        self.assertEqual(logs.getvalue(), "")
        self.assertEqual(Analyst(analytics_path(self.root, "manual")).query("SELECT COUNT(*) FROM deals")["rows"], [[8]])


if __name__ == "__main__":
    unittest.main()
