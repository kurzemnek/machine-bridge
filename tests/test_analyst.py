import copy
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from machine_bridge.analyst import Analyst
from machine_bridge.core import analytics_path, ingest_snapshot
from machine_bridge.demo import QUESTIONS, synthetic_snapshot
from machine_bridge.errors import BridgeError


class AnalystTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = synthetic_snapshot()
        ingest_snapshot(self.root, "alpha", self.source)
        self.path = analytics_path(self.root, "alpha")
        self.analyst = Analyst(self.path)

    def test_known_business_answers_and_freshness(self):
        for question in QUESTIONS:
            with self.subTest(question=question["question"]):
                result = self.analyst.query(question["sql"])
                self.assertEqual(result["rows"], question["expected"])
                self.assertFalse(result["truncated"])
                self.assertEqual(result["snapshot"]["snapshot_at"], self.source["fetched_at"])

    def test_current_pipeline_and_stage_breakdown(self):
        result = self.analyst.query("SELECT p.pipeline_key, COUNT(*) FROM deals d JOIN pipelines p ON d.pipeline_key=p.pipeline_key GROUP BY p.pipeline_key")
        self.assertEqual(sorted(row[1] for row in result["rows"]), [4, 4])
        self.assertEqual(sum(row[1] for row in self.analyst.query("SELECT stage_key, COUNT(*) FROM deals GROUP BY stage_key")["rows"]), 8)

    def test_writes_and_database_escape_rejected(self):
        attacks = [
            "DELETE FROM deals", "UPDATE deals SET budget_minor=0", "DROP TABLE deals",
            "WITH x AS (SELECT 1) DELETE FROM deals", "PRAGMA database_list",
            "ATTACH DATABASE ':memory:' AS secret", "SELECT * FROM sqlite_master",
            "SELECT * FROM pragma_database_list", "SELECT load_extension('/tmp/secret')",
            "SELECT readfile('/etc/passwd')", "SELECT writefile('/tmp/no', 'oops')",
            "SELECT 1; DELETE FROM deals", "SELECT * FROM tokens", "SELECT * FROM identity",
        ]
        before = self.path.read_bytes()
        for attack in attacks:
            with self.subTest(sql=attack), self.assertRaises(BridgeError):
                self.analyst.query(attack)
        self.assertEqual(before, self.path.read_bytes())
        self.assertEqual(self.analyst.query("SELECT COUNT(*) FROM deals")["rows"], [[8]])

    def test_other_tenant_cannot_be_selected_from_sql(self):
        changed = copy.deepcopy(self.source)
        changed["leads"] = changed["leads"][:1]
        ingest_snapshot(self.root, "beta", changed)
        other_path = analytics_path(self.root, "beta")
        with self.assertRaises(BridgeError):
            self.analyst.query(f"ATTACH DATABASE '{other_path}' AS beta")
        with self.assertRaises(BridgeError):
            self.analyst.query("SELECT * FROM beta.deals")
        self.assertEqual(self.analyst.query("SELECT COUNT(*) FROM deals")["rows"], [[8]])
        self.assertEqual(Analyst(other_path).query("SELECT COUNT(*) FROM deals")["rows"], [[1]])

    def test_expensive_and_memory_queries_rejected(self):
        for sql in ["SELECT randomblob(1000000000)", "SELECT zeroblob(1000000000)",
                    "WITH RECURSIVE t(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM t) SELECT sum(n) FROM t"]:
            with self.subTest(sql=sql), self.assertRaises(BridgeError):
                self.analyst.query(sql)

    def test_row_bound_and_large_result_bound(self):
        result = self.analyst.query("SELECT deal_key FROM deals ORDER BY deal_key", limit=3)
        self.assertEqual(result["row_count"], 3)
        self.assertTrue(result["truncated"])
        with self.assertRaises(BridgeError):
            self.analyst.query("SELECT 1", limit=201)
        with self.assertRaises(BridgeError):
            self.analyst.query("SELECT 1", limit=True)
        text = "z" * 10000
        with self.assertRaises(BridgeError):
            self.analyst.query(f"SELECT '{text}' FROM deals")

    def test_safe_errors_do_not_echo_query_or_sqlite_message(self):
        canary = "SYNTHETIC_SECRET_MUST_NOT_APPEAR"
        with self.assertRaises(BridgeError) as ctx:
            self.analyst.query(f"SELECT * FROM \"{canary}\"")
        self.assertEqual(str(ctx.exception), "query_rejected")
        self.assertNotIn(canary, str(ctx.exception))

    def test_snapshot_update_failure_preserves_prior_answer(self):
        previous = self.analyst.info()
        bad = copy.deepcopy(self.source)
        bad["complete"] = False
        with self.assertRaises(BridgeError):
            ingest_snapshot(self.root, "alpha", bad)
        self.assertEqual(previous, self.analyst.info())
        self.assertEqual(self.analyst.query(QUESTIONS[0]["sql"])["rows"], [[8]])
        changed = copy.deepcopy(self.source)
        changed["leads"].pop()
        ingest_snapshot(self.root, "alpha", changed)
        self.assertEqual(self.analyst.query(QUESTIONS[0]["sql"])["rows"], [[7]])

    def test_large_integers_are_exact_strings_and_nonfinite_results_rejected(self):
        result = self.analyst.query("SELECT 9007199254740993 AS exact")
        self.assertEqual(result["rows"], [["9007199254740993"]])
        with self.assertRaises(BridgeError):
            self.analyst.query("SELECT 1e999")

    def test_schema_and_rows_contain_no_raw_fields(self):
        value = json.dumps({"schema": self.analyst.schema(),
                            "data": self.analyst.query("SELECT * FROM deals")}, ensure_ascii=False)
        for marker in ["Иван", "@", "+70000000000", "RAW_SECRET", "custom_fields_values"]:
            self.assertNotIn(marker, value)
        self.assertFalse(self.analyst.schema()["capabilities"]["payments"])

    def test_missing_snapshot_has_safe_error(self):
        with self.assertRaises(BridgeError) as ctx:
            Analyst(self.root / "missing.sqlite3").query("SELECT COUNT(*) FROM deals")
        self.assertEqual(ctx.exception.code, "snapshot_missing")


if __name__ == "__main__":
    unittest.main()
