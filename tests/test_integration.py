import contextlib
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from machine_bridge.amocrm import AmoClient, save_tokens
from machine_bridge.analyst import Analyst
from machine_bridge.cli import main
from machine_bridge.core import analytics_path, ingest_snapshot
from machine_bridge.demo import QUESTIONS, synthetic_snapshot
from machine_bridge.errors import BridgeError


class IntegrationTests(unittest.TestCase):
    def test_api_shape_to_published_database_and_failed_refresh(self):
        source = synthetic_snapshot()
        failing = False

        def transport(method, url, headers, body, timeout, max_bytes):
            path = urlsplit(url).path
            if path == "/api/v4/account":
                value = {"id": source["account"]["id"], "name": "RAW_ACCOUNT_CANARY", "_embedded": {
                    "datetime_settings": {"timezone": source["account"]["timezone"]}}}
            elif path == "/api/v4/leads/pipelines":
                value = {"_embedded": {"pipelines": source["pipelines"]}}
            else:
                if failing:
                    return 500, {}, b"SECRET_AND_RAW_PII_IN_ERROR_BODY"
                value = {"_embedded": {"leads": source["leads"]}}
            return 200, {}, json.dumps(value).encode()

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            tokens = root / "private/test/tokens.json"
            save_tokens(tokens, {"access_token": "synthetic-access", "refresh_token": "synthetic-refresh"})
            client = AmoClient("synthetic", "integration-id", "https://bridge.example/callback",
                               tokens, currency="RUB", transport=transport)
            ingest_snapshot(root, "test", client.fetch_snapshot())
            analyst = Analyst(analytics_path(root, "test"))
            for q in QUESTIONS:
                self.assertEqual(analyst.query(q["sql"])["rows"], q["expected"])
            prior = analyst.info()
            failing = True
            with patch("machine_bridge.amocrm.time.sleep"), self.assertRaises(BridgeError):
                ingest_snapshot(root, "test", client.fetch_snapshot())
            self.assertEqual(prior, analyst.info())
            published = analytics_path(root, "test").read_bytes()
            for raw in [b"RAW_ACCOUNT_CANARY", b"synthetic-access", b"SECRET_AND_RAW"]:
                self.assertNotIn(raw, published)

    def test_cli_demo_and_errors_are_safe(self):
        with tempfile.TemporaryDirectory() as temp:
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = main(["demo", "--state", temp])
            self.assertEqual(code, 0)
            self.assertTrue(json.loads(output.getvalue())["passed"])
            invalid = Path(temp) / "bad.json"
            invalid.write_text("RAW_PII_SECRET_NOT_VALID_JSON")
            error = io.StringIO()
            with contextlib.redirect_stderr(error):
                code = main(["import", "--state", temp, "--tenant", "test", "--file", str(invalid)])
            self.assertEqual(code, 2)
            self.assertNotIn("RAW_PII", error.getvalue())
            self.assertEqual(json.loads(error.getvalue())["error"], "input_invalid")

    def test_invalid_unicode_query_has_fixed_error(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaises(BridgeError) as error:
                Analyst(Path(temp) / "none.sqlite3").query("SELECT '\ud800'")
            self.assertEqual(error.exception.code, "query_invalid")


if __name__ == "__main__":
    unittest.main()
