import json
from importlib.resources import files
from pathlib import Path
import sys
import tempfile
import unittest

from machine_bridge.core import analytics_path, ingest_snapshot
from machine_bridge.demo import QUESTIONS, synthetic_snapshot

try:
    from mcp import Client, StdioServerParameters
    from machine_bridge.mcp_server import build_server
    HAS_MCP = True
except ImportError:
    HAS_MCP = False


@unittest.skipUnless(HAS_MCP, "Install the optional MCP dependency")
class MCPTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        ingest_snapshot(self.root, "alpha", synthetic_snapshot())
        self.database = analytics_path(self.root, "alpha")

    async def test_real_stdio_handshake_tools_answers_and_denials(self):
        parameters = StdioServerParameters(command=sys.executable, args=[
            "-m", "machine_bridge", "mcp", "--database", str(self.database)],
            env={"PYTHONPATH": str(Path(__file__).parents[1] / "src")})
        async with Client(parameters, read_timeout_seconds=10) as client:
            tools = await client.list_tools()
            by_name = {tool.name: tool for tool in tools.tools}
            self.assertEqual(set(by_name), {"bridge_schema", "bridge_query"})
            query_properties = by_name["bridge_query"].input_schema["properties"]
            self.assertEqual(set(query_properties), {"sql", "limit"})
            self.assertTrue(by_name["bridge_query"].annotations.read_only_hint)
            schema = await client.call_tool("bridge_schema", {})
            self.assertFalse(schema.is_error)
            self.assertIn("tables", schema.structured_content)
            for question in QUESTIONS:
                answer = await client.call_tool("bridge_query", {"sql": question["sql"]})
                self.assertFalse(answer.is_error)
                self.assertEqual(answer.structured_content["rows"], question["expected"])
            denied = await client.call_tool("bridge_query", {"sql": "SELECT readfile('/etc/passwd')"})
            self.assertTrue(denied.is_error)
            self.assertNotIn("root:", json.dumps([x.model_dump() for x in denied.content]))
            self.assertNotIn("/etc/passwd", json.dumps([x.model_dump() for x in denied.content]))

    async def test_in_memory_client_cannot_choose_another_database(self):
        async with Client(build_server(self.database), read_timeout_seconds=10) as client:
            result = await client.call_tool("bridge_query", {"sql": "SELECT COUNT(*) FROM deals", "database": "/etc/passwd"})
            # SDK v2 ignores unknown arguments. They never override configuration.
            self.assertFalse(result.is_error)
            self.assertEqual(result.structured_content["rows"], [[8]])

    async def test_manual_package_real_stdio_has_same_queries_and_no_private_fields(self):
        from machine_bridge.runtime import import_manual
        data = files("machine_bridge").joinpath("data")
        package = json.loads(data.joinpath("manual.snapshot.example.json").read_text())
        import_manual(self.root, "manual", package)
        parameters = StdioServerParameters(command=sys.executable, args=[
            "-m", "machine_bridge", "mcp", "--database", str(analytics_path(self.root, "manual"))],
            env={"PYTHONPATH": str(Path(__file__).parents[1] / "src")})
        async with Client(parameters, read_timeout_seconds=10) as client:
            schema = await client.call_tool("bridge_schema", {})
            self.assertFalse(schema.is_error)
            self.assertEqual(schema.structured_content["snapshot"]["source"], "manual")
            encoded = json.dumps(schema.structured_content)
            self.assertNotIn(package["scope"], encoded)
            self.assertNotIn(package["deals"][0]["id"], encoded)
            for question in QUESTIONS:
                answer = await client.call_tool("bridge_query", {"sql": question["sql"]})
                self.assertFalse(answer.is_error)
                self.assertEqual(answer.structured_content["rows"], question["expected"])
            self.assertTrue((await client.call_tool("bridge_query", {"sql": "SELECT * FROM manual"})).is_error)


if __name__ == "__main__":
    unittest.main()
