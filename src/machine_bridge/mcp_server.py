"""stdio MCP transport exposing only the configured analytics database."""

from pathlib import Path
from typing import Any

from .analyst import Analyst
from .errors import BridgeError
from . import __version__


def build_server(database: Path):
    try:
        from mcp.server import MCPServer
        from mcp.server.mcpserver.exceptions import ToolError
        from mcp.types import ToolAnnotations
    except ImportError:
        raise BridgeError("mcp_dependency_missing") from None

    analyst = Analyst(database)
    server = MCPServer(
        "Машинный мост", version=__version__, log_level="ERROR",
        instructions=(
            "Read bridge_schema before querying. Query only published analytics. "
            "Budget is not payment/revenue. Report snapshot freshness, period and SQL. "
            "No payment/spend/history sources are available. Money is integer minor units. "
            "Do not infer missing metrics or merge different currencies."
        ),
    )
    hints = ToolAnnotations(readOnlyHint=True, destructiveHint=False,
                            idempotentHint=True, openWorldHint=False)

    @server.tool(annotations=hints, structured_output=True)
    def bridge_schema() -> dict[str, Any]:
        """Get the permitted tables, joins, units, metric limits and snapshot freshness."""
        try:
            return analyst.schema()
        except BridgeError as exc:
            raise ToolError(exc.code) from None

    @server.tool(annotations=hints, structured_output=True)
    def bridge_query(sql: str, limit: int = 200) -> dict[str, Any]:
        """Execute a bounded, read-only SELECT for this installation. No tenant/path parameter."""
        try:
            return analyst.query(sql, limit)
        except BridgeError as exc:
            raise ToolError(exc.code) from None

    return server


def serve(database: Path) -> None:
    build_server(database).run(transport="stdio")
