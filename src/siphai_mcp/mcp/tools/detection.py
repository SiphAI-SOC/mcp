from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context

from siphai_mcp.mcp.tools.common import not_implemented


def register_detection(server: MCPServer) -> None:
    @server.tool()
    async def add_ioc_to_watchlist(context: Context, ioc_type: str, value: str, expiration: str | None = None, reason: str = "") -> dict[str, Any]:
        return not_implemented("add_ioc_to_watchlist")

    @server.tool()
    async def propose_suppression_rule(context: Context, rule_id: str, condition: str, justification: str) -> dict[str, Any]:
        return not_implemented("propose_suppression_rule")

    @server.tool()
    async def get_rule_false_positive_rate(context: Context, rule_id: str, days: int = 30) -> dict[str, Any]:
        return not_implemented("get_rule_false_positive_rate")
