from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context

from siphai_mcp.mcp.tools.common import not_implemented


def register_cmdb(server: MCPServer) -> None:
    @server.tool()
    async def get_asset_context(context: Context, hostname_or_ip: str) -> dict[str, Any]:
        return not_implemented("get_asset_context")

    @server.tool()
    async def get_asset_vulnerabilities(context: Context, hostname_or_ip: str, min_severity: str | None = None) -> dict[str, Any]:
        return not_implemented("get_asset_vulnerabilities")

    @server.tool()
    async def check_change_management_tickets(context: Context, asset_or_user: str, time_range: str | None = None) -> dict[str, Any]:
        return not_implemented("check_change_management_tickets")

    @server.tool()
    async def trigger_vulnerability_scan(context: Context, target_ip_or_host: str) -> dict[str, Any]:
        return not_implemented("trigger_vulnerability_scan")
