from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context

from siphai_mcp.mcp.tools.common import not_implemented


def register_network(server: MCPServer) -> None:
    @server.tool()
    async def get_network_flow_summary(context: Context, src_ip: str | None = None, dst_ip: str | None = None, time_range: str | None = None) -> dict[str, Any]:
        return not_implemented("get_network_flow_summary")

    @server.tool()
    async def extract_pcap(context: Context, filter_expression: str, time_range: str | None = None) -> dict[str, Any]:
        return not_implemented("extract_pcap")

    @server.tool()
    async def check_allowlist_or_blocklist(context: Context, indicator: str) -> dict[str, Any]:
        return not_implemented("check_allowlist_or_blocklist")

    @server.tool()
    async def get_waf_events(context: Context, source_ip: str | None = None, target_host: str | None = None, time_range: str | None = None) -> dict[str, Any]:
        return not_implemented("get_waf_events")

    @server.tool()
    async def get_vpn_session_logs(context: Context, username_or_ip: str | None = None, time_range: str | None = None) -> dict[str, Any]:
        return not_implemented("get_vpn_session_logs")

    @server.tool()
    async def block_ip(context: Context, ip_address: str, target_system: str, duration: int | None = None, reason: str = "") -> dict[str, Any]:
        return not_implemented("block_ip")

    @server.tool()
    async def block_domain_or_url(context: Context, indicator: str, target_system: str, reason: str = "") -> dict[str, Any]:
        return not_implemented("block_domain_or_url")

    @server.tool()
    async def block_hash_globally(context: Context, hash_value: str, reason: str = "") -> dict[str, Any]:
        return not_implemented("block_hash_globally")
