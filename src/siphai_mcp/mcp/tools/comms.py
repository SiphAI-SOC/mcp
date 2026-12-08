from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context

from siphai_mcp.mcp.tools.common import not_implemented


def register_comms(server: MCPServer) -> None:
    @server.tool()
    async def notify_channel(context: Context, channel: str, severity: str, summary: str) -> dict:
        return not_implemented("notify_channel")

    @server.tool()
    async def escalate_incident(context: Context, case_id: str, target_tier: str, summary: str) -> dict:
        return not_implemented("escalate_incident")

    @server.tool()
    async def verify_activity_with_user(context: Context, username: str, event_summary: str) -> dict:
        return not_implemented("verify_activity_with_user")

    @server.tool()
    async def generate_incident_report(context: Context, case_id: str, audience_type: str) -> dict:
        return not_implemented("generate_incident_report")

    @server.tool()
    async def export_iocs(context: Context, case_id: str, format: str = "json") -> dict:
        return not_implemented("export_iocs")
