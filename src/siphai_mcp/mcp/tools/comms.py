from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context

from siphai_mcp.mcp.handlers.errors import to_tool_error
from siphai_mcp.mcp.tools.common import get_slack, get_telegram, not_implemented


def register_comms(server: MCPServer) -> None:
    @server.tool()
    async def notify_channel(
        context: Context,
        channel: str,
        severity: str,
        summary: str,
    ) -> dict[str, Any]:
        target = channel.strip().lower()
        telegram = get_telegram(context)
        slack = get_slack(context)
        try:
            if target == "slack" or target.startswith("#"):
                if slack is not None:
                    return await slack.send_message(channel=channel, severity=severity, summary=summary)
                if telegram is not None:
                    text = f"[{severity.upper()}] {channel}: {summary}"
                    ok = await telegram._send_message(text)
                    return {
                        "source": "telegram",
                        "sent": ok,
                        "channel": channel,
                        "severity": severity.strip().lower(),
                    }
            else:
                if telegram is not None:
                    text = f"[{severity.upper()}] {channel}: {summary}"
                    ok = await telegram._send_message(text)
                    return {
                        "source": "telegram",
                        "sent": ok,
                        "channel": channel,
                        "severity": severity.strip().lower(),
                    }
                if slack is not None:
                    return await slack.send_message(channel=channel, severity=severity, summary=summary)
            return {
                "source": "notify_channel",
                "sent": False,
                "channel": channel,
                "error": "integration_not_configured",
            }
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "notify_channel")

    @server.tool()
    async def escalate_incident(
        context: Context,
        case_id: str,
        target_tier: str,
        summary: str,
    ) -> dict[str, Any]:
        return not_implemented("escalate_incident")

    @server.tool()
    async def verify_activity_with_user(
        context: Context,
        username: str,
        event_summary: str,
    ) -> dict[str, Any]:
        return not_implemented("verify_activity_with_user")

    @server.tool()
    async def generate_incident_report(
        context: Context,
        case_id: str,
        audience_type: str,
    ) -> dict[str, Any]:
        return not_implemented("generate_incident_report")

    @server.tool()
    async def export_iocs(
        context: Context,
        case_id: str,
        format: str = "json",
    ) -> dict[str, Any]:
        return not_implemented("export_iocs")
