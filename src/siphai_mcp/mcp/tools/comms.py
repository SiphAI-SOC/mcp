from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context
from mcp.types import ToolAnnotations

from siphai_mcp.mcp.handlers.errors import to_tool_error
from siphai_mcp.mcp.tools.common import (
    alert_provider,
    case_provider,
    get_default_author,
    get_reporting,
    get_slack,
    get_telegram,
)

_READ_LOCAL = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)
_NOTIFY_OPEN = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=False,
    open_world_hint=True,
)


def register_comms(server: MCPServer) -> None:
    @server.tool(annotations=_NOTIFY_OPEN)
    async def notify_channel(
        context: Context,
        channel: str,
        severity: str,
        summary: str,
    ) -> dict[str, Any]:
        """Send an alert or incident notification to the configured Slack or Telegram channel.

        Args:
            channel: Target channel identifier (e.g., ``slack``, ``#soc-alerts``, ``telegram``).
            severity: Severity label (e.g., ``low``, ``medium``, ``high``, ``critical``).
            summary: Concise message body to send.

        Returns:
            Dict with ``source``, ``sent`` flag, or ``integration_not_configured`` error.
        """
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

    @server.tool(annotations=_NOTIFY_OPEN)
    async def escalate_incident(
        context: Context,
        case_id: str,
        target_tier: str,
        summary: str,
        author: str = "",
    ) -> dict[str, Any]:
        """Escalate a case by tagging it, recording an audit comment, and notifying Slack/Telegram.

        Args:
            case_id: Case identifier to escalate.
            target_tier: Escalation target (e.g., ``tier2``, ``tier3``, ``ir-lead``).
            summary: Escalation summary and requested actions.
            author: Author attribution (defaults to ``MCP_AGENT_AUTHOR``).

        Returns:
            Dict with case update status and notification delivery result.
        """
        cp = case_provider(context)
        telegram = get_telegram(context)
        slack = get_slack(context)
        resolved_author = author.strip() or get_default_author()
        try:
            tag = f"escalated:{target_tier.strip().lower()}"
            updated = await cp.update_case(case_id, status=2, tags=[tag])
            await cp.add_comment(
                case_id,
                f"[ESCALATION -> {target_tier}] {summary}",
                author=resolved_author,
            )

            notification: dict[str, Any]
            if slack is not None:
                notification = await slack.send_message(
                    channel=f"escalation-{target_tier}",
                    severity="high",
                    summary=f"Case {case_id} escalated to {target_tier}: {summary}",
                )
            elif telegram is not None:
                ok = await telegram._send_message(
                    f"[ESCALATION -> {target_tier}] Case {case_id}: {summary}"
                )
                notification = {"source": "telegram", "sent": ok}
            else:
                notification = {
                    "source": "escalate_incident",
                    "sent": False,
                    "error": "integration_not_configured",
                }

            return {
                "source": "escalate_incident",
                "case_id": case_id,
                "target_tier": target_tier,
                "updated": updated,
                "tag": tag,
                "author": resolved_author,
                "notification": notification,
            }
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "escalate_incident")

    @server.tool(annotations=_NOTIFY_OPEN)
    async def verify_activity_with_user(
        context: Context,
        username: str,
        event_summary: str,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Send an activity verification prompt to a user via the configured messaging integration.

        Args:
            username: Target username or handle.
            event_summary: Brief description of the suspicious activity to confirm.
            dry_run: When ``True`` (default), returns a preview without sending any message.

        Returns:
            Preview dict when ``dry_run=True``, delivery result, or ``integration_not_configured``.
        """
        message = (
            f"Security verification for {username}: Did you perform the following activity? "
            f"{event_summary}"
        )
        if dry_run:
            return {
                "source": "verify_activity_with_user",
                "status": "dry_run",
                "dry_run": True,
                "username": username,
                "message": message,
                "sent": False,
            }

        telegram = get_telegram(context)
        slack = get_slack(context)
        try:
            if slack is not None:
                return await slack.send_message(
                    channel=f"user-verify:{username}",
                    severity="medium",
                    summary=message,
                )
            if telegram is not None:
                ok = await telegram._send_message(message)
                return {
                    "source": "telegram",
                    "sent": ok,
                    "username": username,
                }
            return {
                "source": "verify_activity_with_user",
                "sent": False,
                "username": username,
                "error": "integration_not_configured",
            }
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "verify_activity_with_user")

    @server.tool(annotations=_READ_LOCAL)
    async def generate_incident_report(
        context: Context,
        case_id: str,
        audience_type: str = "technical",
    ) -> dict[str, Any]:
        """Generate a structured JSON and Markdown incident report from a case and linked alerts.

        Args:
            case_id: Case identifier to report on.
            audience_type: ``technical`` (includes IOCs) or ``executive`` (high-level summary).

        Returns:
            Dict containing ``summary``, ``iocs``, and formatted ``markdown``.
        """
        cp = case_provider(context)
        ap = alert_provider(context)
        reporting = get_reporting(context)
        try:
            return await reporting.generate_incident_report(
                cp,
                ap,
                case_id=case_id,
                audience_type=audience_type,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "generate_incident_report")

    @server.tool(annotations=_READ_LOCAL)
    async def export_iocs(
        context: Context,
        case_id: str,
        format: str = "json",
    ) -> dict[str, Any]:
        """Extract and export IOCs from a case and its linked alerts.

        Args:
            case_id: Case identifier to extract indicators from.
            format: Output format: ``json``, ``csv``, or ``stix`` (STIX 2.1 bundle).

        Returns:
            Dict with ``total`` count and format-specific payload (``iocs``, ``content``, or ``bundle``).
        """
        cp = case_provider(context)
        ap = alert_provider(context)
        reporting = get_reporting(context)
        try:
            return await reporting.export_iocs(
                cp,
                ap,
                case_id=case_id,
                fmt=format,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "export_iocs")
