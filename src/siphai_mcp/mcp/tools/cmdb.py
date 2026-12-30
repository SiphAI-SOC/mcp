from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context
from mcp.types import ToolAnnotations

from siphai_mcp.mcp.handlers.errors import to_tool_error
from siphai_mcp.mcp.tools.common import get_cmdb

_READ_OPEN = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=True,
)
_SUBMIT_OPEN = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=False,
    open_world_hint=True,
)


def register_cmdb(server: MCPServer) -> None:
    @server.tool(annotations=_READ_OPEN)
    async def get_asset_context(context: Context, hostname_or_ip: str) -> dict[str, Any]:
        """Look up asset ownership, criticality, environment, and tags from the CMDB.

        Args:
            hostname_or_ip: Hostname or IP address of the asset.

        Returns:
            Asset metadata dict or ``integration_not_configured``.
        """
        cmdb = get_cmdb(context)
        try:
            return await cmdb.get_asset_info(hostname_or_ip)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_asset_context")

    @server.tool(annotations=_READ_OPEN)
    async def get_asset_vulnerabilities(
        context: Context,
        hostname_or_ip: str,
        min_severity: str | None = None,
    ) -> dict[str, Any]:
        """Retrieve known vulnerabilities affecting an asset from vulnerability management.

        Args:
            hostname_or_ip: Hostname or IP address of the asset.
            min_severity: Optional minimum severity filter (e.g., ``high``, ``critical``).

        Returns:
            Vulnerability list dict or ``integration_not_configured``.
        """
        return {
            "source": "cmdb",
            "action": "get_asset_vulnerabilities",
            "hostname_or_ip": hostname_or_ip,
            "min_severity": min_severity,
            "error": "integration_not_configured",
        }

    @server.tool(annotations=_READ_OPEN)
    async def check_change_management_tickets(
        context: Context,
        asset_or_user: str,
        time_range: str | None = None,
    ) -> dict[str, Any]:
        """Check change management / ITSM tickets to determine if observed activity was authorized.

        Args:
            asset_or_user: Hostname, IP, or username to correlate with change records.
            time_range: Optional relative lookback window.

        Returns:
            Ticket list dict or ``integration_not_configured``.
        """
        return {
            "source": "cmdb",
            "action": "check_change_management_tickets",
            "asset_or_user": asset_or_user,
            "time_range": time_range,
            "error": "integration_not_configured",
        }

    @server.tool(annotations=_SUBMIT_OPEN)
    async def trigger_vulnerability_scan(
        context: Context,
        target_ip_or_host: str,
    ) -> dict[str, Any]:
        """Trigger an on-demand vulnerability scan against a target host or IP.

        Args:
            target_ip_or_host: Target IP address or hostname to scan.

        Returns:
            Scan job status dict or ``integration_not_configured``.
        """
        return {
            "source": "cmdb",
            "action": "trigger_vulnerability_scan",
            "target_ip_or_host": target_ip_or_host,
            "error": "integration_not_configured",
        }
