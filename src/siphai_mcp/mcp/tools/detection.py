from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context
from mcp.types import ToolAnnotations

from siphai_mcp.mcp.handlers.errors import to_tool_error
from siphai_mcp.mcp.tools.common import get_default_author, get_detection

_READ_LOCAL = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)
_WRITE_LOCAL = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)


def register_detection(server: MCPServer) -> None:
    @server.tool(annotations=_WRITE_LOCAL)
    async def add_ioc_to_watchlist(
        context: Context,
        ioc_type: str,
        value: str,
        expiration: str | None = None,
        reason: str = "",
        author: str = "",
    ) -> dict[str, Any]:
        """Add an IOC (IP, domain, URL, or hash) to the Elasticsearch watchlist index.

        Args:
            ioc_type: Type of indicator (e.g., ``ip``, ``domain``, ``url``, ``hash``).
            value: Indicator value to watch.
            expiration: Optional ISO-8601 expiration timestamp.
            reason: Analyst justification for watching the indicator.
            author: Author attribution (defaults to ``MCP_AGENT_AUTHOR``).

        Returns:
            Dict with index name, deterministic document ID, and stored watchlist entry.
        """
        det = get_detection(context)
        resolved_author = author.strip() or get_default_author()
        try:
            return await det.add_ioc_to_watchlist(
                ioc_type=ioc_type,
                value=value,
                expiration=expiration,
                reason=reason,
                author=resolved_author,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "add_ioc_to_watchlist")

    @server.tool(annotations=_WRITE_LOCAL)
    async def propose_suppression_rule(
        context: Context,
        rule_id: str,
        condition: str,
        justification: str,
        author: str = "",
    ) -> dict[str, Any]:
        """Record a proposed suppression/exception rule for human review (never auto-activates).

        Args:
            rule_id: Detection rule identifier to tune.
            condition: KQL/ECS exception condition to suppress.
            justification: Reason and evidence supporting the suppression.
            author: Author attribution (defaults to ``MCP_AGENT_AUTHOR``).

        Returns:
            Dict with proposal ID, index name, and stored proposal document.
        """
        det = get_detection(context)
        resolved_author = author.strip() or get_default_author()
        try:
            return await det.propose_suppression_rule(
                rule_id=rule_id,
                condition=condition,
                justification=justification,
                author=resolved_author,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "propose_suppression_rule")

    @server.tool(annotations=_READ_LOCAL)
    async def get_rule_false_positive_rate(
        context: Context,
        rule_id: str,
        days: int = 30,
    ) -> dict[str, Any]:
        """Calculate a detection rule's alert volume and closed/false-positive ratio.

        Args:
            rule_id: Detection rule ID (``kibana.alert.rule.id`` or ``rule_id``).
            days: Lookback window in days (default: 30).

        Returns:
            Dict with total alerts, closed count, false_positive_rate, and status breakdown.
        """
        det = get_detection(context)
        try:
            return await det.get_rule_false_positive_rate(rule_id=rule_id, days=days)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_rule_false_positive_rate")
