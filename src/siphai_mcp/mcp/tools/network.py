from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context
from mcp.types import ToolAnnotations

from siphai_mcp.mcp.handlers.errors import to_tool_error
from siphai_mcp.mcp.handlers.guardrails import check_hitl_guardrail
from siphai_mcp.mcp.tools.common import get_network

_READ_LOCAL = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)
_DESTRUCTIVE = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=True,
    idempotent_hint=False,
    open_world_hint=True,
)


def register_network(server: MCPServer) -> None:
    @server.tool(annotations=_READ_LOCAL)
    async def get_network_flow_summary(
        context: Context,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        time_range: str | None = None,
        port: int | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Search firewall and network flow logs in Elasticsearch.

        Args:
            src_ip: Optional source IP filter.
            dst_ip: Optional destination IP filter.
            time_range: Relative lookback window (default: ``24h``).
            port: Optional destination port filter.
            limit: Maximum number of flow events to return.

        Returns:
            Dict with total count and matching flow records.
        """
        net = get_network(context)
        try:
            return await net.get_network_flows(
                src_ip=src_ip,
                dst_ip=dst_ip,
                port=port,
                time_range=time_range or "24h",
                limit=limit,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_network_flow_summary")

    @server.tool(annotations=_READ_LOCAL)
    async def extract_pcap(
        context: Context,
        filter_expression: str,
        time_range: str | None = None,
    ) -> dict[str, Any]:
        """Request a packet capture extraction (requires full-packet-capture sensor integration).

        Args:
            filter_expression: BPF/display filter expression.
            time_range: Optional relative time range.

        Returns:
            Status dict returning ``integration_not_configured`` when no PCAP sensor is wired.
        """
        return {
            "source": "elastic_network",
            "action": "extract_pcap",
            "filter_expression": filter_expression,
            "time_range": time_range,
            "error": "integration_not_configured",
        }

    @server.tool(annotations=_READ_LOCAL)
    async def check_allowlist_or_blocklist(context: Context, indicator: str) -> dict[str, Any]:
        """Check whether an indicator exists in the Elasticsearch ``siphai-watchlist`` index.

        Args:
            indicator: IP, domain, URL, or hash to search.

        Returns:
            Dict with ``found`` boolean, ``count``, and matching watchlist entries.
        """
        net = get_network(context)
        try:
            return await net.check_allowlist_or_blocklist(indicator)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "check_allowlist_or_blocklist")

    @server.tool(annotations=_READ_LOCAL)
    async def get_waf_events(
        context: Context,
        source_ip: str | None = None,
        target_host: str | None = None,
        time_range: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Search WAF and web proxy logs in Elasticsearch.

        Args:
            source_ip: Optional client/source IP filter.
            target_host: Optional target host filter (reserved for future provider filtering).
            time_range: Relative lookback window (default: ``24h``).
            limit: Maximum number of events to return.

        Returns:
            Dict with total count and matching web/WAF events.
        """
        net = get_network(context)
        try:
            return await net.get_waf_events(
                source_ip=source_ip,
                time_range=time_range or "24h",
                limit=limit,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_waf_events")

    @server.tool(annotations=_READ_LOCAL)
    async def get_vpn_session_logs(
        context: Context,
        username_or_ip: str | None = None,
        time_range: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Search VPN session logs in Elasticsearch.

        Args:
            username_or_ip: Optional username or source IP filter.
            time_range: Relative lookback window (default: ``24h``).
            limit: Maximum number of events to return.

        Returns:
            Dict with total count and matching VPN events.
        """
        net = get_network(context)
        try:
            return await net.get_vpn_logs(
                username_or_ip=username_or_ip,
                time_range=time_range or "24h",
                limit=limit,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_vpn_session_logs")

    @server.tool(annotations=_DESTRUCTIVE)
    async def block_ip(
        context: Context,
        ip_address: str,
        target_system: str,
        duration: int | None = None,
        reason: str = "",
        dry_run: bool = True,
        approval_token: str | None = None,
        author: str = "",
    ) -> dict[str, Any]:
        """Block an IP address on a firewall/WAF target system (HITL-guarded, dry_run=True default).

        Args:
            ip_address: IP address to block.
            target_system: Target control plane (e.g., ``firewall``, ``waf``).
            duration: Optional block duration in seconds or minutes.
            reason: Incident justification for blocking the IP.
            dry_run: When ``True`` (default), returns a preview without executing.
            approval_token: Human approval token required when ``dry_run=False``.
            author: Author attribution (defaults to ``MCP_AGENT_AUTHOR``).

        Returns:
            Dry-run preview, ``approval_required`` error, or provider response.
        """
        blocked = check_hitl_guardrail(
            "block_ip",
            dry_run=dry_run,
            approval_token=approval_token,
            author=author,
            target=f"{target_system}:{ip_address}",
            reason=reason,
        )
        if blocked is not None:
            return blocked
        net = get_network(context)
        expiration = f"{duration}s" if duration is not None else None
        try:
            return await net.block_ip(
                ip_address,
                reason,
                expiration=expiration,
                dry_run=False,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "block_ip")

    @server.tool(annotations=_DESTRUCTIVE)
    async def block_domain_or_url(
        context: Context,
        indicator: str,
        target_system: str,
        reason: str = "",
        dry_run: bool = True,
        approval_token: str | None = None,
        author: str = "",
    ) -> dict[str, Any]:
        """Block a domain or URL at DNS/proxy/firewall level (HITL-guarded, dry_run=True default).

        Args:
            indicator: Domain or full URL to block.
            target_system: Target control plane (e.g., ``dns``, ``proxy``).
            reason: Incident justification for blocking.
            dry_run: When ``True`` (default), returns a preview without executing.
            approval_token: Human approval token required when ``dry_run=False``.
            author: Author attribution (defaults to ``MCP_AGENT_AUTHOR``).

        Returns:
            Dry-run preview, ``approval_required`` error, or provider response.
        """
        blocked = check_hitl_guardrail(
            "block_domain_or_url",
            dry_run=dry_run,
            approval_token=approval_token,
            author=author,
            target=f"{target_system}:{indicator}",
            reason=reason,
        )
        if blocked is not None:
            return blocked
        net = get_network(context)
        try:
            return await net.block_domain_or_url(indicator, reason, dry_run=False)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "block_domain_or_url")

    @server.tool(annotations=_DESTRUCTIVE)
    async def block_hash_globally(
        context: Context,
        hash_value: str,
        reason: str = "",
        dry_run: bool = True,
        approval_token: str | None = None,
        author: str = "",
    ) -> dict[str, Any]:
        """Add a file hash to the global blocklist across EDR/network controls (HITL-guarded).

        Args:
            hash_value: Cryptographic hash (MD5/SHA-1/SHA-256) to block.
            reason: Incident justification for blocking the hash.
            dry_run: When ``True`` (default), returns a preview without executing.
            approval_token: Human approval token required when ``dry_run=False``.
            author: Author attribution (defaults to ``MCP_AGENT_AUTHOR``).

        Returns:
            Dry-run preview, ``approval_required`` error, or provider response.
        """
        blocked = check_hitl_guardrail(
            "block_hash_globally",
            dry_run=dry_run,
            approval_token=approval_token,
            author=author,
            target=hash_value,
            reason=reason,
        )
        if blocked is not None:
            return blocked
        net = get_network(context)
        try:
            return await net.block_hash_globally(hash_value, reason, dry_run=False)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "block_hash_globally")
