from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context
from mcp.types import ToolAnnotations

from siphai_mcp.mcp.handlers.errors import to_tool_error
from siphai_mcp.mcp.tools.common import get_siem_logs

_READ_LOCAL = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)


def register_logs(server: MCPServer) -> None:
    @server.tool(annotations=_READ_LOCAL)
    async def query_siem_logs(
        context: Context,
        query: str,
        index_or_source: str = ".alerts-*",
        time_range: str | None = None,
        fields: list[str] | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Run a KQL/Lucene query against Elasticsearch SIEM indices.

        Args:
            query: Search query string.
            index_or_source: Index pattern to search (default: ``.alerts-*``).
            time_range: Optional relative time range (e.g., ``1h``, ``24h``, ``7d``).
            fields: Optional list of ECS fields to include.
            limit: Maximum number of log events to return.

        Returns:
            Dict with total hits, count, and matching log documents.
        """
        siem = get_siem_logs(context)
        try:
            return await siem.query_logs(
                query=query,
                index=index_or_source,
                time_range=time_range,
                fields=fields,
                limit=limit,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "query_siem_logs")

    @server.tool(annotations=_READ_LOCAL)
    async def aggregate_siem_logs(
        context: Context,
        query: str,
        group_by: str,
        index_or_source: str = ".alerts-*",
        metric: str = "count",
        time_range: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """Aggregate SIEM logs grouped by an ECS field (top values, counts, cardinality).

        Args:
            query: Search query string.
            group_by: ECS field name to bucket on (e.g., ``source.ip``).
            index_or_source: Index pattern to aggregate (default: ``.alerts-*``).
            metric: Aggregation metric (default: ``count``).
            time_range: Optional relative lookback window.
            limit: Maximum number of buckets to return.

        Returns:
            Dict with aggregation buckets and totals.
        """
        siem = get_siem_logs(context)
        try:
            return await siem.aggregate_logs(
                query=query,
                group_by=group_by,
                index=index_or_source,
                metric=metric,
                time_range=time_range,
                size=limit,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "aggregate_siem_logs")

    @server.tool(annotations=_READ_LOCAL)
    async def get_entity_timeline(
        context: Context,
        entity_type: str,
        entity_value: str,
        start_time: str | None = None,
        end_time: str | None = None,
        indices: list[str] | None = None,
        limit: int = 200,
    ) -> dict[str, Any]:
        """Build a chronological event timeline for a user, host, IP, domain, or hash.

        Args:
            entity_type: Entity type (``user``, ``host``, ``ip``, ``domain``, ``hash``).
            entity_value: Value of the entity to trace.
            start_time: Optional ISO-8601 start timestamp.
            end_time: Optional ISO-8601 end timestamp.
            indices: Optional list of index patterns to search.
            limit: Maximum number of timeline events to return.

        Returns:
            Dict with ordered timeline events for the entity.
        """
        siem = get_siem_logs(context)
        try:
            return await siem.get_entity_timeline(
                entity_type=entity_type,
                entity_value=entity_value,
                start_time=start_time,
                end_time=end_time,
                indices=indices,
                limit=limit,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_entity_timeline")

    @server.tool(annotations=_READ_LOCAL)
    async def search_authentication_logs(
        context: Context,
        username: str | None = None,
        source_ip: str | None = None,
        status: str | None = None,
        time_range: str | None = "24h",
        limit: int = 100,
    ) -> dict[str, Any]:
        """Search authentication and logon events filtered by user, source IP, or outcome.

        Args:
            username: Optional username filter.
            source_ip: Optional source IP filter.
            status: Optional outcome filter (e.g., ``success``, ``failure``).
            time_range: Relative lookback window (default: ``24h``).
            limit: Maximum number of events to return.

        Returns:
            Dict with matching authentication events.
        """
        siem = get_siem_logs(context)
        try:
            return await siem.search_authentication_logs(
                username=username,
                source_ip=source_ip,
                status=status,
                time_range=time_range,
                limit=limit,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "search_authentication_logs")

    @server.tool(annotations=_READ_LOCAL)
    async def search_dns_logs(
        context: Context,
        host_or_domain: str | None = None,
        time_range: str | None = "24h",
        limit: int = 100,
    ) -> dict[str, Any]:
        """Search DNS query logs for a host or queried domain name.

        Args:
            host_or_domain: Optional hostname or DNS query domain filter.
            time_range: Relative lookback window (default: ``24h``).
            limit: Maximum number of events to return.

        Returns:
            Dict with matching DNS log records.
        """
        siem = get_siem_logs(context)
        try:
            return await siem.search_dns_logs(
                host_or_domain=host_or_domain,
                time_range=time_range,
                limit=limit,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "search_dns_logs")

    @server.tool(annotations=_READ_LOCAL)
    async def search_proxy_web_logs(
        context: Context,
        user_or_ip: str | None = None,
        domain_or_url: str | None = None,
        time_range: str | None = "24h",
        limit: int = 100,
    ) -> dict[str, Any]:
        """Search HTTP proxy and web access logs by user, IP, domain, or URL.

        Args:
            user_or_ip: Optional username or client IP filter.
            domain_or_url: Optional destination domain or URL filter.
            time_range: Relative lookback window (default: ``24h``).
            limit: Maximum number of events to return.

        Returns:
            Dict with matching proxy/web log records.
        """
        siem = get_siem_logs(context)
        try:
            return await siem.search_proxy_web_logs(
                user_or_ip=user_or_ip,
                domain_or_url=domain_or_url,
                time_range=time_range,
                limit=limit,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "search_proxy_web_logs")

    @server.tool(annotations=_READ_LOCAL)
    async def search_firewall_logs(
        context: Context,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        port: int | None = None,
        action: str | None = None,
        time_range: str | None = "24h",
        limit: int = 100,
    ) -> dict[str, Any]:
        """Search firewall allow/deny logs by source/destination IP, port, or action.

        Args:
            src_ip: Optional source IP filter.
            dst_ip: Optional destination IP filter.
            port: Optional destination port filter.
            action: Optional firewall action filter (e.g., ``allow``, ``deny``).
            time_range: Relative lookback window (default: ``24h``).
            limit: Maximum number of events to return.

        Returns:
            Dict with matching firewall log records.
        """
        siem = get_siem_logs(context)
        try:
            return await siem.search_firewall_logs(
                src_ip=src_ip,
                dst_ip=dst_ip,
                port=port,
                action=action,
                time_range=time_range,
                limit=limit,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "search_firewall_logs")

    @server.tool(annotations=_READ_LOCAL)
    async def get_siem_rule_definition(context: Context, rule_id: str) -> dict[str, Any]:
        """Retrieve the detection rule query and metadata from Elasticsearch.

        Args:
            rule_id: Unique detection rule identifier.

        Returns:
            Dict containing the rule definition or an error payload.
        """
        siem = get_siem_logs(context)
        try:
            return await siem.get_rule_definition(rule_id)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_siem_rule_definition")

    @server.tool(annotations=_READ_LOCAL)
    async def test_detection_rule(
        context: Context,
        rule_query: str,
        time_range: str | None = "24h",
        index_or_source: str = "logs-*",
        limit: int = 50,
    ) -> dict[str, Any]:
        """Dry-run a candidate detection rule query against historical SIEM logs.

        Args:
            rule_query: KQL/Lucene query expression to test.
            time_range: Relative lookback window (default: ``24h``).
            index_or_source: Target index pattern (default: ``logs-*``).
            limit: Maximum sample hits to return.

        Returns:
            Dict with match count and sample matching events.
        """
        siem = get_siem_logs(context)
        try:
            return await siem.test_detection_rule(
                rule_query=rule_query,
                time_range=time_range,
                index=index_or_source,
                limit=limit,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "test_detection_rule")

    @server.tool(annotations=_READ_LOCAL)
    async def get_ioc_history(
        context: Context,
        ioc_value: str,
        time_range: str = "30d",
        limit: int = 50,
    ) -> dict[str, Any]:
        """Search historical SIEM events and alerts mentioning an IOC value.

        Args:
            ioc_value: IP address, domain, URL, or file hash to look up.
            time_range: Relative lookback window (default: ``30d``).
            limit: Maximum number of matching events to return.

        Returns:
            Dict with historical IOC sightings and counts.
        """
        siem = get_siem_logs(context)
        try:
            return await siem.search_ioc_history(
                ioc_value=ioc_value,
                time_range=time_range,
                limit=limit,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_ioc_history")

    @server.tool(annotations=_READ_LOCAL)
    async def get_host_events(
        context: Context,
        host_id: str,
        time_range: str = "7d",
        limit: int = 100,
    ) -> dict[str, Any]:
        """Retrieve recent SIEM events associated with a specific host.

        Args:
            host_id: Hostname or host identifier.
            time_range: Relative lookback window (default: ``7d``).
            limit: Maximum number of events to return.

        Returns:
            Dict with matching host events.
        """
        siem = get_siem_logs(context)
        try:
            return await siem.get_host_events(
                host_id=host_id,
                time_range=time_range,
                limit=limit,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_host_events")

    @server.tool(annotations=_READ_LOCAL)
    async def get_user_activity(
        context: Context,
        user_name: str,
        time_range: str = "7d",
        limit: int = 100,
    ) -> dict[str, Any]:
        """Retrieve recent SIEM activity events for a specific username.

        Args:
            user_name: Username to investigate.
            time_range: Relative lookback window (default: ``7d``).
            limit: Maximum number of events to return.

        Returns:
            Dict with matching user activity events.
        """
        siem = get_siem_logs(context)
        try:
            return await siem.get_user_activity(
                user_name=user_name,
                time_range=time_range,
                limit=limit,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_user_activity")

    @server.tool(annotations=_READ_LOCAL)
    async def get_alert_event_chain(
        context: Context,
        alert_id: str,
        window_minutes: int = 30,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Reconstruct surrounding SIEM events forming the chain around an alert.

        Args:
            alert_id: Alert document ID to anchor the event chain.
            window_minutes: Time window in minutes around the alert (default: 30).
            limit: Maximum number of events to return.

        Returns:
            Dict with chronologically ordered events surrounding the alert.
        """
        siem = get_siem_logs(context)
        try:
            return await siem.get_alert_event_chain(
                alert_id=alert_id,
                window_minutes=window_minutes,
                limit=limit,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_alert_event_chain")
