from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context

from siphai_mcp.mcp.handlers.errors import to_tool_error
from siphai_mcp.mcp.tools.common import get_siem_logs


def register_logs(server: MCPServer) -> None:
    @server.tool()
    async def query_siem_logs(
        context: Context,
        query: str,
        index_or_source: str = ".alerts-*",
        time_range: str | None = None,
        fields: list[str] | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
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

    @server.tool()
    async def aggregate_siem_logs(
        context: Context,
        query: str,
        group_by: str,
        index_or_source: str = ".alerts-*",
        metric: str = "count",
        time_range: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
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

    @server.tool()
    async def get_entity_timeline(
        context: Context,
        entity_type: str,
        entity_value: str,
        start_time: str | None = None,
        end_time: str | None = None,
        indices: list[str] | None = None,
        limit: int = 200,
    ) -> dict[str, Any]:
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

    @server.tool()
    async def search_authentication_logs(
        context: Context,
        username: str | None = None,
        source_ip: str | None = None,
        status: str | None = None,
        time_range: str | None = "24h",
        limit: int = 100,
    ) -> dict[str, Any]:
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

    @server.tool()
    async def search_dns_logs(
        context: Context,
        host_or_domain: str | None = None,
        time_range: str | None = "24h",
        limit: int = 100,
    ) -> dict[str, Any]:
        siem = get_siem_logs(context)
        try:
            return await siem.search_dns_logs(
                host_or_domain=host_or_domain,
                time_range=time_range,
                limit=limit,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "search_dns_logs")

    @server.tool()
    async def search_proxy_web_logs(
        context: Context,
        user_or_ip: str | None = None,
        domain_or_url: str | None = None,
        time_range: str | None = "24h",
        limit: int = 100,
    ) -> dict[str, Any]:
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

    @server.tool()
    async def search_firewall_logs(
        context: Context,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        port: int | None = None,
        action: str | None = None,
        time_range: str | None = "24h",
        limit: int = 100,
    ) -> dict[str, Any]:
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

    @server.tool()
    async def get_siem_rule_definition(context: Context, rule_id: str) -> dict[str, Any]:
        siem = get_siem_logs(context)
        try:
            return await siem.get_rule_definition(rule_id)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_siem_rule_definition")

    @server.tool()
    async def test_detection_rule(
        context: Context,
        rule_query: str,
        time_range: str | None = "24h",
        index_or_source: str = "logs-*",
        limit: int = 50,
    ) -> dict[str, Any]:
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
