from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context

from siphai_mcp.mcp.handlers.errors import to_tool_error
from siphai_mcp.mcp.tools.common import get_es, not_implemented


def register_logs(server: MCPServer) -> None:
    @server.tool()
    async def query_siem_logs(context: Context, query: str, index_or_source: str = ".alerts-*", time_range: str | None = None, fields: list[str] | None = None, limit: int = 100) -> dict:
        es = get_es(context)
        try:
            body: dict = {"query": {"query_string": {"query": query}}, "size": limit}
            if fields:
                body["_source"] = fields
            resp = await es.client.search(index=index_or_source, **body)
            hits = [{"_id": h["_id"], **h["_source"]} for h in resp["hits"]["hits"]]
            return {"index": index_or_source, "total": resp["hits"]["total"]["value"], "hits": hits}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "query_siem_logs")

    @server.tool()
    async def aggregate_siem_logs(context: Context, query: str, group_by: str, metric: str = "count", time_range: str | None = None) -> dict:
        es = get_es(context)
        try:
            body = {
                "query": {"query_string": {"query": query}},
                "size": 0,
                "aggs": {group_by: {"terms": {"field": group_by, "size": 50}}},
            }
            resp = await es.client.search(index=".alerts-*", **body)
            return {"aggregations": resp.get("aggregations", {})}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "aggregate_siem_logs")

    @server.tool()
    async def get_entity_timeline(context: Context, entity_type: str, entity_value: str, start_time: str | None = None, end_time: str | None = None) -> dict:
        es = get_es(context)
        try:
            q = {"term": {f"{entity_type}.keyword": entity_value}}
            body = {"query": q, "sort": [{"@timestamp": {"order": "asc"}}], "size": 200}
            resp = await es.client.search(index=".alerts-*", **body)
            hits = [{"_id": h["_id"], **h["_source"]} for h in resp["hits"]["hits"]]
            return {"entity_type": entity_type, "entity_value": entity_value, "events": hits}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_entity_timeline")

    @server.tool()
    async def search_authentication_logs(context: Context, username: str | None = None, source_ip: str | None = None, status: str | None = None, time_range: str | None = None) -> dict:
        return not_implemented("search_authentication_logs")

    @server.tool()
    async def search_dns_logs(context: Context, host_or_domain: str | None = None, time_range: str | None = None, limit: int = 100) -> dict:
        return not_implemented("search_dns_logs")

    @server.tool()
    async def search_proxy_web_logs(context: Context, user_or_ip: str | None = None, domain_or_url: str | None = None, time_range: str | None = None) -> dict:
        return not_implemented("search_proxy_web_logs")

    @server.tool()
    async def search_firewall_logs(context: Context, src_ip: str | None = None, dst_ip: str | None = None, port: int | None = None, action: str | None = None, time_range: str | None = None) -> dict:
        return not_implemented("search_firewall_logs")

    @server.tool()
    async def get_siem_rule_definition(context: Context, rule_id: str) -> dict:
        es = get_es(context)
        try:
            resp = await es.client.get(index=".kibana", id=f"rule:{rule_id}")
            return {"rule_id": rule_id, "rule": resp.get("_source", {})}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_siem_rule_definition")

    @server.tool()
    async def test_detection_rule(context: Context, rule_query: str, time_range: str | None = None) -> dict:
        es = get_es(context)
        try:
            resp = await es.client.search(index=".alerts-*", query={"query_string": {"query": rule_query}}, size=50)
            hits = [{"_id": h["_id"], **h["_source"]} for h in resp["hits"]["hits"]]
            return {"rule_query": rule_query, "matches": len(hits), "hits": hits}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "test_detection_rule")
