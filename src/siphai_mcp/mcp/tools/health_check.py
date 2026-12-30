from datetime import UTC, datetime
from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context
from siphai_core.integrations.elasticsearch.service import ElasticsearchService

from siphai_mcp.mcp.handlers.errors import to_tool_error
from siphai_mcp.mcp.tools.common import get_es


async def _health_payload(es: ElasticsearchService) -> dict[str, Any]:
    """Fetch cluster health/status/version from ES and build the tool payload."""
    health = await es.health_check()
    status = health.get("status", "unknown")
    payload: dict[str, Any] = {
        "status": status,
        "number_of_nodes": health.get("number_of_nodes"),
        "timestamp": datetime.now(UTC).isoformat(),
    }
    if "error" in health:
        payload["error"] = health["error"]
    if es.client is not None and status not in ("disconnected", "error"):
        info = await es.client.info()
        payload["version"] = info.get("version", {}).get("number")
    else:
        payload["version"] = None
    return payload


def register_health_check(server: MCPServer) -> None:
    @server.tool()
    async def health_check(context: Context) -> dict[str, Any]:
        es = get_es(context)
        try:
            return await _health_payload(es)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "health_check")
