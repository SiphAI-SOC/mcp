import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as pkg_version
from typing import Any

from mcp.server import MCPServer

from siphai_core.core.config.settings import get_settings
from siphai_core.core.interfaces.alert_provider import ElasticsearchAlertProvider
from siphai_core.core.logging_config import setup_logging
from siphai_core.core.services.aggregator import AggregatorPoller, AggregatorService
from siphai_core.integrations.elasticsearch.service import ElasticsearchService

from siphai_mcp.mcp.tools.health_check import register_health_check
from siphai_mcp.mcp.tools.alerts import register_alerts
from siphai_mcp.mcp.tools.logs import register_logs
from siphai_mcp.mcp.tools.threat_intel import register_threat_intel
from siphai_mcp.mcp.tools.iam import register_iam
from siphai_mcp.mcp.tools.edr import register_edr
from siphai_mcp.mcp.tools.network import register_network
from siphai_mcp.mcp.tools.email import register_email
from siphai_mcp.mcp.tools.cloud import register_cloud
from siphai_mcp.mcp.tools.cmdb import register_cmdb
from siphai_mcp.mcp.tools.detection import register_detection
from siphai_mcp.mcp.tools.comms import register_comms


try:
    _VERSION = pkg_version("siphai-mcp")
except PackageNotFoundError:
    _VERSION = "0.1.0"


@asynccontextmanager
async def lifespan(server: MCPServer) -> AsyncIterator[dict[str, Any]]:
    settings = get_settings()
    setup_logging(settings=settings)
    es = ElasticsearchService(settings=settings)
    await es.connect()
    poller = AggregatorPoller(AggregatorService(es, alert_provider=ElasticsearchAlertProvider(es)))
    poller.start()
    try:
        yield {"es": es, "poller": poller}
    finally:
        poller.stop()
        await es.close()


def create_server() -> MCPServer:
    server = MCPServer(
        name="ai-soc-mcp",
        version=_VERSION,
        description="AI-SOC Triage MCP server",
        lifespan=lifespan,
        log_level="INFO",
    )
    register_health_check(server)
    register_alerts(server)
    register_logs(server)
    register_threat_intel(server)
    register_iam(server)
    register_edr(server)
    register_network(server)
    register_email(server)
    register_cloud(server)
    register_cmdb(server)
    register_detection(server)
    register_comms(server)
    return server


def run(server: MCPServer) -> None:
    transport = os.getenv("MCP_TRANSPORT", "stdio")
    if transport == "http":
        port = int(os.getenv("MCP_SERVER_PORT", "8000"))
        server.run(transport="streamable-http", host="0.0.0.0", port=port)
    else:
        server.run(transport="stdio")


if __name__ == "__main__":
    run(create_server())
