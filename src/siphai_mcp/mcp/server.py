import argparse
import hmac
import os
import sys
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as pkg_version
from typing import Any

import structlog
from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from siphai_core.core.config.settings import get_settings
from siphai_core.core.interfaces.alert_provider import ElasticsearchAlertProvider
from siphai_core.core.interfaces.case_provider import ElasticsearchCaseProvider
from siphai_core.core.logging_config import setup_logging
from siphai_core.core.services.aggregator import AggregatorPoller, AggregatorService
from siphai_core.integrations.elasticsearch.logs import SIEMLogService
from siphai_core.integrations.elasticsearch.service import ElasticsearchService
from siphai_core.integrations.external.enrichment import EnrichmentService
from siphai_core.integrations.external.ti_extras import ThreatIntelExtrasService
from siphai_core.integrations.slack.service import SlackService
from siphai_core.integrations.soc.providers import (
    ElasticDetectionProvider,
    ElasticIAMProvider,
    ElasticNetworkProvider,
    UnconfiguredCloudProvider,
    UnconfiguredCMDBProvider,
    UnconfiguredEmailProvider,
)
from siphai_core.integrations.soc.reporting import ReportService
from siphai_core.integrations.telegram.service import TelegramService
from siphai_core.integrations.wazuh.service import WazuhEDRProvider

from siphai_mcp import __version__
from siphai_mcp.mcp.prompts import register_prompts
from siphai_mcp.mcp.resources import register_resources
from siphai_mcp.mcp.tools.alerts import register_alerts
from siphai_mcp.mcp.tools.cloud import register_cloud
from siphai_mcp.mcp.tools.cmdb import register_cmdb
from siphai_mcp.mcp.tools.comms import register_comms
from siphai_mcp.mcp.tools.detection import register_detection
from siphai_mcp.mcp.tools.edr import register_edr
from siphai_mcp.mcp.tools.email import register_email
from siphai_mcp.mcp.tools.health_check import register_health_check
from siphai_mcp.mcp.tools.iam import register_iam
from siphai_mcp.mcp.tools.logs import register_logs
from siphai_mcp.mcp.tools.network import register_network
from siphai_mcp.mcp.tools.threat_intel import register_threat_intel

try:
    _VERSION = pkg_version("siphai-mcp")
except PackageNotFoundError:
    _VERSION = __version__


@asynccontextmanager
async def lifespan(server: MCPServer) -> AsyncIterator[dict[str, Any]]:
    settings = get_settings()
    setup_logging(settings=settings, stream=sys.stderr)
    log = structlog.get_logger()

    es = ElasticsearchService(settings=settings)
    await es.connect()

    alert_provider = ElasticsearchAlertProvider(es)
    case_provider = ElasticsearchCaseProvider(es)
    aggregator = AggregatorService(es, alert_provider=alert_provider)
    poller = AggregatorPoller(aggregator)
    siem_logs = SIEMLogService(es)

    enrichment = EnrichmentService(settings)
    try:
        await enrichment.connect()
    except Exception as exc:  # noqa: BLE001
        log.warning("enrichment_connect_failed", error=str(exc))

    ti_extras = ThreatIntelExtrasService(settings)
    telegram = (
        TelegramService(settings)
        if settings.telegram_bot_token and settings.telegram_chat_id
        else None
    )
    slack = SlackService(settings) if settings.slack_webhook_url else None
    edr = WazuhEDRProvider(settings, siem_logs=siem_logs)
    iam = ElasticIAMProvider(siem_logs=siem_logs)
    network = ElasticNetworkProvider(siem_logs=siem_logs, es_service=es)
    detection = ElasticDetectionProvider(es_service=es)
    email = UnconfiguredEmailProvider()
    cloud = UnconfiguredCloudProvider()
    cmdb = UnconfiguredCMDBProvider()
    reporting = ReportService()

    poller.start()
    try:
        yield {
            "settings": settings,
            "es": es,
            "alert_provider": alert_provider,
            "case_provider": case_provider,
            "aggregator": aggregator,
            "poller": poller,
            "siem_logs": siem_logs,
            "enrichment": enrichment,
            "ti_extras": ti_extras,
            "telegram": telegram,
            "slack": slack,
            "edr": edr,
            "iam": iam,
            "network": network,
            "detection": detection,
            "email": email,
            "cloud": cloud,
            "cmdb": cmdb,
            "reporting": reporting,
        }
    finally:
        poller.stop()
        await enrichment.close()
        await ti_extras.close()
        if slack is not None:
            await slack.close()
        await edr.close()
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
    register_prompts(server)
    register_resources(server)
    return server


def _parse_csv_env(name: str) -> list[str]:
    raw = os.getenv(name, "")
    return [item.strip() for item in raw.split(",") if item.strip()]


def _build_transport_security() -> TransportSecuritySettings | None:
    allowed_hosts = _parse_csv_env("MCP_ALLOWED_HOSTS")
    allowed_origins = _parse_csv_env("MCP_ALLOWED_ORIGINS")
    if not allowed_hosts and not allowed_origins:
        return None
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
    )


def run(server: MCPServer) -> None:
    transport = os.getenv("MCP_TRANSPORT", "stdio")
    if transport == "http":
        host = os.getenv("MCP_SERVER_HOST", "127.0.0.1")
        port = int(os.getenv("MCP_SERVER_PORT", "8000"))
        auth_token = os.getenv("MCP_AUTH_TOKEN", "").strip()
        transport_security = _build_transport_security()
        log = structlog.get_logger()
        if auth_token:
            import uvicorn
            from starlette.middleware.base import BaseHTTPMiddleware
            from starlette.requests import Request
            from starlette.responses import JSONResponse, Response

            class _BearerAuthMiddleware(BaseHTTPMiddleware):
                async def dispatch(self, request: Request, call_next: Any) -> Response:
                    header = request.headers.get("authorization", "")
                    expected = f"Bearer {auth_token}"
                    if not hmac.compare_digest(header, expected):
                        return JSONResponse({"error": "unauthorized"}, status_code=401)
                    resp: Response = await call_next(request)
                    return resp

            app = server.streamable_http_app(host=host, transport_security=transport_security)
            app.add_middleware(_BearerAuthMiddleware)
            log.info("mcp.http.auth_enabled", host=host, port=port)
            uvicorn.run(app, host=host, port=port)
        else:
            log.info("mcp.http.auth_disabled", host=host, port=port)
            server.run(
                transport="streamable-http",
                host=host,
                port=port,
                transport_security=transport_security,
            )
    else:
        server.run(transport="stdio")


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="siphai-mcp",
        description="SiphAI MCP Server — exposes siphai-core over the Model Context Protocol",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"siphai-mcp {_VERSION}",
    )
    parser.add_argument(
        "--transport",
        choices=("stdio", "http"),
        default=None,
        help="Transport mode (overrides MCP_TRANSPORT)",
    )
    parser.add_argument(
        "--host",
        default=None,
        help="Bind host for HTTP transport (overrides MCP_SERVER_HOST)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Listen port for HTTP transport (overrides MCP_SERVER_PORT)",
    )
    args = parser.parse_args(argv)
    if args.transport is not None:
        os.environ["MCP_TRANSPORT"] = args.transport
    if args.host is not None:
        os.environ["MCP_SERVER_HOST"] = args.host
    if args.port is not None:
        os.environ["MCP_SERVER_PORT"] = str(args.port)
    run(create_server())


if __name__ == "__main__":
    main()
