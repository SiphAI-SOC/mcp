import os
from typing import Any

from mcp.server.mcpserver.context import Context
from siphai_core.core.config.settings import Settings
from siphai_core.core.interfaces.alert_provider import ElasticsearchAlertProvider
from siphai_core.core.interfaces.case_provider import ElasticsearchCaseProvider
from siphai_core.core.services.aggregator import AggregatorService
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


def _lifespan(context: Context) -> dict[str, Any]:
    return context.request_context.lifespan_context


def get_settings_from_ctx(context: Context) -> Settings:
    return _lifespan(context)["settings"]  # type: ignore[no-any-return]


def get_es(context: Context) -> ElasticsearchService:
    return _lifespan(context)["es"]  # type: ignore[no-any-return]


def alert_provider(context: Context) -> ElasticsearchAlertProvider:
    ctx = _lifespan(context)
    if "alert_provider" in ctx:
        return ctx["alert_provider"]  # type: ignore[no-any-return]
    return ElasticsearchAlertProvider(ctx["es"])


def case_provider(context: Context) -> ElasticsearchCaseProvider:
    ctx = _lifespan(context)
    if "case_provider" in ctx:
        return ctx["case_provider"]  # type: ignore[no-any-return]
    return ElasticsearchCaseProvider(ctx["es"])


def get_siem_logs(context: Context) -> SIEMLogService:
    return _lifespan(context)["siem_logs"]  # type: ignore[no-any-return]


def get_enrichment(context: Context) -> EnrichmentService:
    return _lifespan(context)["enrichment"]  # type: ignore[no-any-return]


def get_ti_extras(context: Context) -> ThreatIntelExtrasService:
    return _lifespan(context)["ti_extras"]  # type: ignore[no-any-return]


def get_aggregator(context: Context) -> AggregatorService:
    return _lifespan(context)["aggregator"]  # type: ignore[no-any-return]


def get_telegram(context: Context) -> TelegramService | None:
    return _lifespan(context).get("telegram")


def get_slack(context: Context) -> SlackService | None:
    return _lifespan(context).get("slack")


def get_edr(context: Context) -> WazuhEDRProvider:
    return _lifespan(context)["edr"]  # type: ignore[no-any-return]


def get_iam(context: Context) -> ElasticIAMProvider:
    return _lifespan(context)["iam"]  # type: ignore[no-any-return]


def get_network(context: Context) -> ElasticNetworkProvider:
    return _lifespan(context)["network"]  # type: ignore[no-any-return]


def get_detection(context: Context) -> ElasticDetectionProvider:
    return _lifespan(context)["detection"]  # type: ignore[no-any-return]


def get_email(context: Context) -> UnconfiguredEmailProvider:
    ctx = _lifespan(context)
    if "email" in ctx:
        return ctx["email"]  # type: ignore[no-any-return]
    return UnconfiguredEmailProvider()


def get_cloud(context: Context) -> UnconfiguredCloudProvider:
    ctx = _lifespan(context)
    if "cloud" in ctx:
        return ctx["cloud"]  # type: ignore[no-any-return]
    return UnconfiguredCloudProvider()


def get_cmdb(context: Context) -> UnconfiguredCMDBProvider:
    ctx = _lifespan(context)
    if "cmdb" in ctx:
        return ctx["cmdb"]  # type: ignore[no-any-return]
    return UnconfiguredCMDBProvider()


def get_reporting(context: Context) -> ReportService:
    ctx = _lifespan(context)
    if "reporting" in ctx:
        return ctx["reporting"]  # type: ignore[no-any-return]
    return ReportService()


def get_default_author() -> str:
    return os.getenv("MCP_AGENT_AUTHOR", "siphai-agent").strip() or "siphai-agent"


def not_implemented(tool: str, **extra: Any) -> dict[str, Any]:
    return {"source": tool, "error": "not_implemented", **extra}
