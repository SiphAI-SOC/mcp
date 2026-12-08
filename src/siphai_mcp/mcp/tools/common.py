from mcp.server.mcpserver.context import Context

from siphai_core.core.interfaces.alert_provider import ElasticsearchAlertProvider
from siphai_core.core.interfaces.case_provider import ElasticsearchCaseProvider
from siphai_core.integrations.elasticsearch.service import ElasticsearchService


def get_es(context: Context) -> ElasticsearchService:
    return context.request_context.lifespan_context["es"]


def alert_provider(context: Context) -> ElasticsearchAlertProvider:
    return ElasticsearchAlertProvider(get_es(context))


def case_provider(context: Context) -> ElasticsearchCaseProvider:
    return ElasticsearchCaseProvider(get_es(context))


def not_implemented(tool: str, **extra) -> dict:
    return {"source": tool, "error": "not_implemented", **extra}
