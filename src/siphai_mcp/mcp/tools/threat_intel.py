import asyncio

from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context

from siphai_core.core.config.settings import get_settings
from siphai_core.integrations.external.enrichment import EnrichmentService

from siphai_mcp.mcp.handlers.errors import to_tool_error
from siphai_mcp.mcp.tools.common import not_implemented


async def _enrichment() -> EnrichmentService:
    svc = EnrichmentService(get_settings())
    try:
        await svc.connect()
    except Exception:  # noqa: BLE001
        pass
    return svc


def register_threat_intel(server: MCPServer) -> None:
    @server.tool()
    async def enrich_ip(context: Context, ip_address: str) -> dict:
        svc = await _enrichment()
        try:
            return await svc.enrich_ip(ip_address)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "enrich_ip")
        finally:
            await svc.close()

    @server.tool()
    async def enrich_domain(context: Context, domain: str) -> dict:
        svc = await _enrichment()
        try:
            return await svc.enrich_domain(domain)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "enrich_domain")
        finally:
            await svc.close()

    @server.tool()
    async def enrich_url(context: Context, url: str) -> dict:
        svc = await _enrichment()
        try:
            return await svc.enrich_url(url)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "enrich_url")
        finally:
            await svc.close()

    @server.tool()
    async def enrich_file_hash(context: Context, hash_value: str) -> dict:
        svc = await _enrichment()
        try:
            return await svc.enrich_hash(hash_value)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "enrich_file_hash")
        finally:
            await svc.close()

    @server.tool()
    async def enrich_email_sender(context: Context, email_address: str) -> dict:
        return not_implemented("enrich_email_sender")

    @server.tool()
    async def lookup_whois(context: Context, domain_or_ip: str) -> dict:
        return not_implemented("lookup_whois")

    @server.tool()
    async def get_passive_dns(context: Context, domain_or_ip: str) -> dict:
        return not_implemented("get_passive_dns")

    @server.tool()
    async def get_ssl_certificate_info(context: Context, domain_or_ip: str) -> dict:
        return not_implemented("get_ssl_certificate_info")

    @server.tool()
    async def submit_url_to_sandbox(context: Context, url: str) -> dict:
        return not_implemented("submit_url_to_sandbox")

    @server.tool()
    async def submit_file_to_sandbox(context: Context, file_id_or_hash: str) -> dict:
        return not_implemented("submit_file_to_sandbox")

    @server.tool()
    async def get_sandbox_report(context: Context, analysis_id: str) -> dict:
        return not_implemented("get_sandbox_report")

    @server.tool()
    async def search_threat_feeds(context: Context, ioc_value: str) -> dict:
        return not_implemented("search_threat_feeds")

    @server.tool()
    async def map_to_mitre_attack(context: Context, technique_id_or_behavior: str) -> dict:
        return not_implemented("map_to_mitre_attack")

    @server.tool()
    async def lookup_cve(context: Context, cve_id: str) -> dict:
        return not_implemented("lookup_cve")

    @server.tool()
    async def check_cisa_kev(context: Context, cve_id: str) -> dict:
        return not_implemented("check_cisa_kev")

    @server.tool()
    async def check_credential_leaks(context: Context, email_or_domain: str) -> dict:
        return not_implemented("check_credential_leaks")
