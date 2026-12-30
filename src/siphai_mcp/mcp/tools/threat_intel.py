from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context
from mcp.types import ToolAnnotations

from siphai_mcp.mcp.handlers.errors import to_tool_error
from siphai_mcp.mcp.tools.common import get_enrichment, get_ti_extras

_READ_OPEN = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=True,
)
_READ_LOCAL = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)
_SUBMIT_OPEN = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=False,
    open_world_hint=True,
)


def register_threat_intel(server: MCPServer) -> None:
    @server.tool(annotations=_READ_OPEN)
    async def enrich_ip(context: Context, ip_address: str) -> dict[str, Any]:
        """Enrich an IP address using configured TI providers (AbuseIPDB, GreyNoise, VirusTotal).

        Args:
            ip_address: IPv4 or IPv6 address to look up.

        Returns:
            Combined enrichment dict keyed by provider source, or an error payload.
        """
        svc = get_enrichment(context)
        try:
            return await svc.enrich_ip(ip_address)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "enrich_ip")

    @server.tool(annotations=_READ_OPEN)
    async def enrich_domain(context: Context, domain: str) -> dict[str, Any]:
        """Enrich a domain name using configured threat intelligence providers.

        Args:
            domain: Fully qualified domain name (e.g., ``example.com``).

        Returns:
            Provider enrichment dict with reputation and analysis stats.
        """
        svc = get_enrichment(context)
        try:
            return await svc.enrich_domain(domain)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "enrich_domain")

    @server.tool(annotations=_READ_OPEN)
    async def enrich_url(context: Context, url: str) -> dict[str, Any]:
        """Enrich a URL using configured threat intelligence providers.

        Args:
            url: Full HTTP/HTTPS URL to inspect.

        Returns:
            Provider enrichment dict with verdict and detection metadata.
        """
        svc = get_enrichment(context)
        try:
            return await svc.enrich_url(url)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "enrich_url")

    @server.tool(annotations=_READ_OPEN)
    async def enrich_file_hash(context: Context, hash_value: str) -> dict[str, Any]:
        """Enrich a file hash (MD5, SHA-1, or SHA-256) using configured TI providers.

        Args:
            hash_value: Cryptographic hash string of the file.

        Returns:
            Provider enrichment dict with malware detection statistics.
        """
        svc = get_enrichment(context)
        try:
            return await svc.enrich_hash(hash_value)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "enrich_file_hash")

    @server.tool(annotations=_READ_OPEN)
    async def batch_enrich_iocs(
        context: Context,
        iocs: list[dict[str, str]],
    ) -> dict[str, Any]:
        """Enrich multiple IOCs in a single batched call.

        Args:
            iocs: List of IOC dicts (e.g., ``[{"type": "ip", "value": "1.2.3.4"}]``).

        Returns:
            Dict with ``count`` and ``results`` list.
        """
        svc = get_enrichment(context)
        try:
            results = await svc.batch_enrich(iocs)
            return {"count": len(results), "results": results}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "batch_enrich_iocs")

    @server.tool(annotations=_READ_OPEN)
    async def enrich_email_sender(
        context: Context,
        email_address: str,
        include_whois: bool = True,
        include_vt: bool = False,
    ) -> dict[str, Any]:
        """Validate and enrich an email sender address with domain intelligence.

        Args:
            email_address: Sender email address to analyze.
            include_whois: Whether to attach RDAP/WHOIS lookup for the sender domain.
            include_vt: Whether to query VirusTotal for domain reputation if configured.

        Returns:
            Dict with format validity, freemail/disposable flags, and optional WHOIS/VT data.
        """
        ti = get_ti_extras(context)
        try:
            return await ti.enrich_email_sender(
                email_address,
                include_whois=include_whois,
                include_vt=include_vt,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "enrich_email_sender")

    @server.tool(annotations=_READ_OPEN)
    async def lookup_whois(context: Context, domain_or_ip: str) -> dict[str, Any]:
        """Look up WHOIS/RDAP registration metadata for a domain or IP address.

        Args:
            domain_or_ip: Domain name or IP address.

        Returns:
            Dict with registrar, dates, nameservers, or error status.
        """
        ti = get_ti_extras(context)
        try:
            return await ti.lookup_whois(domain_or_ip)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "lookup_whois")

    @server.tool(annotations=_READ_OPEN)
    async def get_passive_dns(context: Context, domain_or_ip: str) -> dict[str, Any]:
        """Retrieve passive DNS resolutions for a domain or IP from VirusTotal.

        Args:
            domain_or_ip: Domain name or IP address.

        Returns:
            Dict with historical DNS resolution records or error status.
        """
        ti = get_ti_extras(context)
        try:
            return await ti.get_passive_dns(domain_or_ip)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_passive_dns")

    @server.tool(annotations=_READ_OPEN)
    async def get_ssl_certificate_info(context: Context, domain_or_ip: str) -> dict[str, Any]:
        """Fetch TLS/SSL certificate transparency and issuer info for a domain or IP.

        Args:
            domain_or_ip: Domain name or IP address.

        Returns:
            Dict with certificate metadata, validity, and issuer details.
        """
        ti = get_ti_extras(context)
        try:
            return await ti.get_ssl_certificate_info(domain_or_ip)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_ssl_certificate_info")

    @server.tool(annotations=_SUBMIT_OPEN)
    async def submit_url_to_sandbox(context: Context, url: str) -> dict[str, Any]:
        """Submit a URL to VirusTotal for dynamic/static scanning and return its analysis ID.

        Args:
            url: URL to submit for sandbox analysis.

        Returns:
            Dict containing the submitted ``analysis_id`` or an error payload.
        """
        ti = get_ti_extras(context)
        try:
            return await ti.submit_url_to_sandbox(url)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "submit_url_to_sandbox")

    @server.tool(annotations=_SUBMIT_OPEN)
    async def submit_file_to_sandbox(context: Context, file_id_or_hash: str) -> dict[str, Any]:
        """Trigger a VirusTotal rescan/analysis for an existing file hash or ID.

        Args:
            file_id_or_hash: File hash (MD5/SHA-1/SHA-256) or provider file ID.

        Returns:
            Dict containing the ``analysis_id`` or an error payload.
        """
        ti = get_ti_extras(context)
        try:
            return await ti.submit_file_to_sandbox(file_id_or_hash)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "submit_file_to_sandbox")

    @server.tool(annotations=_READ_OPEN)
    async def get_sandbox_report(context: Context, analysis_id: str) -> dict[str, Any]:
        """Retrieve the results of a previously submitted sandbox analysis.

        Args:
            analysis_id: Identifier returned by ``submit_url_to_sandbox`` or ``submit_file_to_sandbox``.

        Returns:
            Dict with analysis status, verdict stats, and detailed results.
        """
        ti = get_ti_extras(context)
        try:
            return await ti.get_sandbox_report(analysis_id)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_sandbox_report")

    @server.tool(annotations=_READ_OPEN)
    async def search_threat_feeds(context: Context, ioc_value: str) -> dict[str, Any]:
        """Search external threat intelligence feeds (e.g., AlienVault OTX) for an IOC.

        Args:
            ioc_value: IP address, domain, URL, or file hash to search.

        Returns:
            Dict with matching threat feed pulses/indicators or error status.
        """
        ti = get_ti_extras(context)
        try:
            return await ti.search_threat_feeds(ioc_value)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "search_threat_feeds")

    @server.tool(annotations=_READ_LOCAL)
    async def map_to_mitre_attack(context: Context, technique_id_or_behavior: str) -> dict[str, Any]:
        """Map a MITRE ATT&CK technique ID or behavior description to tactics and techniques.

        Args:
            technique_id_or_behavior: Technique ID (e.g., ``T1059.001``) or free-text behavior.

        Returns:
            Dict with matched MITRE ATT&CK technique metadata.
        """
        ti = get_ti_extras(context)
        try:
            return ti.map_to_mitre_attack(technique_id_or_behavior)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "map_to_mitre_attack")

    @server.tool(annotations=_READ_OPEN)
    async def lookup_cve(context: Context, cve_id: str) -> dict[str, Any]:
        """Look up vulnerability details and CVSS score for a CVE ID from NVD.

        Args:
            cve_id: CVE identifier (e.g., ``CVE-2024-3094``).

        Returns:
            Dict with description, CVSS metrics, references, and publication dates.
        """
        ti = get_ti_extras(context)
        try:
            return await ti.lookup_cve(cve_id)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "lookup_cve")

    @server.tool(annotations=_READ_OPEN)
    async def check_cisa_kev(context: Context, cve_id: str) -> dict[str, Any]:
        """Check whether a CVE is listed in the CISA Known Exploited Vulnerabilities catalog.

        Args:
            cve_id: CVE identifier (e.g., ``CVE-2024-3094``).

        Returns:
            Dict indicating KEV membership, due date, and ransomware usage if listed.
        """
        ti = get_ti_extras(context)
        try:
            return await ti.check_cisa_kev(cve_id)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "check_cisa_kev")

    @server.tool(annotations=_READ_OPEN)
    async def check_credential_leaks(context: Context, email_or_domain: str) -> dict[str, Any]:
        """Check for known credential breaches associated with an email address or domain (HIBP).

        Args:
            email_or_domain: Email address or domain name to query.

        Returns:
            Dict listing matching breaches or an error status if unconfigured.
        """
        ti = get_ti_extras(context)
        try:
            return await ti.check_credential_leaks(email_or_domain)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "check_credential_leaks")
