from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from siphai_mcp.mcp.server import create_server


def _make_ctx(lifespan_context: dict[str, Any]) -> MagicMock:
    ctx = MagicMock()
    ctx.request_context.lifespan_context = lifespan_context
    return ctx


def _tool_fn(server: Any, name: str) -> Any:
    return server._tool_manager._tools[name].fn


@pytest.mark.asyncio
async def test_threat_intel_extras_tools_delegate() -> None:
    server = create_server()
    ti = MagicMock()
    ti.enrich_email_sender = AsyncMock(return_value={"source": "email_sender_enrichment", "valid_format": True})
    ti.lookup_whois = AsyncMock(return_value={"source": "rdap"})
    ti.get_passive_dns = AsyncMock(return_value={"source": "virustotal"})
    ti.get_ssl_certificate_info = AsyncMock(return_value={"source": "crtsh"})
    ti.submit_url_to_sandbox = AsyncMock(return_value={"source": "virustotal", "analysis_id": "abc"})
    ti.submit_file_to_sandbox = AsyncMock(return_value={"source": "virustotal", "analysis_id": "def"})
    ti.get_sandbox_report = AsyncMock(return_value={"source": "virustotal", "status": "completed"})
    ti.search_threat_feeds = AsyncMock(return_value={"source": "otx"})
    ti.map_to_mitre_attack = MagicMock(return_value={"source": "mitre_attack", "matches": [{"id": "T1059.001"}]})
    ti.lookup_cve = AsyncMock(return_value={"source": "nvd", "cve_id": "CVE-2024-3094"})
    ti.check_cisa_kev = AsyncMock(return_value={"source": "cisa_kev", "in_kev": True})
    ti.check_credential_leaks = AsyncMock(return_value={"source": "hibp", "breaches": []})
    ctx = _make_ctx({"ti_extras": ti})

    assert (await _tool_fn(server, "enrich_email_sender")(ctx, "a@example.com"))["valid_format"] is True
    assert (await _tool_fn(server, "lookup_whois")(ctx, "example.com"))["source"] == "rdap"
    assert (await _tool_fn(server, "get_passive_dns")(ctx, "example.com"))["source"] == "virustotal"
    assert (await _tool_fn(server, "get_ssl_certificate_info")(ctx, "example.com"))["source"] == "crtsh"
    assert (await _tool_fn(server, "submit_url_to_sandbox")(ctx, "https://example.com"))["analysis_id"] == "abc"
    assert (await _tool_fn(server, "submit_file_to_sandbox")(ctx, "deadbeef"))["analysis_id"] == "def"
    assert (await _tool_fn(server, "get_sandbox_report")(ctx, "abc"))["status"] == "completed"
    assert (await _tool_fn(server, "search_threat_feeds")(ctx, "1.2.3.4"))["source"] == "otx"
    assert (await _tool_fn(server, "map_to_mitre_attack")(ctx, "T1059.001"))["source"] == "mitre_attack"
    assert (await _tool_fn(server, "lookup_cve")(ctx, "CVE-2024-3094"))["cve_id"] == "CVE-2024-3094"
    assert (await _tool_fn(server, "check_cisa_kev")(ctx, "CVE-2024-3094"))["in_kev"] is True
    assert (await _tool_fn(server, "check_credential_leaks")(ctx, "example.com"))["source"] == "hibp"


@pytest.mark.asyncio
async def test_edr_tools_delegate_and_guard_destructive_actions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MCP_APPROVAL_TOKEN", "tok-123")
    server = create_server()
    edr = MagicMock()
    edr.get_host_details = AsyncMock(return_value={"source": "wazuh", "agents": []})
    edr.get_process_tree = AsyncMock(return_value={"source": "wazuh", "processes": []})
    edr.isolate_host = AsyncMock(return_value={"source": "wazuh", "error": "active_response_not_enabled"})
    ctx = _make_ctx({"edr": edr})

    assert (await _tool_fn(server, "get_host_details")(ctx, "srv-01"))["source"] == "wazuh"
    assert (await _tool_fn(server, "get_process_tree")(ctx, "001", pid=42))["source"] == "wazuh"
    edr.get_process_tree.assert_awaited_once_with("001", "42")

    preview = await _tool_fn(server, "isolate_host")(ctx, "001", "C2 detected")
    assert preview["status"] == "dry_run"
    edr.isolate_host.assert_not_awaited()

    denied = await _tool_fn(server, "isolate_host")(ctx, "001", "C2 detected", dry_run=False)
    assert denied["error"] == "approval_required"
    edr.isolate_host.assert_not_awaited()

    executed = await _tool_fn(server, "isolate_host")(
        ctx, "001", "C2 detected", dry_run=False, approval_token="tok-123", author="secops"
    )
    assert executed["source"] == "wazuh"
    edr.isolate_host.assert_awaited_once_with("001", "C2 detected", dry_run=False)


@pytest.mark.asyncio
async def test_detection_tools_pass_author() -> None:
    server = create_server()
    det = MagicMock()
    det.add_ioc_to_watchlist = AsyncMock(return_value={"source": "elastic_detection", "id": "1"})
    det.propose_suppression_rule = AsyncMock(return_value={"source": "elastic_detection", "id": "2"})
    det.get_rule_false_positive_rate = AsyncMock(return_value={"source": "elastic_detection", "false_positive_rate": 0.25})
    ctx = _make_ctx({"detection": det})

    await _tool_fn(server, "add_ioc_to_watchlist")(ctx, "ip", "1.2.3.4", None, "bad", "alice")
    det.add_ioc_to_watchlist.assert_awaited_once_with(
        ioc_type="ip", value="1.2.3.4", expiration=None, reason="bad", author="alice"
    )

    await _tool_fn(server, "propose_suppression_rule")(ctx, "r1", "host.name:dev", "noise", "bob")
    det.propose_suppression_rule.assert_awaited_once_with(
        rule_id="r1", condition="host.name:dev", justification="noise", author="bob"
    )

    res = await _tool_fn(server, "get_rule_false_positive_rate")(ctx, "r1", 14)
    assert res["false_positive_rate"] == 0.25


@pytest.mark.asyncio
async def test_comms_reporting_escalation_and_verify() -> None:
    server = create_server()
    cp = MagicMock()
    cp.update_case = AsyncMock(return_value=True)
    cp.add_comment = AsyncMock(return_value={"ok": True})
    ap = MagicMock()
    slack = MagicMock()
    slack.send_message = AsyncMock(return_value={"source": "slack", "sent": True})
    reporting = MagicMock()
    reporting.generate_incident_report = AsyncMock(return_value={"source": "reporting", "markdown": "# Report"})
    reporting.export_iocs = AsyncMock(return_value={"source": "reporting", "format": "stix", "total": 2})

    ctx = _make_ctx(
        {
            "case_provider": cp,
            "alert_provider": ap,
            "slack": slack,
            "telegram": None,
            "reporting": reporting,
        }
    )

    esc = await _tool_fn(server, "escalate_incident")(ctx, "case-1", "tier3", "active intrusion", "analyst-1")
    assert esc["updated"] is True
    assert esc["notification"]["sent"] is True
    cp.update_case.assert_awaited_once_with("case-1", status=2, tags=["escalated:tier3"])
    cp.add_comment.assert_awaited_once()

    preview = await _tool_fn(server, "verify_activity_with_user")(ctx, "jdoe", "login from RU")
    assert preview["dry_run"] is True
    assert preview["sent"] is False

    report = await _tool_fn(server, "generate_incident_report")(ctx, "case-1", "executive")
    assert report["markdown"] == "# Report"

    iocs = await _tool_fn(server, "export_iocs")(ctx, "case-1", "stix")
    assert iocs["format"] == "stix"
    assert iocs["total"] == 2
