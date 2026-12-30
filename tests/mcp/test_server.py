from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings

from siphai_mcp import __version__
from siphai_mcp.mcp.handlers.errors import to_tool_error
from siphai_mcp.mcp.server import _build_transport_security, create_server, main


def _make_ctx(lifespan_context: dict[str, Any]) -> MagicMock:
    ctx = MagicMock()
    ctx.request_context.lifespan_context = lifespan_context
    return ctx


def _tool_fn(server: Any, name: str) -> Any:
    return server._tool_manager._tools[name].fn


@pytest.mark.asyncio
async def test_create_server_registers_expected_tools() -> None:
    server = create_server()
    tools = await server.list_tools()
    names = {t.name for t in tools}
    for expected in (
        "health_check",
        "list_open_alerts",
        "search_past_incidents",
        "create_case",
        "update_case",
        "link_alerts_to_case",
        "add_case_observable",
        "close_alert",
        "add_alert_tags",
        "update_alert_status",
        "list_cases",
        "list_case_comments",
        "list_alert_groups",
        "get_alert_group",
        "dismiss_alert_group",
        "batch_enrich_iocs",
        "notify_channel",
        "query_siem_logs",
        "aggregate_siem_logs",
        "get_entity_timeline",
        "search_authentication_logs",
        "search_dns_logs",
        "search_proxy_web_logs",
        "search_firewall_logs",
        "get_siem_rule_definition",
        "test_detection_rule",
        "enrich_alert",
        "escalate_group_to_case",
        "get_alert_statistics",
        "get_ioc_history",
        "get_host_events",
        "get_user_activity",
        "get_alert_event_chain",
        "system_health",
        "bulk_update_alert_status",
        "suppress_alert",
    ):
        assert expected in names, f"missing tool: {expected}"


def test_to_tool_error_formats_exception() -> None:
    err = to_tool_error(RuntimeError("boom"), "test_tool")
    assert err["isError"] is True
    assert err["content"] == [{"type": "text", "text": "boom"}]


@pytest.mark.asyncio
async def test_notify_channel_routes_to_slack_and_telegram() -> None:
    server = create_server()
    fn = _tool_fn(server, "notify_channel")

    slack = MagicMock()
    slack.send_message = AsyncMock(return_value={"source": "slack", "sent": True, "channel": "#soc"})
    telegram = MagicMock()
    telegram._send_message = AsyncMock(return_value=True)

    res_slack = await fn(_make_ctx({"slack": slack, "telegram": telegram}), "#soc", "high", "alert")
    assert res_slack == {"source": "slack", "sent": True, "channel": "#soc"}
    slack.send_message.assert_awaited_once_with(channel="#soc", severity="high", summary="alert")
    telegram._send_message.assert_not_awaited()

    res_tg = await fn(_make_ctx({"slack": slack, "telegram": telegram}), "telegram", "critical", "fire")
    assert res_tg == {"source": "telegram", "sent": True, "channel": "telegram", "severity": "critical"}
    telegram._send_message.assert_awaited_once()

    res_none = await fn(_make_ctx({"slack": None, "telegram": None}), "slack", "low", "info")
    assert res_none["error"] == "integration_not_configured"
    assert res_none["sent"] is False


@pytest.mark.asyncio
async def test_all_tools_have_descriptions_and_annotations() -> None:
    server = create_server()
    tools = await server.list_tools()
    assert len(tools) >= 90
    missing_desc = [t.name for t in tools if not (t.description or "").strip()]
    missing_ann = [t.name for t in tools if t.annotations is None]
    assert missing_desc == [], f"tools missing description: {missing_desc}"
    assert missing_ann == [], f"tools missing annotations: {missing_ann}"


def test_zero_not_implemented_calls_in_tool_modules() -> None:
    tools_dir = Path(__file__).resolve().parents[2] / "src" / "siphai_mcp" / "mcp" / "tools"
    offenders: list[str] = []
    for path in sorted(tools_dir.glob("*.py")):
        if path.name == "common.py":
            continue
        if "not_implemented(" in path.read_text(encoding="utf-8"):
            offenders.append(path.name)
    assert offenders == [], f"leftover not_implemented() calls in: {offenders}"


@pytest.mark.asyncio
async def test_prompts_and_resources_registered() -> None:
    server = create_server()
    prompts = await server.list_prompts()
    prompt_names = {p.name for p in prompts}
    assert prompt_names == {
        "triage_alert",
        "investigate_phishing",
        "request_containment_approval",
        "write_incident_report",
        "shift_handoff",
    }

    resources = await server.list_resources()
    resource_uris = {str(r.uri) for r in resources}
    assert resource_uris == {
        "siphai://reference/ecs-fields",
        "siphai://reference/status-enums",
        "siphai://reference/triage-matrix",
        "siphai://reference/hitl-policy",
    }


def test_main_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["--version"])
    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    assert f"siphai-mcp {__version__}" in captured.out


def test_main_help(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["--help"])
    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    assert "usage: siphai-mcp" in captured.out
    assert "--transport" in captured.out
    assert "--host" in captured.out
    assert "--port" in captured.out
    assert "--version" in captured.out


def test_build_transport_security_defaults_to_none(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MCP_ALLOWED_HOSTS", raising=False)
    monkeypatch.delenv("MCP_ALLOWED_ORIGINS", raising=False)
    assert _build_transport_security() is None

    monkeypatch.setenv("MCP_ALLOWED_HOSTS", " , ")
    monkeypatch.setenv("MCP_ALLOWED_ORIGINS", "")
    assert _build_transport_security() is None


def test_build_transport_security_parses_csv_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_ALLOWED_HOSTS", "mcp.example.com, 127.0.0.1:* , ")
    monkeypatch.setenv("MCP_ALLOWED_ORIGINS", "https://mcp.example.com, https://app.example.com")
    settings = _build_transport_security()
    assert settings is not None
    assert settings.enable_dns_rebinding_protection is True
    assert settings.allowed_hosts == ["mcp.example.com", "127.0.0.1:*"]
    assert settings.allowed_origins == ["https://mcp.example.com", "https://app.example.com"]


@pytest.mark.asyncio
async def test_streamable_http_app_enforces_host_and_origin_validation() -> None:
    server = MCPServer(name="test-transport-security")
    app = server.streamable_http_app(
        host="0.0.0.0",
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=["mcp.example.com", "127.0.0.1:*"],
            allowed_origins=["https://mcp.example.com"],
        ),
    )
    async with (
        server._lowlevel_server._session_manager.run(),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client,
    ):
        bad_host = await client.post("/mcp", headers={"host": "evil.example.com"}, json={})
        assert bad_host.status_code == 421

        bad_origin = await client.post(
            "/mcp",
            headers={"host": "mcp.example.com", "origin": "https://evil.example.com"},
            json={},
        )
        assert bad_origin.status_code == 403
