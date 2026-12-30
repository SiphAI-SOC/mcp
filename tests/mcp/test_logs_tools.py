from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from siphai_mcp.mcp.server import create_server


def _make_ctx(siem: Any) -> MagicMock:
    ctx = MagicMock()
    ctx.request_context.lifespan_context = {"siem_logs": siem}
    return ctx


def _tool_fn(name: str) -> Any:
    return create_server()._tool_manager._tools[name].fn


@pytest.mark.asyncio
async def test_all_log_tools_delegate_to_siem_log_service() -> None:
    siem = MagicMock()
    for method in (
        "query_logs",
        "aggregate_logs",
        "get_entity_timeline",
        "search_authentication_logs",
        "search_dns_logs",
        "search_proxy_web_logs",
        "search_firewall_logs",
        "get_rule_definition",
        "test_detection_rule",
    ):
        setattr(siem, method, AsyncMock(return_value={"ok": True}))
    ctx = _make_ctx(siem)

    await _tool_fn("query_siem_logs")(
        ctx,
        query="event.outcome:failure",
        index_or_source="logs-*",
        time_range="1h",
        fields=["@timestamp", "source.ip"],
        limit=25,
    )
    siem.query_logs.assert_awaited_once_with(
        query="event.outcome:failure",
        index="logs-*",
        time_range="1h",
        fields=["@timestamp", "source.ip"],
        limit=25,
    )

    await _tool_fn("aggregate_siem_logs")(
        ctx,
        query="*",
        group_by="source.ip",
        index_or_source="logs-*",
        metric="cardinality:user.name",
        time_range="24h",
        limit=10,
    )
    siem.aggregate_logs.assert_awaited_once_with(
        query="*",
        group_by="source.ip",
        index="logs-*",
        metric="cardinality:user.name",
        time_range="24h",
        size=10,
    )

    await _tool_fn("get_entity_timeline")(
        ctx,
        entity_type="ip",
        entity_value="10.0.0.1",
        start_time="now-2h",
        end_time="now",
        indices=["logs-*"],
        limit=50,
    )
    siem.get_entity_timeline.assert_awaited_once_with(
        entity_type="ip",
        entity_value="10.0.0.1",
        start_time="now-2h",
        end_time="now",
        indices=["logs-*"],
        limit=50,
    )

    await _tool_fn("search_authentication_logs")(
        ctx,
        username="bob",
        source_ip="1.2.3.4",
        status="failure",
        time_range="6h",
        limit=20,
    )
    siem.search_authentication_logs.assert_awaited_once_with(
        username="bob",
        source_ip="1.2.3.4",
        status="failure",
        time_range="6h",
        limit=20,
    )

    await _tool_fn("search_dns_logs")(ctx, host_or_domain="evil.example", time_range="12h", limit=30)
    siem.search_dns_logs.assert_awaited_once_with(
        host_or_domain="evil.example",
        time_range="12h",
        limit=30,
    )

    await _tool_fn("search_proxy_web_logs")(
        ctx,
        user_or_ip="alice",
        domain_or_url="evil.example",
        time_range="2h",
        limit=40,
    )
    siem.search_proxy_web_logs.assert_awaited_once_with(
        user_or_ip="alice",
        domain_or_url="evil.example",
        time_range="2h",
        limit=40,
    )

    await _tool_fn("search_firewall_logs")(
        ctx,
        src_ip="10.0.0.1",
        dst_ip="8.8.8.8",
        port=443,
        action="deny",
        time_range="1h",
        limit=15,
    )
    siem.search_firewall_logs.assert_awaited_once_with(
        src_ip="10.0.0.1",
        dst_ip="8.8.8.8",
        port=443,
        action="deny",
        time_range="1h",
        limit=15,
    )

    await _tool_fn("get_siem_rule_definition")(ctx, "rule-123")
    siem.get_rule_definition.assert_awaited_once_with("rule-123")

    await _tool_fn("test_detection_rule")(
        ctx,
        rule_query="process.name:powershell.exe",
        time_range="6h",
        index_or_source="logs-*",
        limit=10,
    )
    siem.test_detection_rule.assert_awaited_once_with(
        rule_query="process.name:powershell.exe",
        time_range="6h",
        index="logs-*",
        limit=10,
    )


@pytest.mark.asyncio
async def test_context_and_investigation_log_tools() -> None:
    siem = MagicMock()
    for method in (
        "search_ioc_history",
        "get_host_events",
        "get_user_activity",
        "get_alert_event_chain",
    ):
        setattr(siem, method, AsyncMock(return_value={"ok": True}))
    ctx = _make_ctx(siem)

    await _tool_fn("get_ioc_history")(ctx, ioc_value="1.2.3.4", time_range="14d", limit=25)
    siem.search_ioc_history.assert_awaited_once_with(ioc_value="1.2.3.4", time_range="14d", limit=25)

    await _tool_fn("get_host_events")(ctx, host_id="web-01", time_range="3d", limit=40)
    siem.get_host_events.assert_awaited_once_with(host_id="web-01", time_range="3d", limit=40)

    await _tool_fn("get_user_activity")(ctx, user_name="alice", time_range="7d", limit=50)
    siem.get_user_activity.assert_awaited_once_with(user_name="alice", time_range="7d", limit=50)

    await _tool_fn("get_alert_event_chain")(ctx, alert_id="alert-42", window_minutes=15, limit=60)
    siem.get_alert_event_chain.assert_awaited_once_with(alert_id="alert-42", window_minutes=15, limit=60)
