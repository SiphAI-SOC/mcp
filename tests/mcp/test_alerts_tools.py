from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from siphai_core.core.models.schemas import AggregationGroupStatus, AggregationStrategy

from siphai_mcp.mcp.server import create_server


def _make_ctx(**services: Any) -> MagicMock:
    ctx = MagicMock()
    ctx.request_context.lifespan_context = services
    return ctx


def _tool_fn(name: str) -> Any:
    return create_server()._tool_manager._tools[name].fn


@pytest.mark.asyncio
async def test_list_open_alerts_defaults_and_forwards_filters() -> None:
    ap = MagicMock()
    ap.search_alerts = AsyncMock(return_value={"alerts": [], "total": 0})
    ctx = _make_ctx(alert_provider=ap)

    fn = _tool_fn("list_open_alerts")
    await fn(ctx, severity="high", assignee="alice", kql_query="host:web", limit=25, page=2)
    ap.search_alerts.assert_awaited_once_with(
        kql_query="host:web",
        severity="high",
        status="open",
        time_range_start=None,
        time_range_end=None,
        assignee="alice",
        page=2,
        page_size=25,
    )

    ap.search_alerts.reset_mock()
    await fn(ctx, status="all")
    assert ap.search_alerts.await_args.kwargs["status"] is None


@pytest.mark.asyncio
async def test_close_alert_maps_disposition_to_closed() -> None:
    ap = MagicMock()
    ap.update_alert_status = AsyncMock(return_value=True)
    ctx = _make_ctx(alert_provider=ap)

    fn = _tool_fn("close_alert")
    res = await fn(ctx, "alert-1", "fp", "expected scanner")
    assert res == {"alert_id": "alert-1", "disposition": "fp", "status": "closed", "ok": True}
    ap.update_alert_status.assert_awaited_once_with("alert-1", "closed", comment="expected scanner")


@pytest.mark.asyncio
async def test_create_update_case_and_observable_supply_author() -> None:
    cp = MagicMock()
    cp.create_case = AsyncMock(return_value={"id": "cases:1"})
    cp.update_case = AsyncMock(return_value=True)
    cp.add_comment = AsyncMock(return_value=True)
    ctx = _make_ctx(case_provider=cp)

    await _tool_fn("create_case")(ctx, "Title", 3, ["a1"], "desc", "")
    assert cp.create_case.await_args.kwargs["author"]

    await _tool_fn("update_case")(ctx, "cases:1", status=10, verdict="tp", notes="investigating", tags=["t1"])
    cp.update_case.assert_awaited_once_with("cases:1", status=10, tags=["t1"], verdict="tp")
    assert cp.add_comment.await_args.kwargs["author"]

    cp.add_comment.reset_mock()
    res_obs = await _tool_fn("add_case_observable")(ctx, "cases:1", "ip", "1.2.3.4", "amber")
    assert res_obs["ok"] is True
    assert cp.add_comment.await_args.kwargs["author"]


@pytest.mark.asyncio
async def test_search_past_incidents_delegates_to_siem_logs() -> None:
    siem = MagicMock()
    siem.search_past_incidents = AsyncMock(return_value={"logs": [], "total": 0})
    ctx = _make_ctx(siem_logs=siem)

    res = await _tool_fn("search_past_incidents")(ctx, "rule-1", days=14, limit=20)
    assert res == {"logs": [], "total": 0}
    siem.search_past_incidents.assert_awaited_once_with("rule-1", days=14, limit=20)


@pytest.mark.asyncio
async def test_link_alerts_list_cases_comments_and_alert_mutations() -> None:
    ap = MagicMock()
    ap.add_alert_tags = AsyncMock(return_value=True)
    ap.update_alert_status = AsyncMock(return_value=True)
    cp = MagicMock()
    cp.link_alerts_to_case = AsyncMock(return_value=True)
    cp.list_cases = AsyncMock(return_value={"cases": [], "total": 0})
    cp.list_comments = AsyncMock(return_value=[{"comment": "hi"}])
    ctx = _make_ctx(alert_provider=ap, case_provider=cp)

    res_link = await _tool_fn("link_alerts_to_case")(ctx, "cases:1", ["a1", "a2"])
    assert res_link["ok"] is True
    cp.link_alerts_to_case.assert_awaited_once_with("cases:1", ["a1", "a2"])

    res_cases = await _tool_fn("list_cases")(ctx, status=0, severity=2, page=1, page_size=10)
    assert res_cases == {"cases": [], "total": 0}
    cp.list_cases.assert_awaited_once_with(status=0, severity=2, page=1, page_size=10)

    res_comments = await _tool_fn("list_case_comments")(ctx, "cases:1", page=1, page_size=50)
    assert res_comments["count"] == 1
    cp.list_comments.assert_awaited_once_with("cases:1", page=1, page_size=50)

    assert (await _tool_fn("add_alert_tags")(ctx, "a1", ["vip"]))["ok"] is True
    assert (await _tool_fn("update_alert_status")(ctx, "a1", "acknowledged", "on it"))["ok"] is True


@pytest.mark.asyncio
async def test_alert_group_tools() -> None:
    group = MagicMock()
    group.model_dump = MagicMock(return_value={"id": "g1", "status": "pending"})
    agg = MagicMock()
    agg.list_groups = AsyncMock(return_value={"groups": [group], "total": 1, "page": 1, "page_size": 20})
    agg.get_group = AsyncMock(return_value=group)
    agg.dismiss_group = AsyncMock(return_value=True)
    ctx = _make_ctx(aggregator=agg)

    res_list = await _tool_fn("list_alert_groups")(ctx, status="pending", strategy="dedup")
    assert res_list["groups"] == [{"id": "g1", "status": "pending"}]
    agg.list_groups.assert_awaited_once_with(
        status=AggregationGroupStatus.PENDING,
        strategy=AggregationStrategy.DEDUP,
        page=1,
        page_size=20,
    )

    res_bad = await _tool_fn("list_alert_groups")(ctx, status="bogus")
    assert "error" in res_bad

    res_get = await _tool_fn("get_alert_group")(ctx, "g1")
    assert res_get == {"group": {"id": "g1", "status": "pending"}}

    res_dismiss = await _tool_fn("dismiss_alert_group")(ctx, "g1")
    assert res_dismiss == {"group_id": "g1", "ok": True}


@pytest.mark.asyncio
async def test_escalate_group_to_case_and_get_alert_statistics() -> None:
    agg = MagicMock()
    agg.escalate_to_case = AsyncMock(return_value={"group_id": "g1", "case_id": "cases:42"})
    cp = MagicMock()
    ap = MagicMock()
    ap.get_alert_statistics = AsyncMock(return_value={"total": 12, "by_severity": {"high": 4}})
    ctx = _make_ctx(aggregator=agg, case_provider=cp, alert_provider=ap)

    res_esc = await _tool_fn("escalate_group_to_case")(ctx, "g1", "")
    assert res_esc == {"group_id": "g1", "case_id": "cases:42"}
    assert agg.escalate_to_case.await_args.args[0] == "g1"
    assert agg.escalate_to_case.await_args.args[1] is cp
    assert agg.escalate_to_case.await_args.args[2]

    res_stats = await _tool_fn("get_alert_statistics")(ctx, time_range="7d")
    assert res_stats == {"total": 12, "by_severity": {"high": 4}}
    ap.get_alert_statistics.assert_awaited_once_with(time_range="7d")


@pytest.mark.asyncio
async def test_bulk_update_alert_status_and_suppress_alert() -> None:
    ap = MagicMock()
    ap.bulk_update_alert_status = AsyncMock(return_value={"updated": 2, "failed": 0})
    ap.suppress_alert = AsyncMock(return_value={"suppressed": True, "target": "rule-99"})
    ctx = _make_ctx(alert_provider=ap)

    res_bulk = await _tool_fn("bulk_update_alert_status")(ctx, ["a1", "a2"], "closed", comment="fp batch")
    assert res_bulk == {"updated": 2, "failed": 0}
    ap.bulk_update_alert_status.assert_awaited_once_with(["a1", "a2"], "closed", comment="fp batch")

    res_sup = await _tool_fn("suppress_alert")(ctx, "rule-99", duration_minutes=120, reason="planned scan", author="")
    assert res_sup == {"suppressed": True, "target": "rule-99"}
    assert ap.suppress_alert.await_args.args == ("rule-99",)
    assert ap.suppress_alert.await_args.kwargs["duration_minutes"] == 120
    assert ap.suppress_alert.await_args.kwargs["reason"] == "planned scan"
    assert ap.suppress_alert.await_args.kwargs["author"]
