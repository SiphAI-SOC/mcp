from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from siphai_mcp.mcp.server import create_server


def _make_ctx(enrichment: Any) -> MagicMock:
    ctx = MagicMock()
    ctx.request_context.lifespan_context = {"enrichment": enrichment}
    return ctx


def _tool_fn(name: str) -> Any:
    return create_server()._tool_manager._tools[name].fn


@pytest.mark.asyncio
async def test_enrich_tools_reuse_singleton_and_never_close() -> None:
    svc = MagicMock()
    svc.enrich_ip = AsyncMock(return_value={"verdict": "malicious"})
    svc.enrich_domain = AsyncMock(return_value={"verdict": "clean"})
    svc.enrich_url = AsyncMock(return_value={"verdict": "suspicious"})
    svc.enrich_hash = AsyncMock(return_value={"verdict": "unknown"})
    svc.batch_enrich = AsyncMock(return_value=[{"ioc": "1.2.3.4", "verdict": "malicious"}])
    svc.close = AsyncMock()
    ctx = _make_ctx(svc)

    assert await _tool_fn("enrich_ip")(ctx, "1.2.3.4") == {"verdict": "malicious"}
    assert await _tool_fn("enrich_domain")(ctx, "example.com") == {"verdict": "clean"}
    assert await _tool_fn("enrich_url")(ctx, "https://example.com") == {"verdict": "suspicious"}
    assert await _tool_fn("enrich_file_hash")(ctx, "d41d8cd98f00b204e9800998ecf8427e") == {"verdict": "unknown"}

    batch = await _tool_fn("batch_enrich_iocs")(ctx, [{"type": "ip", "value": "1.2.3.4"}])
    assert batch == {"count": 1, "results": [{"ioc": "1.2.3.4", "verdict": "malicious"}]}

    svc.close.assert_not_awaited()


@pytest.mark.asyncio
async def test_enrich_alert_aggregates_verdict_and_risk_score() -> None:
    ap = MagicMock()
    ap.get_alert_by_id = AsyncMock(
        return_value={
            "kibana.alert.rule.name": "Suspicious Outbound C2",
            "kibana.alert.severity": "high",
            "kibana.alert.workflow_status": "open",
            "@timestamp": "2026-12-30T10:00:00Z",
            "source": {"ip": "1.2.3.4"},
            "destination": {"domain": "bad.example"},
        }
    )
    svc = MagicMock()
    svc.batch_enrich = AsyncMock(
        return_value=[
            {"ioc_type": "ip", "ioc_value": "1.2.3.4", "verdict": "suspicious", "risk_score": 55.0},
            {"ioc_type": "domain", "ioc_value": "bad.example", "verdict": "malicious", "risk_score": 92.5},
        ]
    )
    ctx = MagicMock()
    ctx.request_context.lifespan_context = {"alert_provider": ap, "enrichment": svc}

    res = await _tool_fn("enrich_alert")(ctx, "alert-123")
    assert res["alert_id"] == "alert-123"
    assert res["verdict"] == "malicious"
    assert res["risk_score"] == 92.5
    assert res["alert_summary"]["rule_name"] == "Suspicious Outbound C2"
    assert len(res["enrichments"]) == 2
    svc.batch_enrich.assert_awaited_once()


@pytest.mark.asyncio
async def test_enrich_alert_not_found_and_no_iocs() -> None:
    ap = MagicMock()
    ap.get_alert_by_id = AsyncMock(return_value=None)
    svc = MagicMock()
    svc.batch_enrich = AsyncMock()
    ctx = MagicMock()
    ctx.request_context.lifespan_context = {"alert_provider": ap, "enrichment": svc}

    missing = await _tool_fn("enrich_alert")(ctx, "missing-1")
    assert missing == {"source": "enrich_alert", "error": "not_found", "alert_id": "missing-1"}
    svc.batch_enrich.assert_not_awaited()

    ap.get_alert_by_id = AsyncMock(return_value={"kibana.alert.rule.name": "No IOC Rule"})
    empty = await _tool_fn("enrich_alert")(ctx, "alert-empty")
    assert empty["iocs"] == []
    assert empty["enrichments"] == []
    assert empty["verdict"] == "unknown"
    assert empty["risk_score"] is None
    svc.batch_enrich.assert_not_awaited()
