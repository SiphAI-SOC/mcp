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
