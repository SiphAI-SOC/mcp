from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from siphai_mcp.mcp.server import create_server


def _make_ctx(es: Any) -> MagicMock:
    ctx = MagicMock()
    ctx.request_context.lifespan_context = {"es": es}
    return ctx


@pytest.mark.asyncio
async def test_health_check_healthy() -> None:
    es = MagicMock()
    es.health_check = AsyncMock(return_value={"status": "green", "number_of_nodes": 3})
    es.client = MagicMock()
    es.client.info = AsyncMock(return_value={"version": {"number": "9.5.0"}})

    fn = create_server()._tool_manager._tools["health_check"].fn
    res = await fn(_make_ctx(es))

    assert res["status"] == "green"
    assert res["number_of_nodes"] == 3
    assert res["version"] == "9.5.0"
    assert "timestamp" in res
    es.client.info.assert_awaited_once()


@pytest.mark.asyncio
async def test_health_check_disconnected_no_key_error() -> None:
    es = MagicMock()
    es.health_check = AsyncMock(return_value={"status": "disconnected"})
    es.client = None

    fn = create_server()._tool_manager._tools["health_check"].fn
    res = await fn(_make_ctx(es))

    assert res["status"] == "disconnected"
    assert res["number_of_nodes"] is None
    assert res["version"] is None


@pytest.mark.asyncio
async def test_health_check_error_status_skips_info() -> None:
    es = MagicMock()
    es.health_check = AsyncMock(return_value={"status": "error", "error": "connection refused"})
    es.client = MagicMock()
    es.client.info = AsyncMock()

    fn = create_server()._tool_manager._tools["health_check"].fn
    res = await fn(_make_ctx(es))

    assert res["status"] == "error"
    assert res["error"] == "connection refused"
    assert res["number_of_nodes"] is None
    assert res["version"] is None
    es.client.info.assert_not_awaited()


@pytest.mark.asyncio
async def test_system_health_delegates_to_es_service() -> None:
    es = MagicMock()
    es.get_system_health = AsyncMock(return_value={"cluster": "green", "indices": 10})

    fn = create_server()._tool_manager._tools["system_health"].fn
    res = await fn(_make_ctx(es))

    assert res == {"cluster": "green", "indices": 10}
    es.get_system_health.assert_awaited_once()
