import pytest

from siphai_mcp.mcp.handlers.guardrails import check_hitl_guardrail


def test_dry_run_returns_preview_without_requiring_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_APPROVAL_TOKEN", "secret-token")
    result = check_hitl_guardrail(
        "isolate_host",
        dry_run=True,
        approval_token=None,
        author="analyst-1",
        target="host-42",
        reason="Suspected C2",
    )
    assert result is not None
    assert result["source"] == "isolate_host"
    assert result["status"] == "dry_run"
    assert result["dry_run"] is True
    assert result["requires_approval"] is True
    assert result["target"] == "host-42"
    assert result["reason"] == "Suspected C2"
    assert result["author"] == "analyst-1"


def test_missing_approval_token_is_denied(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_APPROVAL_TOKEN", "secret-token")
    result = check_hitl_guardrail(
        "isolate_host",
        dry_run=False,
        approval_token=None,
        author="",
        target="host-42",
        reason="Suspected C2",
    )
    assert result is not None
    assert result["source"] == "isolate_host"
    assert result["error"] == "approval_required"
    assert "dry_run=True" in result["hint"]


def test_invalid_approval_token_is_denied(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_APPROVAL_TOKEN", "secret-token")
    result = check_hitl_guardrail(
        "kill_process",
        dry_run=False,
        approval_token="wrong-token",
        author="analyst-2",
        target="host-42:1234",
        reason="Malicious process",
    )
    assert result is not None
    assert result["error"] == "approval_required"


def test_valid_approval_token_allows_execution(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_APPROVAL_TOKEN", "secret-token")
    result = check_hitl_guardrail(
        "block_ip",
        dry_run=False,
        approval_token="secret-token",
        author="analyst-3",
        target="203.0.113.10",
        reason="Active scanning",
    )
    assert result is None


def test_missing_env_token_still_requires_non_empty_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MCP_APPROVAL_TOKEN", raising=False)
    denied = check_hitl_guardrail(
        "block_ip",
        dry_run=False,
        approval_token="",
        author="analyst-3",
        target="203.0.113.10",
        reason="Active scanning",
    )
    assert denied is not None
    assert denied["error"] == "approval_required"

    allowed = check_hitl_guardrail(
        "block_ip",
        dry_run=False,
        approval_token="operator-approved-123",
        author="analyst-3",
        target="203.0.113.10",
        reason="Active scanning",
    )
    assert allowed is None
