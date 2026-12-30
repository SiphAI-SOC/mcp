"""Human-in-the-loop (HITL) approval and dry-run guardrails for containment tools."""

from __future__ import annotations

import hmac
import os
from typing import Any

import structlog

from siphai_mcp.mcp.tools.common import get_default_author


def check_hitl_guardrail(
    tool: str,
    *,
    dry_run: bool,
    approval_token: str | None,
    author: str,
    target: str,
    reason: str,
) -> dict[str, Any] | None:
    """Validate dry-run and approval requirements before destructive actions.

    Returns ``None`` when execution is approved to proceed, or a response dict
    that should be returned directly by the tool (preview or error).
    """
    resolved_author = author.strip() or get_default_author()
    log = structlog.get_logger()
    log.info(
        "mcp.containment.attempt",
        tool=tool,
        dry_run=dry_run,
        has_approval_token=bool(approval_token),
        author=resolved_author,
        target=target,
        reason=reason,
    )

    if dry_run:
        return {
            "source": tool,
            "status": "dry_run",
            "dry_run": True,
            "requires_approval": True,
            "target": target,
            "reason": reason,
            "author": resolved_author,
        }

    expected_token = os.getenv("MCP_APPROVAL_TOKEN", "").strip()
    provided_token = (approval_token or "").strip()

    if not provided_token or (
        expected_token and not hmac.compare_digest(provided_token, expected_token)
    ):
        log.warning(
            "mcp.containment.denied",
            tool=tool,
            author=resolved_author,
            target=target,
            reason="missing_or_invalid_approval_token",
        )
        return {
            "source": tool,
            "error": "approval_required",
            "hint": "Re-run with dry_run=True to preview or provide a valid approval_token",
        }

    log.info(
        "mcp.containment.approved",
        tool=tool,
        author=resolved_author,
        target=target,
    )
    return None
