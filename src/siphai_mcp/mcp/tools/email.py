from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context
from mcp.types import ToolAnnotations

from siphai_mcp.mcp.handlers.errors import to_tool_error
from siphai_mcp.mcp.handlers.guardrails import check_hitl_guardrail
from siphai_mcp.mcp.tools.common import get_email

_READ_OPEN = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=True,
)
_DESTRUCTIVE = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=True,
    idempotent_hint=False,
    open_world_hint=True,
)


def register_email(server: MCPServer) -> None:
    @server.tool(annotations=_READ_OPEN)
    async def search_emails(
        context: Context,
        sender: str | None = None,
        recipient: str | None = None,
        subject: str | None = None,
        time_range: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """Search email gateway logs by sender, recipient, or subject.

        Args:
            sender: Optional sender email or domain filter.
            recipient: Optional recipient email filter.
            subject: Optional subject keyword filter.
            time_range: Relative lookback window (default: ``7d``).
            limit: Maximum number of messages to return.

        Returns:
            Matching email records or ``integration_not_configured``.
        """
        parts = [p for p in (sender, recipient, subject) if p]
        email = get_email(context)
        try:
            return await email.search_emails(
                query=" ".join(parts),
                time_range=time_range or "7d",
                limit=limit,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "search_emails")

    @server.tool(annotations=_READ_OPEN)
    async def get_email_headers(context: Context, message_id: str) -> dict[str, Any]:
        """Retrieve raw email headers and authentication results (SPF/DKIM/DMARC).

        Args:
            message_id: Unique email message identifier.

        Returns:
            Header metadata dict or ``integration_not_configured``.
        """
        email = get_email(context)
        try:
            return await email.get_email_headers(message_id)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_email_headers")

    @server.tool(annotations=_READ_OPEN)
    async def extract_email_artifacts(context: Context, message_id: str) -> dict[str, Any]:
        """Extract URLs, domains, attachment names, and hashes from an email message.

        Args:
            message_id: Unique email message identifier.

        Returns:
            Extracted artifacts dict or ``integration_not_configured``.
        """
        return {
            "source": "email",
            "action": "extract_email_artifacts",
            "message_id": message_id,
            "error": "integration_not_configured",
        }

    @server.tool(annotations=_READ_OPEN)
    async def find_similar_emails(
        context: Context,
        sender_or_subject_or_hash: str,
        time_range: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """Find related emails sharing a sender, subject, or attachment hash.

        Args:
            sender_or_subject_or_hash: Pivot value to search for.
            time_range: Relative lookback window (default: ``7d``).
            limit: Maximum number of messages to return.

        Returns:
            Matching email records or ``integration_not_configured``.
        """
        email = get_email(context)
        try:
            return await email.search_emails(
                query=sender_or_subject_or_hash,
                time_range=time_range or "7d",
                limit=limit,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "find_similar_emails")

    @server.tool(annotations=_DESTRUCTIVE)
    async def quarantine_email(
        context: Context,
        message_id: str,
        all_mailboxes: bool = False,
        reason: str = "",
        dry_run: bool = True,
        approval_token: str | None = None,
        author: str = "",
    ) -> dict[str, Any]:
        """Quarantine an email message from one or all mailboxes (HITL-guarded, dry_run=True default).

        Args:
            message_id: Unique email message identifier.
            all_mailboxes: Whether to purge/quarantine across all user mailboxes.
            reason: Incident justification for quarantine.
            dry_run: When ``True`` (default), returns a preview without executing.
            approval_token: Human approval token required when ``dry_run=False``.
            author: Author attribution (defaults to ``MCP_AGENT_AUTHOR``).

        Returns:
            Dry-run preview, ``approval_required`` error, or provider response.
        """
        scope = "all_mailboxes" if all_mailboxes else "single_mailbox"
        blocked = check_hitl_guardrail(
            "quarantine_email",
            dry_run=dry_run,
            approval_token=approval_token,
            author=author,
            target=f"{message_id} ({scope})",
            reason=reason,
        )
        if blocked is not None:
            return blocked
        email = get_email(context)
        try:
            return await email.quarantine_email(message_id, reason, dry_run=False)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "quarantine_email")

    @server.tool(annotations=_DESTRUCTIVE)
    async def block_email_sender(
        context: Context,
        sender_or_domain: str,
        reason: str = "",
        dry_run: bool = True,
        approval_token: str | None = None,
        author: str = "",
    ) -> dict[str, Any]:
        """Block an email sender address or domain on the mail gateway (HITL-guarded).

        Args:
            sender_or_domain: Sender email address or domain name to block.
            reason: Incident justification for blocking the sender.
            dry_run: When ``True`` (default), returns a preview without executing.
            approval_token: Human approval token required when ``dry_run=False``.
            author: Author attribution (defaults to ``MCP_AGENT_AUTHOR``).

        Returns:
            Dry-run preview, ``approval_required`` error, or ``integration_not_configured``.
        """
        blocked = check_hitl_guardrail(
            "block_email_sender",
            dry_run=dry_run,
            approval_token=approval_token,
            author=author,
            target=sender_or_domain,
            reason=reason,
        )
        if blocked is not None:
            return blocked
        return {
            "source": "email",
            "action": "block_email_sender",
            "sender_or_domain": sender_or_domain,
            "reason": reason,
            "dry_run": False,
            "error": "integration_not_configured",
        }
