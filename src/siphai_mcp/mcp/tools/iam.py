from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context
from mcp.types import ToolAnnotations

from siphai_mcp.mcp.handlers.errors import to_tool_error
from siphai_mcp.mcp.handlers.guardrails import check_hitl_guardrail
from siphai_mcp.mcp.tools.common import get_iam

_READ_LOCAL = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)
_DESTRUCTIVE = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=True,
    idempotent_hint=False,
    open_world_hint=True,
)


def register_iam(server: MCPServer) -> None:
    @server.tool(annotations=_READ_LOCAL)
    async def get_user_context(context: Context, username_or_email: str) -> dict[str, Any]:
        """Summarize a user's recent authentication footprint, source IPs, and hosts from ES.

        Args:
            username_or_email: Username or email address to investigate.

        Returns:
            Dict with 7-day auth count, observed source IPs, hosts, and recent events.
        """
        iam = get_iam(context)
        try:
            return await iam.get_user_context(username_or_email)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_user_context")

    @server.tool(annotations=_READ_LOCAL)
    async def get_user_groups_and_roles(context: Context, username: str) -> dict[str, Any]:
        """Retrieve IAM group memberships and assigned roles for a user.

        Args:
            username: Username to query.

        Returns:
            Group/role dict or ``integration_not_configured`` when no live IdP is wired.
        """
        return {
            "source": "elastic_iam",
            "action": "get_user_groups_and_roles",
            "user": username,
            "error": "integration_not_configured",
        }

    @server.tool(annotations=_READ_LOCAL)
    async def get_user_login_history(
        context: Context,
        username: str,
        days: int = 30,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Retrieve authentication history for a user over the specified number of days.

        Args:
            username: Username to query.
            days: Lookback window in days (default: 30).
            limit: Maximum number of login events to return.

        Returns:
            Dict with total count and list of authentication events.
        """
        iam = get_iam(context)
        safe_days = max(1, days)
        try:
            return await iam.get_user_login_history(
                username,
                time_range=f"{safe_days}d",
                limit=limit,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_user_login_history")

    @server.tool(annotations=_READ_LOCAL)
    async def get_user_mfa_status(context: Context, username: str) -> dict[str, Any]:
        """Check multi-factor authentication enrollment and status for a user.

        Args:
            username: Username to inspect.

        Returns:
            MFA status dict or ``integration_not_configured`` when no live IdP is wired.
        """
        return {
            "source": "elastic_iam",
            "action": "get_user_mfa_status",
            "user": username,
            "error": "integration_not_configured",
        }

    @server.tool(annotations=_READ_LOCAL)
    async def list_active_user_sessions(context: Context, username: str) -> dict[str, Any]:
        """List active identity provider sessions for a user.

        Args:
            username: Username to inspect.

        Returns:
            Session list dict or ``integration_not_configured`` when no live IdP is wired.
        """
        return {
            "source": "elastic_iam",
            "action": "list_active_user_sessions",
            "user": username,
            "error": "integration_not_configured",
        }

    @server.tool(annotations=_READ_LOCAL)
    async def get_service_account_details(context: Context, account_name: str) -> dict[str, Any]:
        """Retrieve metadata and usage details for a service account.

        Args:
            account_name: Service account identifier.

        Returns:
            Account details dict or ``integration_not_configured`` when no live IdP is wired.
        """
        return {
            "source": "elastic_iam",
            "action": "get_service_account_details",
            "account_name": account_name,
            "error": "integration_not_configured",
        }

    @server.tool(annotations=_READ_LOCAL)
    async def check_privilege_escalation_events(
        context: Context,
        username: str,
        time_range: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Search SIEM logs for privilege escalation indicators associated with a user.

        Args:
            username: Username to inspect.
            time_range: Relative lookback window (default: ``24h``).
            limit: Maximum number of matching events to return.

        Returns:
            Dict with count and matching privilege-escalation events.
        """
        iam = get_iam(context)
        try:
            return await iam.check_privilege_escalation_events(
                username,
                time_range=time_range or "24h",
                limit=limit,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "check_privilege_escalation_events")

    @server.tool(annotations=_DESTRUCTIVE)
    async def revoke_user_sessions(
        context: Context,
        username: str,
        reason: str,
        dry_run: bool = True,
        approval_token: str | None = None,
        author: str = "",
    ) -> dict[str, Any]:
        """Revoke all active sessions for a user (HITL-guarded, defaults to dry_run=True).

        Args:
            username: Target username.
            reason: Incident justification for session revocation.
            dry_run: When ``True`` (default), returns a preview without executing.
            approval_token: Human approval token required when ``dry_run=False``.
            author: Author attribution (defaults to ``MCP_AGENT_AUTHOR``).

        Returns:
            Dry-run preview, ``approval_required`` error, or provider response.
        """
        blocked = check_hitl_guardrail(
            "revoke_user_sessions",
            dry_run=dry_run,
            approval_token=approval_token,
            author=author,
            target=username,
            reason=reason,
        )
        if blocked is not None:
            return blocked
        iam = get_iam(context)
        try:
            return await iam.revoke_user_sessions(username, reason, dry_run=False)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "revoke_user_sessions")

    @server.tool(annotations=_DESTRUCTIVE)
    async def disable_user_account(
        context: Context,
        username: str,
        reason: str,
        dry_run: bool = True,
        approval_token: str | None = None,
        author: str = "",
    ) -> dict[str, Any]:
        """Disable a user account in the identity provider (HITL-guarded, dry_run=True default).

        Args:
            username: Target username.
            reason: Incident justification for disabling the account.
            dry_run: When ``True`` (default), returns a preview without executing.
            approval_token: Human approval token required when ``dry_run=False``.
            author: Author attribution (defaults to ``MCP_AGENT_AUTHOR``).

        Returns:
            Dry-run preview, ``approval_required`` error, or provider response.
        """
        blocked = check_hitl_guardrail(
            "disable_user_account",
            dry_run=dry_run,
            approval_token=approval_token,
            author=author,
            target=username,
            reason=reason,
        )
        if blocked is not None:
            return blocked
        iam = get_iam(context)
        try:
            return await iam.disable_user_account(username, reason, dry_run=False)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "disable_user_account")

    @server.tool(annotations=_DESTRUCTIVE)
    async def force_password_reset(
        context: Context,
        username: str,
        reason: str,
        dry_run: bool = True,
        approval_token: str | None = None,
        author: str = "",
    ) -> dict[str, Any]:
        """Force a password reset on a user account (HITL-guarded, dry_run=True default).

        Args:
            username: Target username.
            reason: Incident justification for forcing a password reset.
            dry_run: When ``True`` (default), returns a preview without executing.
            approval_token: Human approval token required when ``dry_run=False``.
            author: Author attribution (defaults to ``MCP_AGENT_AUTHOR``).

        Returns:
            Dry-run preview, ``approval_required`` error, or provider response.
        """
        blocked = check_hitl_guardrail(
            "force_password_reset",
            dry_run=dry_run,
            approval_token=approval_token,
            author=author,
            target=username,
            reason=reason,
        )
        if blocked is not None:
            return blocked
        iam = get_iam(context)
        try:
            return await iam.force_password_reset(username, reason, dry_run=False)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "force_password_reset")

    @server.tool(annotations=_DESTRUCTIVE)
    async def reset_user_mfa(
        context: Context,
        username: str,
        reason: str,
        dry_run: bool = True,
        approval_token: str | None = None,
        author: str = "",
    ) -> dict[str, Any]:
        """Reset a user's MFA enrollment (HITL-guarded, defaults to dry_run=True).

        Args:
            username: Target username.
            reason: Incident justification for resetting MFA.
            dry_run: When ``True`` (default), returns a preview without executing.
            approval_token: Human approval token required when ``dry_run=False``.
            author: Author attribution (defaults to ``MCP_AGENT_AUTHOR``).

        Returns:
            Dry-run preview, ``approval_required`` error, or provider response.
        """
        blocked = check_hitl_guardrail(
            "reset_user_mfa",
            dry_run=dry_run,
            approval_token=approval_token,
            author=author,
            target=username,
            reason=reason,
        )
        if blocked is not None:
            return blocked
        iam = get_iam(context)
        try:
            return await iam.reset_user_mfa(username, reason, dry_run=False)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "reset_user_mfa")
