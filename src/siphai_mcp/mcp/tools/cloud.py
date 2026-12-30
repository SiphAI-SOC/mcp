from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context
from mcp.types import ToolAnnotations

from siphai_mcp.mcp.handlers.errors import to_tool_error
from siphai_mcp.mcp.handlers.guardrails import check_hitl_guardrail
from siphai_mcp.mcp.tools.common import get_cloud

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


def register_cloud(server: MCPServer) -> None:
    @server.tool(annotations=_READ_OPEN)
    async def query_cloud_audit_logs(
        context: Context,
        provider: str,
        principal: str | None = None,
        action: str | None = None,
        time_range: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Query cloud audit trail events (CloudTrail, Activity Log, GCP Audit Logs).

        Args:
            provider: Cloud provider name (``aws``, ``azure``, ``gcp``).
            principal: Optional IAM user, role, or service principal filter.
            action: Optional cloud API action or service filter.
            time_range: Relative lookback window (default: ``24h``).
            limit: Maximum number of audit events to return.

        Returns:
            Audit event dict or ``integration_not_configured``.
        """
        cloud = get_cloud(context)
        try:
            return await cloud.get_cloud_audit_events(
                principal=principal,
                service=action or provider,
                time_range=time_range or "24h",
                limit=limit,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "query_cloud_audit_logs")

    @server.tool(annotations=_READ_OPEN)
    async def get_cloud_resource_context(
        context: Context,
        provider: str,
        resource_id: str,
    ) -> dict[str, Any]:
        """Inspect exposure, public access settings, and metadata for a cloud resource.

        Args:
            provider: Cloud provider name (``aws``, ``azure``, ``gcp``).
            resource_id: ARN, resource ID, or bucket/VM identifier.

        Returns:
            Resource exposure dict or ``integration_not_configured``.
        """
        cloud = get_cloud(context)
        try:
            return await cloud.get_resource_exposure(resource_id)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_cloud_resource_context")

    @server.tool(annotations=_READ_OPEN)
    async def check_iam_policy_permissions(
        context: Context,
        provider: str,
        principal_id: str,
    ) -> dict[str, Any]:
        """Inspect effective IAM policies and permissions granted to a cloud principal.

        Args:
            provider: Cloud provider name (``aws``, ``azure``, ``gcp``).
            principal_id: IAM user/role ARN or principal identifier.

        Returns:
            Policy permissions dict or ``integration_not_configured``.
        """
        return {
            "source": "cloud",
            "action": "check_iam_policy_permissions",
            "provider": provider,
            "principal_id": principal_id,
            "error": "integration_not_configured",
        }

    @server.tool(annotations=_READ_OPEN)
    async def list_oauth_app_grants(
        context: Context,
        username_or_app_id: str,
    ) -> dict[str, Any]:
        """List OAuth application consent grants for a user or app ID.

        Args:
            username_or_app_id: Username or OAuth application ID.

        Returns:
            OAuth grant list dict or ``integration_not_configured``.
        """
        return {
            "source": "cloud",
            "action": "list_oauth_app_grants",
            "username_or_app_id": username_or_app_id,
            "error": "integration_not_configured",
        }

    @server.tool(annotations=_DESTRUCTIVE)
    async def revoke_cloud_access_key(
        context: Context,
        provider: str,
        key_id: str,
        reason: str = "",
        dry_run: bool = True,
        approval_token: str | None = None,
        author: str = "",
    ) -> dict[str, Any]:
        """Revoke or deactivate a cloud IAM access key (HITL-guarded, dry_run=True default).

        Args:
            provider: Cloud provider name (``aws``, ``azure``, ``gcp``).
            key_id: Access key ID to revoke.
            reason: Incident justification for revoking the key.
            dry_run: When ``True`` (default), returns a preview without executing.
            approval_token: Human approval token required when ``dry_run=False``.
            author: Author attribution (defaults to ``MCP_AGENT_AUTHOR``).

        Returns:
            Dry-run preview, ``approval_required`` error, or ``integration_not_configured``.
        """
        blocked = check_hitl_guardrail(
            "revoke_cloud_access_key",
            dry_run=dry_run,
            approval_token=approval_token,
            author=author,
            target=f"{provider}:{key_id}",
            reason=reason,
        )
        if blocked is not None:
            return blocked
        return {
            "source": "cloud",
            "action": "revoke_cloud_access_key",
            "provider": provider,
            "key_id": key_id,
            "reason": reason,
            "dry_run": False,
            "error": "integration_not_configured",
        }

    @server.tool(annotations=_DESTRUCTIVE)
    async def revoke_oauth_app_token(
        context: Context,
        app_id: str,
        username: str,
        reason: str = "",
        dry_run: bool = True,
        approval_token: str | None = None,
        author: str = "",
    ) -> dict[str, Any]:
        """Revoke OAuth tokens granted by a user to an application (HITL-guarded).

        Args:
            app_id: OAuth application identifier.
            username: User whose grant should be revoked.
            reason: Incident justification for token revocation.
            dry_run: When ``True`` (default), returns a preview without executing.
            approval_token: Human approval token required when ``dry_run=False``.
            author: Author attribution (defaults to ``MCP_AGENT_AUTHOR``).

        Returns:
            Dry-run preview, ``approval_required`` error, or ``integration_not_configured``.
        """
        blocked = check_hitl_guardrail(
            "revoke_oauth_app_token",
            dry_run=dry_run,
            approval_token=approval_token,
            author=author,
            target=f"{username}:{app_id}",
            reason=reason,
        )
        if blocked is not None:
            return blocked
        return {
            "source": "cloud",
            "action": "revoke_oauth_app_token",
            "app_id": app_id,
            "username": username,
            "reason": reason,
            "dry_run": False,
            "error": "integration_not_configured",
        }
