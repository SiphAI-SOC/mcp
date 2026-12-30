from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context

from siphai_mcp.mcp.tools.common import not_implemented


def register_iam(server: MCPServer) -> None:
    @server.tool()
    async def get_user_context(context: Context, username_or_email: str) -> dict[str, Any]:
        return not_implemented("get_user_context")

    @server.tool()
    async def get_user_groups_and_roles(context: Context, username: str) -> dict[str, Any]:
        return not_implemented("get_user_groups_and_roles")

    @server.tool()
    async def get_user_login_history(context: Context, username: str, days: int = 30) -> dict[str, Any]:
        return not_implemented("get_user_login_history")

    @server.tool()
    async def get_user_mfa_status(context: Context, username: str) -> dict[str, Any]:
        return not_implemented("get_user_mfa_status")

    @server.tool()
    async def list_active_user_sessions(context: Context, username: str) -> dict[str, Any]:
        return not_implemented("list_active_user_sessions")

    @server.tool()
    async def get_service_account_details(context: Context, account_name: str) -> dict[str, Any]:
        return not_implemented("get_service_account_details")

    @server.tool()
    async def check_privilege_escalation_events(context: Context, username: str, time_range: str | None = None) -> dict[str, Any]:
        return not_implemented("check_privilege_escalation_events")

    @server.tool()
    async def revoke_user_sessions(context: Context, username: str, reason: str) -> dict[str, Any]:
        return not_implemented("revoke_user_sessions")

    @server.tool()
    async def disable_user_account(context: Context, username: str, reason: str) -> dict[str, Any]:
        return not_implemented("disable_user_account")

    @server.tool()
    async def force_password_reset(context: Context, username: str, reason: str) -> dict[str, Any]:
        return not_implemented("force_password_reset")

    @server.tool()
    async def reset_user_mfa(context: Context, username: str, reason: str) -> dict[str, Any]:
        return not_implemented("reset_user_mfa")
