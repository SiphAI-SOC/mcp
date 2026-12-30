from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context

from siphai_mcp.mcp.tools.common import not_implemented


def register_cloud(server: MCPServer) -> None:
    @server.tool()
    async def query_cloud_audit_logs(context: Context, provider: str, principal: str | None = None, action: str | None = None, time_range: str | None = None) -> dict[str, Any]:
        return not_implemented("query_cloud_audit_logs")

    @server.tool()
    async def get_cloud_resource_context(context: Context, provider: str, resource_id: str) -> dict[str, Any]:
        return not_implemented("get_cloud_resource_context")

    @server.tool()
    async def check_iam_policy_permissions(context: Context, provider: str, principal_id: str) -> dict[str, Any]:
        return not_implemented("check_iam_policy_permissions")

    @server.tool()
    async def list_oauth_app_grants(context: Context, username_or_app_id: str) -> dict[str, Any]:
        return not_implemented("list_oauth_app_grants")

    @server.tool()
    async def revoke_cloud_access_key(context: Context, provider: str, key_id: str, reason: str = "") -> dict[str, Any]:
        return not_implemented("revoke_cloud_access_key")

    @server.tool()
    async def revoke_oauth_app_token(context: Context, app_id: str, username: str, reason: str = "") -> dict[str, Any]:
        return not_implemented("revoke_oauth_app_token")
