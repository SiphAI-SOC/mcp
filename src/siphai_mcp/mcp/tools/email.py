from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context

from siphai_mcp.mcp.tools.common import not_implemented


def register_email(server: MCPServer) -> None:
    @server.tool()
    async def search_emails(context: Context, sender: str | None = None, recipient: str | None = None, subject: str | None = None, time_range: str | None = None) -> dict[str, Any]:
        return not_implemented("search_emails")

    @server.tool()
    async def get_email_headers(context: Context, message_id: str) -> dict[str, Any]:
        return not_implemented("get_email_headers")

    @server.tool()
    async def extract_email_artifacts(context: Context, message_id: str) -> dict[str, Any]:
        return not_implemented("extract_email_artifacts")

    @server.tool()
    async def find_similar_emails(context: Context, sender_or_subject_or_hash: str, time_range: str | None = None) -> dict[str, Any]:
        return not_implemented("find_similar_emails")

    @server.tool()
    async def quarantine_email(context: Context, message_id: str, all_mailboxes: bool = False, reason: str = "") -> dict[str, Any]:
        return not_implemented("quarantine_email")

    @server.tool()
    async def block_email_sender(context: Context, sender_or_domain: str, reason: str = "") -> dict[str, Any]:
        return not_implemented("block_email_sender")
