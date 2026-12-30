from typing import Any

import structlog


def to_tool_error(exc: Exception, tool: str) -> dict[str, Any]:
    """Exception → MCP tool error response + structured log."""
    structlog.get_logger().error("mcp.tool.error", tool=tool, error=str(exc))
    return {"isError": True, "content": [{"type": "text", "text": str(exc)}]}
