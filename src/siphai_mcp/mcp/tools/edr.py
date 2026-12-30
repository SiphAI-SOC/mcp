from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context

from siphai_mcp.mcp.tools.common import not_implemented


def _r(server: MCPServer) -> None:
    @server.tool()
    async def get_host_details(context: Context, hostname_or_id: str) -> dict[str, Any]:
        return not_implemented("get_host_details")

    @server.tool()
    async def get_process_tree(context: Context, host_id: str, pid: int | None = None, time_window: str | None = None) -> dict[str, Any]:
        return not_implemented("get_process_tree")

    @server.tool()
    async def list_running_processes(context: Context, host_id: str) -> dict[str, Any]:
        return not_implemented("list_running_processes")

    @server.tool()
    async def get_host_network_connections(context: Context, host_id: str, time_window: str | None = None) -> dict[str, Any]:
        return not_implemented("get_host_network_connections")

    @server.tool()
    async def list_persistence_mechanisms(context: Context, host_id: str) -> dict[str, Any]:
        return not_implemented("list_persistence_mechanisms")

    @server.tool()
    async def query_registry_keys(context: Context, host_id: str, key_path: str) -> dict[str, Any]:
        return not_implemented("query_registry_keys")

    @server.tool()
    async def get_file_metadata(context: Context, host_id: str, file_path: str) -> dict[str, Any]:
        return not_implemented("get_file_metadata")

    @server.tool()
    async def list_installed_software(context: Context, host_id: str) -> dict[str, Any]:
        return not_implemented("list_installed_software")

    @server.tool()
    async def collect_forensic_artifact(context: Context, host_id: str, artifact_type: str) -> dict[str, Any]:
        return not_implemented("collect_forensic_artifact")

    @server.tool()
    async def run_yara_scan(context: Context, host_id: str, rule_name_or_path: str) -> dict[str, Any]:
        return not_implemented("run_yara_scan")

    @server.tool()
    async def kill_process(context: Context, host_id: str, pid: int, reason: str) -> dict[str, Any]:
        return not_implemented("kill_process")

    @server.tool()
    async def quarantine_file(context: Context, host_id: str, file_path_or_hash: str, reason: str) -> dict[str, Any]:
        return not_implemented("quarantine_file")

    @server.tool()
    async def isolate_host(context: Context, host_id: str, reason: str) -> dict[str, Any]:
        return not_implemented("isolate_host")

    @server.tool()
    async def unisolate_host(context: Context, host_id: str, reason: str) -> dict[str, Any]:
        return not_implemented("unisolate_host")


def register_edr(server: MCPServer) -> None:
    _r(server)
