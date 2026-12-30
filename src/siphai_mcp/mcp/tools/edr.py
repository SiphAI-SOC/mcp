from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context
from mcp.types import ToolAnnotations

from siphai_mcp.mcp.handlers.errors import to_tool_error
from siphai_mcp.mcp.handlers.guardrails import check_hitl_guardrail
from siphai_mcp.mcp.tools.common import get_edr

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


def register_edr(server: MCPServer) -> None:
    @server.tool(annotations=_READ_OPEN)
    async def get_host_details(context: Context, hostname_or_id: str) -> dict[str, Any]:
        """Retrieve endpoint agent metadata from Wazuh (or Elasticsearch ECS fallback).

        Args:
            hostname_or_id: Hostname, agent name, or Wazuh agent ID.

        Returns:
            Dict with matching agent/host records or an error payload.
        """
        edr = get_edr(context)
        try:
            return await edr.get_host_details(hostname_or_id)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_host_details")

    @server.tool(annotations=_READ_OPEN)
    async def get_process_tree(
        context: Context,
        host_id: str,
        pid: int | None = None,
        time_window: str | None = None,
    ) -> dict[str, Any]:
        """Retrieve process execution tree for a host by PID or time window.

        Args:
            host_id: Hostname or Wazuh agent ID.
            pid: Optional root process ID to filter around.
            time_window: Optional relative lookback window (e.g., ``24h``).

        Returns:
            Dict with process list/events from Wazuh or ECS fallback.
        """
        edr = get_edr(context)
        target = str(pid) if pid is not None else (time_window or "24h")
        try:
            return await edr.get_process_tree(host_id, target)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_process_tree")

    @server.tool(annotations=_READ_OPEN)
    async def list_running_processes(
        context: Context,
        host_id: str,
        limit: int = 100,
    ) -> dict[str, Any]:
        """List currently running or recently observed processes on a host.

        Args:
            host_id: Hostname or Wazuh agent ID.
            limit: Maximum number of process records to return (1-500).

        Returns:
            Dict with process count and records.
        """
        edr = get_edr(context)
        try:
            return await edr.list_running_processes(host_id, limit=limit)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "list_running_processes")

    @server.tool(annotations=_READ_OPEN)
    async def get_host_network_connections(
        context: Context,
        host_id: str,
        time_window: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Retrieve listening ports and network connections observed for a host.

        Args:
            host_id: Hostname or Wazuh agent ID.
            time_window: Optional relative lookback window (used when falling back to ES).
            limit: Maximum number of connection records to return (1-500).

        Returns:
            Dict with connection count and records.
        """
        edr = get_edr(context)
        try:
            return await edr.get_host_network_connections(host_id, limit=limit)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_host_network_connections")

    @server.tool(annotations=_READ_OPEN)
    async def list_persistence_mechanisms(context: Context, host_id: str) -> dict[str, Any]:
        """Query endpoint persistence telemetry (scheduled tasks, services, run keys, cron).

        Args:
            host_id: Hostname or Wazuh agent ID.

        Returns:
            Dict with persistence-related telemetry events or ``integration_not_configured``.
        """
        edr = get_edr(context)
        try:
            return await edr._es_fallback(
                query=(
                    f'(host.name:"{host_id}" OR agent.id:"{host_id}") AND '
                    "(event.action:*persist* OR event.action:*service* OR "
                    "event.action:*task* OR registry.path:*Run* OR file.path:*cron*)"
                ),
                time_range="7d",
                limit=100,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "list_persistence_mechanisms")

    @server.tool(annotations=_READ_OPEN)
    async def query_registry_keys(
        context: Context,
        host_id: str,
        key_path: str,
    ) -> dict[str, Any]:
        """Search Windows registry telemetry for a given host and registry key path.

        Args:
            host_id: Hostname or Wazuh agent ID.
            key_path: Registry key path or pattern to query.

        Returns:
            Dict with matching registry events or ``integration_not_configured``.
        """
        edr = get_edr(context)
        try:
            return await edr._es_fallback(
                query=(
                    f'(host.name:"{host_id}" OR agent.id:"{host_id}") AND '
                    f'registry.path:"{key_path}"'
                ),
                time_range="7d",
                limit=100,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "query_registry_keys")

    @server.tool(annotations=_READ_OPEN)
    async def get_file_metadata(
        context: Context,
        host_id: str,
        file_path: str,
    ) -> dict[str, Any]:
        """Retrieve file metadata and hash observations for a path or hash on a host.

        Args:
            host_id: Hostname or Wazuh agent ID.
            file_path: File path, SHA-256, or MD5 hash to look up.

        Returns:
            Dict with matching file telemetry events or ``integration_not_configured``.
        """
        edr = get_edr(context)
        try:
            return await edr.get_file_metadata(host_id, file_path)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_file_metadata")

    @server.tool(annotations=_READ_OPEN)
    async def list_installed_software(
        context: Context,
        host_id: str,
        limit: int = 100,
    ) -> dict[str, Any]:
        """List software packages installed on an endpoint via Wazuh syscollector or ES.

        Args:
            host_id: Hostname or Wazuh agent ID.
            limit: Maximum number of packages to return (1-500).

        Returns:
            Dict with installed package count and metadata.
        """
        edr = get_edr(context)
        try:
            return await edr.list_installed_software(host_id, limit=limit)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "list_installed_software")

    @server.tool(annotations=_READ_OPEN)
    async def collect_forensic_artifact(
        context: Context,
        host_id: str,
        artifact_type: str,
    ) -> dict[str, Any]:
        """Request collection of a forensic artifact from an endpoint (requires EDR live response).

        Args:
            host_id: Hostname or Wazuh agent ID.
            artifact_type: Artifact category (e.g., ``memory``, ``prefetch``, ``evtx``).

        Returns:
            Status dict; returns ``integration_not_configured`` when live collection is unavailable.
        """
        return {
            "source": "wazuh",
            "action": "collect_forensic_artifact",
            "host_id": host_id,
            "artifact_type": artifact_type,
            "error": "integration_not_configured",
        }

    @server.tool(annotations=_READ_OPEN)
    async def run_yara_scan(
        context: Context,
        host_id: str,
        rule_name_or_path: str,
    ) -> dict[str, Any]:
        """Trigger a YARA scan on an endpoint (requires EDR active response integration).

        Args:
            host_id: Hostname or Wazuh agent ID.
            rule_name_or_path: YARA rule name or file path.

        Returns:
            Status dict; returns ``integration_not_configured`` when active response is unavailable.
        """
        return {
            "source": "wazuh",
            "action": "run_yara_scan",
            "host_id": host_id,
            "rule_name_or_path": rule_name_or_path,
            "error": "integration_not_configured",
        }

    @server.tool(annotations=_DESTRUCTIVE)
    async def kill_process(
        context: Context,
        host_id: str,
        pid: int,
        reason: str,
        dry_run: bool = True,
        approval_token: str | None = None,
        author: str = "",
    ) -> dict[str, Any]:
        """Terminate a running process on an endpoint (HITL-guarded, defaults to dry_run=True).

        Args:
            host_id: Hostname or Wazuh agent ID.
            pid: Process ID to terminate.
            reason: Incident justification for killing the process.
            dry_run: When ``True`` (default), returns a preview without executing.
            approval_token: Human approval token required when ``dry_run=False``.
            author: Author attribution (defaults to ``MCP_AGENT_AUTHOR``).

        Returns:
            Dry-run preview, ``approval_required`` error, or provider execution result.
        """
        blocked = check_hitl_guardrail(
            "kill_process",
            dry_run=dry_run,
            approval_token=approval_token,
            author=author,
            target=f"{host_id}:{pid}",
            reason=reason,
        )
        if blocked is not None:
            return blocked
        edr = get_edr(context)
        try:
            return await edr.kill_process(host_id, pid, reason, dry_run=False)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "kill_process")

    @server.tool(annotations=_DESTRUCTIVE)
    async def quarantine_file(
        context: Context,
        host_id: str,
        file_path_or_hash: str,
        reason: str,
        dry_run: bool = True,
        approval_token: str | None = None,
        author: str = "",
    ) -> dict[str, Any]:
        """Quarantine a suspicious file on an endpoint (HITL-guarded, defaults to dry_run=True).

        Args:
            host_id: Hostname or Wazuh agent ID.
            file_path_or_hash: File path or cryptographic hash to quarantine.
            reason: Incident justification for quarantining the file.
            dry_run: When ``True`` (default), returns a preview without executing.
            approval_token: Human approval token required when ``dry_run=False``.
            author: Author attribution (defaults to ``MCP_AGENT_AUTHOR``).

        Returns:
            Dry-run preview, ``approval_required`` error, or provider execution result.
        """
        blocked = check_hitl_guardrail(
            "quarantine_file",
            dry_run=dry_run,
            approval_token=approval_token,
            author=author,
            target=f"{host_id}:{file_path_or_hash}",
            reason=reason,
        )
        if blocked is not None:
            return blocked
        edr = get_edr(context)
        try:
            return await edr.quarantine_file(host_id, file_path_or_hash, reason, dry_run=False)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "quarantine_file")

    @server.tool(annotations=_DESTRUCTIVE)
    async def isolate_host(
        context: Context,
        host_id: str,
        reason: str,
        dry_run: bool = True,
        approval_token: str | None = None,
        author: str = "",
    ) -> dict[str, Any]:
        """Network-isolate an endpoint from the corporate network (HITL-guarded, dry_run=True default).

        Args:
            host_id: Hostname or Wazuh agent ID.
            reason: Incident justification for isolating the host.
            dry_run: When ``True`` (default), returns a preview without executing.
            approval_token: Human approval token required when ``dry_run=False``.
            author: Author attribution (defaults to ``MCP_AGENT_AUTHOR``).

        Returns:
            Dry-run preview, ``approval_required`` error, or provider execution result.
        """
        blocked = check_hitl_guardrail(
            "isolate_host",
            dry_run=dry_run,
            approval_token=approval_token,
            author=author,
            target=host_id,
            reason=reason,
        )
        if blocked is not None:
            return blocked
        edr = get_edr(context)
        try:
            return await edr.isolate_host(host_id, reason, dry_run=False)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "isolate_host")

    @server.tool(annotations=_DESTRUCTIVE)
    async def unisolate_host(
        context: Context,
        host_id: str,
        reason: str,
        dry_run: bool = True,
        approval_token: str | None = None,
        author: str = "",
    ) -> dict[str, Any]:
        """Restore network connectivity to a previously isolated endpoint (HITL-guarded).

        Args:
            host_id: Hostname or Wazuh agent ID.
            reason: Justification for lifting isolation.
            dry_run: When ``True`` (default), returns a preview without executing.
            approval_token: Human approval token required when ``dry_run=False``.
            author: Author attribution (defaults to ``MCP_AGENT_AUTHOR``).

        Returns:
            Dry-run preview, ``approval_required`` error, or provider execution result.
        """
        blocked = check_hitl_guardrail(
            "unisolate_host",
            dry_run=dry_run,
            approval_token=approval_token,
            author=author,
            target=host_id,
            reason=reason,
        )
        if blocked is not None:
            return blocked
        edr = get_edr(context)
        try:
            return await edr.unisolate_host(host_id, reason, dry_run=False)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "unisolate_host")
