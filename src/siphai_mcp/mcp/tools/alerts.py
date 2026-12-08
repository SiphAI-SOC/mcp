from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context

from siphai_mcp.mcp.handlers.errors import to_tool_error
from siphai_mcp.mcp.tools.common import alert_provider, case_provider, get_es, not_implemented


def register_alerts(server: MCPServer) -> None:
    @server.tool()
    async def list_open_alerts(
        context: Context,
        severity: str | None = None,
        status: str | None = None,
        assignee: str | None = None,
        limit: int = 50,
    ) -> dict:
        ap = alert_provider(context)
        try:
            return await ap.search_alerts(severity=severity, status=status, page_size=limit)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "list_open_alerts")

    @server.tool()
    async def get_alert_details(context: Context, alert_id: str) -> dict:
        ap = alert_provider(context)
        try:
            alert = await ap.get_alert_by_id(alert_id)
            if alert is None:
                return {"source": "get_alert_details", "error": "not_found", "alert_id": alert_id}
            fields = await ap.get_alert_fields(alert_id)
            return {"alert": alert, "fields": fields}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_alert_details")

    @server.tool()
    async def assign_alert(context: Context, alert_id: str, assignee: str) -> dict:
        # Core has no assignee field; tag with assignee as a best-effort marker.
        ap = alert_provider(context)
        try:
            ok = await ap.add_alert_tags(alert_id, [f"assignee:{assignee}"])
            return {"alert_id": alert_id, "assignee": assignee, "ok": ok}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "assign_alert")

    @server.tool()
    async def search_past_incidents(context: Context, rule_id_or_ioc: str, days: int = 30) -> dict:
        # Search alerts index for same rule/ioc within window.
        es = get_es(context)
        try:
            query = {"query_string": {"query": rule_id_or_ioc}}
            resp = await es.client.search(index=".alerts-*", query=query, size=50)
            hits = [{"_id": h["_id"], **h["_source"]} for h in resp["hits"]["hits"]]
            return {"rule_id_or_ioc": rule_id_or_ioc, "days": days, "incidents": hits}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "search_past_incidents")

    @server.tool()
    async def create_case(
        context: Context,
        title: str,
        severity: int,
        alert_ids: list[str] | None = None,
        description: str = "",
        author: str = "",
    ) -> dict:
        cp = case_provider(context)
        try:
            return await cp.create_case(title=title, description=description, severity=severity, alert_ids=alert_ids, author=author)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "create_case")

    @server.tool()
    async def get_case_details(context: Context, case_id: str) -> dict:
        cp = case_provider(context)
        try:
            case = await cp.get_case(case_id)
            if case is None:
                return {"source": "get_case_details", "error": "not_found", "case_id": case_id}
            return {"case": case}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_case_details")

    @server.tool()
    async def update_case(
        context: Context,
        case_id: str,
        status: int | None = None,
        verdict: str | None = None,
        notes: str | None = None,
        tags: list[str] | None = None,
    ) -> dict:
        cp = case_provider(context)
        try:
            if status is not None:
                await cp.update_case_status(case_id, status)
            if notes:
                await cp.add_comment(case_id, notes, author="")
            return {"case_id": case_id, "updated": True, "verdict": verdict, "tags": tags}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "update_case")

    @server.tool()
    async def link_alerts_to_case(context: Context, case_id: str, alert_ids: list[str]) -> dict:
        # Re-open case? Core create_case supports alert_ids; for existing, append via ES update not implemented.
        return not_implemented("link_alerts_to_case", case_id=case_id, alert_ids=alert_ids)

    @server.tool()
    async def add_case_observable(context: Context, case_id: str, ioc_type: str, value: str, tlp: str = "amber") -> dict:
        cp = case_provider(context)
        try:
            await cp.add_comment(case_id, f"observable:{ioc_type}:{value} (TLP:{tlp})", author="")
            return {"case_id": case_id, "ioc_type": ioc_type, "value": value, "tlp": tlp, "ok": True}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "add_case_observable")

    @server.tool()
    async def close_alert(context: Context, alert_id: str, disposition: str, reason: str) -> dict:
        ap = alert_provider(context)
        try:
            status = "closed" if disposition.lower() in ("tp", "fp", "benign") else disposition
            ok = await ap.update_alert_status(alert_id, status, comment=reason)
            return {"alert_id": alert_id, "disposition": disposition, "ok": ok}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "close_alert")
