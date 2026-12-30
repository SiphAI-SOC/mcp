from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context
from siphai_core.core.models.schemas import AggregationGroupStatus, AggregationStrategy

from siphai_mcp.mcp.handlers.errors import to_tool_error
from siphai_mcp.mcp.tools.common import (
    alert_provider,
    case_provider,
    get_aggregator,
    get_default_author,
    get_siem_logs,
)


def register_alerts(server: MCPServer) -> None:
    @server.tool()
    async def list_open_alerts(
        context: Context,
        severity: str | None = None,
        status: str | None = "open",
        assignee: str | None = None,
        kql_query: str | None = None,
        time_range_start: str | None = None,
        time_range_end: str | None = None,
        page: int = 1,
        limit: int = 50,
    ) -> dict[str, Any]:
        ap = alert_provider(context)
        normalized_status: str | None = status
        if normalized_status is not None and normalized_status.strip().lower() in ("", "all"):
            normalized_status = None
        try:
            return await ap.search_alerts(
                kql_query=kql_query,
                severity=severity,
                status=normalized_status,
                time_range_start=time_range_start,
                time_range_end=time_range_end,
                assignee=assignee,
                page=page,
                page_size=limit,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "list_open_alerts")

    @server.tool()
    async def get_alert_details(context: Context, alert_id: str) -> dict[str, Any]:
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
    async def assign_alert(context: Context, alert_id: str, assignee: str) -> dict[str, Any]:
        # Core has no assignee field; tag with assignee as a best-effort marker.
        ap = alert_provider(context)
        try:
            ok = await ap.add_alert_tags(alert_id, [f"assignee:{assignee}"])
            return {"alert_id": alert_id, "assignee": assignee, "ok": ok}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "assign_alert")

    @server.tool()
    async def search_past_incidents(
        context: Context,
        rule_id_or_ioc: str,
        days: int = 30,
        limit: int = 50,
    ) -> dict[str, Any]:
        siem = get_siem_logs(context)
        try:
            return await siem.search_past_incidents(rule_id_or_ioc, days=days, limit=limit)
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
    ) -> dict[str, Any]:
        cp = case_provider(context)
        resolved_author = author.strip() or get_default_author()
        try:
            return await cp.create_case(
                title=title,
                description=description,
                severity=severity,
                alert_ids=alert_ids,
                author=resolved_author,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "create_case")

    @server.tool()
    async def get_case_details(context: Context, case_id: str) -> dict[str, Any]:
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
        author: str = "",
    ) -> dict[str, Any]:
        cp = case_provider(context)
        resolved_author = author.strip() or get_default_author()
        try:
            updated = await cp.update_case(
                case_id,
                status=status,
                tags=tags,
                verdict=verdict,
            )
            if notes:
                await cp.add_comment(case_id, notes, author=resolved_author)
            return {
                "case_id": case_id,
                "updated": updated,
                "status": status,
                "verdict": verdict,
                "tags": tags,
            }
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "update_case")

    @server.tool()
    async def link_alerts_to_case(
        context: Context,
        case_id: str,
        alert_ids: list[str],
    ) -> dict[str, Any]:
        cp = case_provider(context)
        try:
            ok = await cp.link_alerts_to_case(case_id, alert_ids)
            return {"case_id": case_id, "alert_ids": alert_ids, "ok": ok}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "link_alerts_to_case")

    @server.tool()
    async def add_case_observable(
        context: Context,
        case_id: str,
        ioc_type: str,
        value: str,
        tlp: str = "amber",
        author: str = "",
    ) -> dict[str, Any]:
        cp = case_provider(context)
        resolved_author = author.strip() or get_default_author()
        try:
            await cp.add_comment(
                case_id,
                f"observable:{ioc_type}:{value} (TLP:{tlp})",
                author=resolved_author,
            )
            return {
                "case_id": case_id,
                "ioc_type": ioc_type,
                "value": value,
                "tlp": tlp,
                "ok": True,
            }
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "add_case_observable")

    @server.tool()
    async def close_alert(
        context: Context,
        alert_id: str,
        disposition: str,
        reason: str,
    ) -> dict[str, Any]:
        ap = alert_provider(context)
        try:
            status = "closed" if disposition.lower() in ("tp", "fp", "benign") else disposition
            ok = await ap.update_alert_status(alert_id, status, comment=reason)
            return {"alert_id": alert_id, "disposition": disposition, "status": status, "ok": ok}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "close_alert")

    @server.tool()
    async def add_alert_tags(
        context: Context,
        alert_id: str,
        tags: list[str],
    ) -> dict[str, Any]:
        ap = alert_provider(context)
        try:
            ok = await ap.add_alert_tags(alert_id, tags)
            return {"alert_id": alert_id, "tags": tags, "ok": ok}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "add_alert_tags")

    @server.tool()
    async def update_alert_status(
        context: Context,
        alert_id: str,
        status: str,
        comment: str | None = None,
    ) -> dict[str, Any]:
        ap = alert_provider(context)
        try:
            ok = await ap.update_alert_status(alert_id, status, comment=comment)
            return {"alert_id": alert_id, "status": status, "ok": ok}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "update_alert_status")

    @server.tool()
    async def list_cases(
        context: Context,
        status: int | None = None,
        severity: int | None = None,
        page: int = 1,
        page_size: int = 20,
    ) -> dict[str, Any]:
        cp = case_provider(context)
        try:
            return await cp.list_cases(
                status=status,
                severity=severity,
                page=page,
                page_size=page_size,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "list_cases")

    @server.tool()
    async def list_case_comments(
        context: Context,
        case_id: str,
        page: int = 1,
        page_size: int = 50,
    ) -> dict[str, Any]:
        cp = case_provider(context)
        try:
            comments = await cp.list_comments(case_id, page=page, page_size=page_size)
            return {
                "case_id": case_id,
                "comments": comments,
                "count": len(comments),
                "page": page,
                "page_size": page_size,
            }
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "list_case_comments")

    @server.tool()
    async def list_alert_groups(
        context: Context,
        status: str | None = None,
        strategy: str | None = None,
        page: int = 1,
        page_size: int = 20,
    ) -> dict[str, Any]:
        agg = get_aggregator(context)
        try:
            status_enum = AggregationGroupStatus(status.strip().lower()) if status else None
            strategy_enum = AggregationStrategy(strategy.strip().lower()) if strategy else None
        except ValueError as e:
            return {"source": "list_alert_groups", "error": str(e)}
        try:
            res = await agg.list_groups(
                status=status_enum,
                strategy=strategy_enum,
                page=page,
                page_size=page_size,
            )
            groups = [
                g.model_dump(mode="json") if hasattr(g, "model_dump") else g
                for g in res.get("groups", [])
            ]
            return {
                "groups": groups,
                "total": res.get("total", len(groups)),
                "page": res.get("page", page),
                "page_size": res.get("page_size", page_size),
            }
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "list_alert_groups")

    @server.tool()
    async def get_alert_group(context: Context, group_id: str) -> dict[str, Any]:
        agg = get_aggregator(context)
        try:
            group = await agg.get_group(group_id)
            if group is None:
                return {"source": "get_alert_group", "error": "not_found", "group_id": group_id}
            data = group.model_dump(mode="json") if hasattr(group, "model_dump") else group
            return {"group": data}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_alert_group")

    @server.tool()
    async def dismiss_alert_group(context: Context, group_id: str) -> dict[str, Any]:
        agg = get_aggregator(context)
        try:
            ok = await agg.dismiss_group(group_id)
            return {"group_id": group_id, "ok": ok}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "dismiss_alert_group")
