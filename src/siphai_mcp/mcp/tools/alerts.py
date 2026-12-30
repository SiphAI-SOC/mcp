from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context
from mcp.types import ToolAnnotations
from siphai_core.core.models.schemas import AggregationGroupStatus, AggregationStrategy

from siphai_mcp.mcp.handlers.errors import to_tool_error
from siphai_mcp.mcp.tools.common import (
    alert_provider,
    case_provider,
    get_aggregator,
    get_default_author,
    get_siem_logs,
)

_READ_LOCAL = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)
_WRITE_LOCAL = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)
_CREATE_LOCAL = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=False,
    open_world_hint=False,
)


def register_alerts(server: MCPServer) -> None:
    @server.tool(annotations=_READ_LOCAL)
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
        """List SIEM alerts filtered by severity, status, assignee, KQL query, and time range.

        Args:
            severity: Optional severity filter (``low``, ``medium``, ``high``, ``critical``).
            status: Workflow status filter (default: ``open``; use ``all`` or ``""`` for any).
            assignee: Optional assignee tag filter.
            kql_query: Optional KQL filter string.
            time_range_start: Optional ISO-8601 start timestamp.
            time_range_end: Optional ISO-8601 end timestamp.
            page: 1-based page number.
            limit: Number of alerts per page.

        Returns:
            Paginated alert search result dict.
        """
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

    @server.tool(annotations=_READ_LOCAL)
    async def get_alert_details(context: Context, alert_id: str) -> dict[str, Any]:
        """Fetch full alert document and extracted ECS fields for a given alert ID.

        Args:
            alert_id: Unique Elasticsearch alert document ID.

        Returns:
            Dict with ``alert`` and ``fields``, or ``not_found`` error.
        """
        ap = alert_provider(context)
        try:
            alert = await ap.get_alert_by_id(alert_id)
            if alert is None:
                return {"source": "get_alert_details", "error": "not_found", "alert_id": alert_id}
            fields = await ap.get_alert_fields(alert_id)
            return {"alert": alert, "fields": fields}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_alert_details")

    @server.tool(annotations=_WRITE_LOCAL)
    async def assign_alert(context: Context, alert_id: str, assignee: str) -> dict[str, Any]:
        """Tag an alert with an ``assignee:<name>`` marker.

        Args:
            alert_id: Unique alert document ID.
            assignee: Analyst username or identifier.

        Returns:
            Dict confirming alert ID, assignee, and ``ok`` status.
        """
        # Core has no assignee field; tag with assignee as a best-effort marker.
        ap = alert_provider(context)
        try:
            ok = await ap.add_alert_tags(alert_id, [f"assignee:{assignee}"])
            return {"alert_id": alert_id, "assignee": assignee, "ok": ok}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "assign_alert")

    @server.tool(annotations=_READ_LOCAL)
    async def search_past_incidents(
        context: Context,
        rule_id_or_ioc: str,
        days: int = 30,
        limit: int = 50,
    ) -> dict[str, Any]:
        """Search historical alerts and incidents matching a rule ID or IOC.

        Args:
            rule_id_or_ioc: Rule identifier, IP, domain, hash, or keyword.
            days: Lookback window in days (default: 30).
            limit: Maximum number of matching incidents to return.

        Returns:
            Dict with historical incident matches.
        """
        siem = get_siem_logs(context)
        try:
            return await siem.search_past_incidents(rule_id_or_ioc, days=days, limit=limit)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "search_past_incidents")

    @server.tool(annotations=_CREATE_LOCAL)
    async def create_case(
        context: Context,
        title: str,
        severity: int,
        alert_ids: list[str] | None = None,
        description: str = "",
        author: str = "",
    ) -> dict[str, Any]:
        """Create a new SOC investigation case and optionally link alert IDs.

        Args:
            title: Concise case title.
            severity: Numeric severity (1=low, 2=medium, 3=high, 4=critical).
            alert_ids: Optional list of alert IDs to attach to the case.
            description: Detailed case description or initial findings.
            author: Author attribution (defaults to ``MCP_AGENT_AUTHOR``).

        Returns:
            Created case metadata dict.
        """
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

    @server.tool(annotations=_READ_LOCAL)
    async def get_case_details(context: Context, case_id: str) -> dict[str, Any]:
        """Retrieve metadata and alert references for a case ID.

        Args:
            case_id: Unique case identifier.

        Returns:
            Dict with ``case`` payload or ``not_found`` error.
        """
        cp = case_provider(context)
        try:
            case = await cp.get_case(case_id)
            if case is None:
                return {"source": "get_case_details", "error": "not_found", "case_id": case_id}
            return {"case": case}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_case_details")

    @server.tool(annotations=_WRITE_LOCAL)
    async def update_case(
        context: Context,
        case_id: str,
        status: int | None = None,
        verdict: str | None = None,
        notes: str | None = None,
        tags: list[str] | None = None,
        author: str = "",
    ) -> dict[str, Any]:
        """Update a case's status, verdict, tags, and optionally append an analyst comment.

        Args:
            case_id: Unique case identifier.
            status: Optional numeric case status (1=open, 2=in-progress, 3=closed).
            verdict: Optional verdict label (e.g., ``true_positive``, ``false_positive``).
            notes: Optional comment text to append to the case timeline.
            tags: Optional list of tags to add to the case.
            author: Author attribution for comments (defaults to ``MCP_AGENT_AUTHOR``).

        Returns:
            Dict summarizing the updated case fields.
        """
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

    @server.tool(annotations=_WRITE_LOCAL)
    async def link_alerts_to_case(
        context: Context,
        case_id: str,
        alert_ids: list[str],
    ) -> dict[str, Any]:
        """Attach one or more alert IDs as references on an existing case.

        Args:
            case_id: Unique case identifier.
            alert_ids: List of alert IDs to link.

        Returns:
            Dict confirming ``case_id``, ``alert_ids``, and ``ok`` status.
        """
        cp = case_provider(context)
        try:
            ok = await cp.link_alerts_to_case(case_id, alert_ids)
            return {"case_id": case_id, "alert_ids": alert_ids, "ok": ok}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "link_alerts_to_case")

    @server.tool(annotations=_CREATE_LOCAL)
    async def add_case_observable(
        context: Context,
        case_id: str,
        ioc_type: str,
        value: str,
        tlp: str = "amber",
        author: str = "",
    ) -> dict[str, Any]:
        """Record an IOC observable on a case as a structured audit comment.

        Args:
            case_id: Unique case identifier.
            ioc_type: Indicator type (e.g., ``ip``, ``domain``, ``url``, ``hash``).
            value: Indicator value.
            tlp: Traffic Light Protocol classification (default: ``amber``).
            author: Author attribution (defaults to ``MCP_AGENT_AUTHOR``).

        Returns:
            Dict confirming the recorded observable.
        """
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

    @server.tool(annotations=_WRITE_LOCAL)
    async def close_alert(
        context: Context,
        alert_id: str,
        disposition: str,
        reason: str,
    ) -> dict[str, Any]:
        """Close an alert with a disposition (``tp``, ``fp``, ``benign``) and rationale.

        Args:
            alert_id: Unique alert document ID.
            disposition: Triage outcome (``tp``, ``fp``, ``benign``, or workflow status).
            reason: Evidence-backed explanation for closing the alert.

        Returns:
            Dict confirming ``alert_id``, ``disposition``, ``status``, and ``ok``.
        """
        ap = alert_provider(context)
        try:
            status = "closed" if disposition.lower() in ("tp", "fp", "benign") else disposition
            ok = await ap.update_alert_status(alert_id, status, comment=reason)
            return {"alert_id": alert_id, "disposition": disposition, "status": status, "ok": ok}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "close_alert")

    @server.tool(annotations=_WRITE_LOCAL)
    async def add_alert_tags(
        context: Context,
        alert_id: str,
        tags: list[str],
    ) -> dict[str, Any]:
        """Add one or more tags to an alert document.

        Args:
            alert_id: Unique alert document ID.
            tags: List of tag strings to append.

        Returns:
            Dict confirming ``alert_id``, ``tags``, and ``ok`` status.
        """
        ap = alert_provider(context)
        try:
            ok = await ap.add_alert_tags(alert_id, tags)
            return {"alert_id": alert_id, "tags": tags, "ok": ok}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "add_alert_tags")

    @server.tool(annotations=_WRITE_LOCAL)
    async def update_alert_status(
        context: Context,
        alert_id: str,
        status: str,
        comment: str | None = None,
    ) -> dict[str, Any]:
        """Update an alert's workflow status and optionally attach a comment.

        Args:
            alert_id: Unique alert document ID.
            status: Target workflow status (e.g., ``open``, ``acknowledged``, ``closed``).
            comment: Optional analyst note.

        Returns:
            Dict confirming ``alert_id``, ``status``, and ``ok``.
        """
        ap = alert_provider(context)
        try:
            ok = await ap.update_alert_status(alert_id, status, comment=comment)
            return {"alert_id": alert_id, "status": status, "ok": ok}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "update_alert_status")

    @server.tool(annotations=_READ_LOCAL)
    async def list_cases(
        context: Context,
        status: int | None = None,
        severity: int | None = None,
        page: int = 1,
        page_size: int = 20,
    ) -> dict[str, Any]:
        """List investigation cases filtered by optional status and severity.

        Args:
            status: Optional numeric status filter.
            severity: Optional numeric severity filter.
            page: 1-based page number.
            page_size: Number of cases per page.

        Returns:
            Paginated case list dict.
        """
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

    @server.tool(annotations=_READ_LOCAL)
    async def list_case_comments(
        context: Context,
        case_id: str,
        page: int = 1,
        page_size: int = 50,
    ) -> dict[str, Any]:
        """List chronological analyst comments attached to a case.

        Args:
            case_id: Unique case identifier.
            page: 1-based page number.
            page_size: Number of comments per page.

        Returns:
            Dict with ``comments``, ``count``, ``page``, and ``page_size``.
        """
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

    @server.tool(annotations=_READ_LOCAL)
    async def list_alert_groups(
        context: Context,
        status: str | None = None,
        strategy: str | None = None,
        page: int = 1,
        page_size: int = 20,
    ) -> dict[str, Any]:
        """List correlated alert aggregation groups.

        Args:
            status: Optional group status filter (``active``, ``dismissed``, etc.).
            strategy: Optional aggregation strategy filter.
            page: 1-based page number.
            page_size: Number of groups per page.

        Returns:
            Dict with ``groups``, ``total``, ``page``, and ``page_size``.
        """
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

    @server.tool(annotations=_READ_LOCAL)
    async def get_alert_group(context: Context, group_id: str) -> dict[str, Any]:
        """Retrieve details for a single alert aggregation group by ID.

        Args:
            group_id: Aggregation group identifier.

        Returns:
            Dict with ``group`` payload or ``not_found`` error.
        """
        agg = get_aggregator(context)
        try:
            group = await agg.get_group(group_id)
            if group is None:
                return {"source": "get_alert_group", "error": "not_found", "group_id": group_id}
            data = group.model_dump(mode="json") if hasattr(group, "model_dump") else group
            return {"group": data}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_alert_group")

    @server.tool(annotations=_WRITE_LOCAL)
    async def dismiss_alert_group(context: Context, group_id: str) -> dict[str, Any]:
        """Dismiss an alert aggregation group so it no longer appears in the active queue.

        Args:
            group_id: Aggregation group identifier.

        Returns:
            Dict confirming ``group_id`` and ``ok`` status.
        """
        agg = get_aggregator(context)
        try:
            ok = await agg.dismiss_group(group_id)
            return {"group_id": group_id, "ok": ok}
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "dismiss_alert_group")

    @server.tool(annotations=_CREATE_LOCAL)
    async def escalate_group_to_case(
        context: Context,
        group_id: str,
        author: str = "",
    ) -> dict[str, Any]:
        """Escalate an alert aggregation group into a new investigation case.

        Args:
            group_id: Aggregation group identifier to escalate.
            author: Author attribution (defaults to ``MCP_AGENT_AUTHOR``).

        Returns:
            Escalation result dict including the created case metadata.
        """
        agg = get_aggregator(context)
        cp = case_provider(context)
        resolved_author = author.strip() or get_default_author()
        try:
            return await agg.escalate_to_case(group_id, cp, resolved_author)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "escalate_group_to_case")

    @server.tool(annotations=_READ_LOCAL)
    async def get_alert_statistics(
        context: Context,
        time_range: str = "24h",
    ) -> dict[str, Any]:
        """Retrieve aggregated alert counts and statistics over a lookback window.

        Args:
            time_range: Relative lookback window (default: ``24h``).

        Returns:
            Dict with alert volume breakdowns by severity, status, and rule.
        """
        ap = alert_provider(context)
        try:
            return await ap.get_alert_statistics(time_range=time_range)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "get_alert_statistics")

    @server.tool(annotations=_WRITE_LOCAL)
    async def bulk_update_alert_status(
        context: Context,
        alert_ids: list[str],
        status: str,
        comment: str | None = None,
    ) -> dict[str, Any]:
        """Update workflow status for multiple alerts in a single batch operation.

        Args:
            alert_ids: List of alert document IDs to update.
            status: Target workflow status (e.g., ``open``, ``acknowledged``, ``closed``).
            comment: Optional analyst note attached to the update.

        Returns:
            Dict summarizing updated and failed alert IDs.
        """
        ap = alert_provider(context)
        try:
            return await ap.bulk_update_alert_status(alert_ids, status, comment=comment)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "bulk_update_alert_status")

    @server.tool(annotations=_WRITE_LOCAL)
    async def suppress_alert(
        context: Context,
        alert_id_or_rule: str,
        duration_minutes: int = 60,
        reason: str = "",
        author: str = "",
    ) -> dict[str, Any]:
        """Temporarily suppress an alert or detection rule for a bounded duration.

        Args:
            alert_id_or_rule: Alert document ID or detection rule identifier.
            duration_minutes: Suppression duration in minutes (default: 60).
            reason: Evidence-backed justification for suppression.
            author: Author attribution (defaults to ``MCP_AGENT_AUTHOR``).

        Returns:
            Dict confirming the suppression record and expiration details.
        """
        ap = alert_provider(context)
        resolved_author = author.strip() or get_default_author()
        try:
            return await ap.suppress_alert(
                alert_id_or_rule,
                duration_minutes=duration_minutes,
                reason=reason,
                author=resolved_author,
            )
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "suppress_alert")
