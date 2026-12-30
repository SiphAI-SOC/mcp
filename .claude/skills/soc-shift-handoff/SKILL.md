---
name: soc-shift-handoff
description: Structured SOC shift handoff workflow summarizing platform health, open alerts, active groups, and in-progress cases.
---

# SOC Shift Handoff

## Workflow
1. **Platform Health**: Call `health_check` to confirm Elasticsearch cluster status, node count, and version.
2. **Alert Queue**: Call `list_open_alerts(status="open")` and group counts by severity (`critical`, `high`, `medium`, `low`).
3. **Alert Groups**: Call `list_alert_groups(status="active")` to surface correlated multi-alert clusters requiring attention.
4. **Active Cases**: Call `list_cases(status=1)` (open) and `list_cases(status=2)` (in-progress). Review recent comments with `list_case_comments` on escalated cases.
5. **Deliver Summary**: Compile pending HITL approvals, ongoing escalations, unconfigured integrations, and top watchlist additions. Share via `notify_channel` if requested.

## Decision Criteria
- Highlight any `critical` or `high` alerts/cases untouched for more than SLA (`siphai://reference/triage-matrix`).
- Clearly separate verified facts from open hypotheses for the incoming analyst.

## HITL Safety Rules
- Do not close or dismiss alerts/groups solely to clean the queue before handoff without documented rationale.
