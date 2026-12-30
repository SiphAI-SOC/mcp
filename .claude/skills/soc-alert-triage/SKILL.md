---
name: soc-alert-triage
description: Step-by-step workflow for triaging open SIEM alerts using siphai-mcp enrichment, correlation, and case tools.
---

# SOC Alert Triage

## Workflow
1. **Queue Review**: Call `list_open_alerts` (optionally filtered by `severity`) and `list_alert_groups(status="active")` to prioritize high/critical and correlated alerts.
2. **Alert Context**: Fetch full alert details and ECS fields with `get_alert_details`.
3. **IOC Enrichment**: Extract IPs, domains, URLs, and hashes; call `batch_enrich_iocs` (or `enrich_ip`, `enrich_domain`, `enrich_url`, `enrich_file_hash`).
4. **Historical Correlation**: Run `search_past_incidents` and `get_entity_timeline` on key entities (user, host, source IP). Check `check_allowlist_or_blocklist` and `get_rule_false_positive_rate`.
5. **Decision & Documentation**:
   - **False Positive / Benign**: Close via `close_alert` with `disposition="fp"` or `"benign"` and evidence-backed `reason`. If noisy, use `propose_suppression_rule`.
   - **True Positive**: Open/update a case via `create_case` / `update_case`, attach alerts (`link_alerts_to_case`), record observables (`add_case_observable`), map ATT&CK (`map_to_mitre_attack`), and escalate if high/critical (`escalate_incident`).

## Decision Criteria
- **Critical/High**: Immediate case creation and notification (`notify_channel` / `escalate_incident`).
- **Medium**: Correlate with past incidents and verify ambiguous user activity (`verify_activity_with_user` with `dry_run=True` first).
- **Low**: Check watchlist and rule FP rate before closing or tuning.

## HITL Safety Rules
- Never run destructive containment tools with `dry_run=False` without explicit human approval and a valid `approval_token`.
- Always preview containment actions with `dry_run=True` first.
