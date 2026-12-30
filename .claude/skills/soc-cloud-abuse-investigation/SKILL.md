---
name: soc-cloud-abuse-investigation
description: Workflow for investigating suspicious cloud IAM activity, exposed resources, access key abuse, and OAuth grants.
---

# SOC Cloud Abuse Investigation

## Workflow
1. **Audit Logs**: Call `query_cloud_audit_logs` filtered by `provider`, `principal`, and `action`. If unconfigured (`integration_not_configured`), pivot into SIEM logs via `query_siem_logs`.
2. **Resource & Policy Context**: Call `get_cloud_resource_context`, `check_iam_policy_permissions`, and `list_oauth_app_grants`.
3. **Correlation**: Enrich source IPs via `enrich_ip` and build a timeline via `get_entity_timeline` and `search_authentication_logs`.
4. **Vulnerability Correlation**: Where CVEs appear, call `lookup_cve` and `check_cisa_kev`.
5. **Containment Prep**: Document findings in a case (`create_case`, `add_case_observable`). Preview `revoke_cloud_access_key` and `revoke_oauth_app_token` with `dry_run=True`.

## Decision Criteria
- Public exposure of sensitive data or compromised long-lived access key -> High/Critical escalation via `escalate_incident`.
- Authorized automation change -> Confirm via `check_change_management_tickets` if available before closing.

## HITL Safety Rules
- Always preview `revoke_cloud_access_key` and `revoke_oauth_app_token` with `dry_run=True` and obtain human approval plus `approval_token` before executing.
