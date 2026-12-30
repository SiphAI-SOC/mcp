---
name: soc-containment-approval
description: Safe Human-in-the-Loop (HITL) approval workflow for previewing, approving, and auditing destructive containment actions.
---

# SOC Containment Approval (HITL)

## Workflow
1. **Dry-Run First**: Invoke the target containment tool (`isolate_host`, `kill_process`, `quarantine_file`, `unisolate_host`, `revoke_user_sessions`, `disable_user_account`, `force_password_reset`, `reset_user_mfa`, `block_ip`, `block_domain_or_url`, `block_hash_globally`, `quarantine_email`, `block_email_sender`, `revoke_cloud_access_key`, `revoke_oauth_app_token`) with `dry_run=True`.
2. **Impact Summary**: Present the preview dict along with target, case ID (`get_case_details`), evidence, blast radius, and rollback plan.
3. **Human Approval**: Wait for explicit operator approval and a valid `approval_token` matching `MCP_APPROVAL_TOKEN` (when set).
4. **Controlled Execution**: Re-run the tool with `dry_run=False`, the provided `approval_token`, `author`, and clear `reason`.
5. **Audit Trail**: Record the execution result (or `integration_not_configured` / `active_response_not_enabled`) on the case via `update_case` and notify stakeholders via `notify_channel`.

## Decision Criteria
- Missing or uncertain evidence -> Do NOT request execution; gather more context first.
- High blast radius (e.g., domain controller isolation, exec account disable) -> Require Tier 3 / IR Lead approval.

## HITL Safety Rules
- Never fabricate, guess, or omit `approval_token`.
- Every attempt is logged via `mcp.containment.attempt`.
