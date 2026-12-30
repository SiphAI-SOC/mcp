---
name: soc-identity-compromise
description: Workflow for investigating anomalous logins, impossible travel, brute force, MFA abuse, and privilege escalation.
---

# SOC Identity Compromise Investigation

## Workflow
1. **User Baseline**: Call `get_user_context` and `get_user_login_history` to inspect recent source IPs, hosts, and authentication volume.
2. **Log Pivoting**: Run `search_authentication_logs`, `get_vpn_session_logs`, and `get_entity_timeline` for both the user and suspicious source IPs.
3. **Privilege Checks**: Call `check_privilege_escalation_events` and, if configured, `get_user_groups_and_roles`, `get_user_mfa_status`, `list_active_user_sessions`, and `list_oauth_app_grants`.
4. **TI Enrichment**: Enrich external source IPs with `enrich_ip` and `search_threat_feeds`. Check `check_credential_leaks` for exposed credentials.
5. **User Verification**: Draft a verification prompt using `verify_activity_with_user(dry_run=True)`.
6. **Containment Prep**: Prepare `dry_run=True` previews for `revoke_user_sessions`, `force_password_reset`, `reset_user_mfa`, or `disable_user_account`, and escalate high-severity findings via `escalate_incident`.

## Decision Criteria
- Confirmed unauthorized access or privilege escalation -> High/Critical case, immediate HITL request for session revocation and password reset.
- Unrecognized IP with failed attempts only -> Add IP to watchlist (`add_ioc_to_watchlist`) and check rule FP rate.

## HITL Safety Rules
- Never disable accounts, reset MFA, force password resets, or revoke sessions with `dry_run=False` without explicit human approval and `approval_token`.
