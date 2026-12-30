"""MCP prompt templates for SOC analyst workflows."""

from mcp.server import MCPServer


def register_prompts(server: MCPServer) -> None:
    @server.prompt(
        name="triage_alert",
        description="Guide a SOC analyst through end-to-end triage of a SIEM alert.",
    )
    def triage_alert(alert_id: str) -> str:
        return (
            f"Triage SIEM alert `{alert_id}` systematically:\n"
            "1. Call `get_alert_details` to retrieve the alert payload and ECS fields.\n"
            "2. Extract all IOCs (IPs, domains, URLs, hashes, users, hosts) and run "
            "`batch_enrich_iocs` or targeted `enrich_*` tools.\n"
            "3. Call `search_past_incidents` and `get_entity_timeline` to assess recurrence "
            "and surrounding activity.\n"
            "4. Check `check_allowlist_or_blocklist` and `get_rule_false_positive_rate`.\n"
            "5. Decide disposition (`tp`, `fp`, `benign`) with supporting evidence. If true "
            "positive, open or update a case (`create_case` / `update_case`), attach observables "
            "(`add_case_observable`), and propose containment with `dry_run=True` first."
        )

    @server.prompt(
        name="investigate_phishing",
        description="Investigate a suspected phishing email or credential harvesting lure.",
    )
    def investigate_phishing(message_id_or_sender: str) -> str:
        return (
            f"Investigate potential phishing indicator `{message_id_or_sender}`:\n"
            "1. Run `enrich_email_sender` (with `include_whois=True`) and `lookup_whois`.\n"
            "2. Attempt `search_emails` / `get_email_headers` / `find_similar_emails` to gauge "
            "campaign scope (note if email gateway returns `integration_not_configured`).\n"
            "3. Enrich extracted URLs/domains/hashes with `enrich_url`, `enrich_domain`, "
            "`enrich_file_hash`, and `get_ssl_certificate_info`.\n"
            "4. Pivot into `search_proxy_web_logs`, `search_dns_logs`, and "
            "`search_authentication_logs` for any user clicks or subsequent logins.\n"
            "5. Document findings in a case (`create_case` + `add_case_observable`). Preview "
            "any quarantine/block actions with `dry_run=True` before requesting approval."
        )

    @server.prompt(
        name="request_containment_approval",
        description="Draft a structured HITL approval request before executing a destructive action.",
    )
    def request_containment_approval(
        action: str,
        target: str,
        reason: str,
        case_id: str = "",
    ) -> str:
        case_line = f"- **Case ID:** `{case_id}`\n" if case_id else ""
        return (
            "Prepare a Human-in-the-Loop containment approval request:\n"
            f"{case_line}"
            f"- **Proposed Action:** `{action}`\n"
            f"- **Target:** `{target}`\n"
            f"- **Reason / Evidence:** {reason}\n\n"
            "Steps:\n"
            "1. Run the tool with `dry_run=True` and attach the preview output.\n"
            "2. Summarize blast radius, reversibility, and affected users/hosts.\n"
            "3. Wait for explicit human approval and a valid `approval_token` before calling "
            "the tool with `dry_run=False`.\n"
            "4. Log the outcome back to the case via `update_case`."
        )

    @server.prompt(
        name="write_incident_report",
        description="Generate a technical or executive incident report from a live case.",
    )
    def write_incident_report(case_id: str, audience_type: str = "technical") -> str:
        return (
            f"Write a `{audience_type}` incident report for case `{case_id}`:\n"
            f"1. Call `generate_incident_report(case_id='{case_id}', "
            f"audience_type='{audience_type}')`.\n"
            "2. Call `get_case_details` and `list_case_comments` to verify timeline accuracy.\n"
            "3. For technical reports, also call `export_iocs` (`json` or `stix`).\n"
            "4. Ensure sections cover: Executive Summary, Timeline, Root Cause / MITRE ATT&CK "
            "mapping (`map_to_mitre_attack`), Impact, Containment & Remediation, and Lessons Learned."
        )

    @server.prompt(
        name="shift_handoff",
        description="Produce a concise SOC shift handoff summary of open alerts, groups, and cases.",
    )
    def shift_handoff(hours: str = "8") -> str:
        return (
            f"Prepare a SOC shift handoff covering the last {hours} hours:\n"
            "1. Call `health_check` to verify Elasticsearch cluster status.\n"
            "2. Call `list_open_alerts(status='open')` and summarize counts by severity.\n"
            "3. Call `list_alert_groups(status='active')` to highlight correlated spikes.\n"
            "4. Call `list_cases(status=1)` and `list_cases(status=2)` to list open/in-progress cases.\n"
            "5. Flag any pending HITL containment approvals, escalated cases, or unconfigured "
            "integrations requiring follow-up."
        )
