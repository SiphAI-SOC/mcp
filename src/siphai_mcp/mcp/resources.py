"""MCP reference resources for SOC analysts and autonomous agents."""

import json

from mcp.server import MCPServer


def register_resources(server: MCPServer) -> None:
    @server.resource(
        "siphai://reference/ecs-fields",
        name="ecs_fields",
        description="Common Elastic Common Schema (ECS) fields used in SiphAI SIEM queries.",
        mime_type="application/json",
    )
    def ecs_fields() -> str:
        return json.dumps(
            {
                "core": ["@timestamp", "event.action", "event.category", "event.outcome", "message"],
                "network": [
                    "source.ip",
                    "source.port",
                    "destination.ip",
                    "destination.port",
                    "destination.domain",
                    "network.protocol",
                    "url.full",
                    "dns.question.name",
                ],
                "identity": ["user.name", "user.email", "winlog.event_data.TargetUserName"],
                "endpoint": [
                    "host.name",
                    "host.ip",
                    "agent.id",
                    "process.name",
                    "process.pid",
                    "process.parent.pid",
                    "process.command_line",
                    "file.path",
                    "file.hash.sha256",
                    "file.hash.md5",
                ],
                "alerts": [
                    "kibana.alert.rule.id",
                    "kibana.alert.rule.name",
                    "kibana.alert.severity",
                    "kibana.alert.workflow_status",
                    "kibana.alert.workflow_tags",
                ],
            },
            indent=2,
        )

    @server.resource(
        "siphai://reference/status-enums",
        name="status_enums",
        description="Canonical status, severity, and disposition values across alerts and cases.",
        mime_type="application/json",
    )
    def status_enums() -> str:
        return json.dumps(
            {
                "alert_workflow_status": ["open", "acknowledged", "closed"],
                "alert_severity": ["low", "medium", "high", "critical"],
                "alert_disposition": ["tp", "fp", "benign"],
                "case_status": {"1": "open", "2": "in-progress", "3": "closed"},
                "case_severity": {"1": "low", "2": "medium", "3": "high", "4": "critical"},
                "tlp_levels": ["clear", "green", "amber", "amber+strict", "red"],
                "export_formats": ["json", "csv", "stix"],
            },
            indent=2,
        )

    @server.resource(
        "siphai://reference/triage-matrix",
        name="triage_matrix",
        description="Decision matrix mapping severity and confidence to recommended SOC actions.",
        mime_type="application/json",
    )
    def triage_matrix() -> str:
        return json.dumps(
            {
                "critical": {
                    "sla_ack_minutes": 15,
                    "actions": [
                        "Create case immediately",
                        "Escalate to Tier 3 / IR Lead via escalate_incident",
                        "Preview containment with dry_run=True and request HITL approval",
                    ],
                },
                "high": {
                    "sla_ack_minutes": 60,
                    "actions": [
                        "Create case and link related alerts",
                        "Enrich all IOCs and build entity timeline",
                        "Notify Slack/Telegram channel and prepare containment preview",
                    ],
                },
                "medium": {
                    "sla_ack_minutes": 240,
                    "actions": [
                        "Correlate with historical incidents and rule FP rate",
                        "Verify ambiguous user activity if needed",
                        "Close with rationale or escalate if corroborating signals exist",
                    ],
                },
                "low": {
                    "sla_ack_minutes": 1440,
                    "actions": [
                        "Check allowlist/watchlist and rule FP rate",
                        "Batch-triage recurring noise and propose suppression rules",
                    ],
                },
            },
            indent=2,
        )

    @server.resource(
        "siphai://reference/hitl-policy",
        name="hitl_policy",
        description="Human-in-the-loop safety policy governing destructive containment tools.",
        mime_type="application/json",
    )
    def hitl_policy() -> str:
        return json.dumps(
            {
                "default_dry_run": True,
                "approval_env_var": "MCP_APPROVAL_TOKEN",
                "audit_event": "mcp.containment.attempt",
                "rules": [
                    "All destructive tools default to dry_run=True and return a preview payload.",
                    "Execution with dry_run=False requires a non-empty approval_token matching MCP_APPROVAL_TOKEN when configured.",
                    "Every attempt is logged with tool, target, reason, author, and dry_run status.",
                    "Never auto-activate suppression rules; use propose_suppression_rule for human review.",
                ],
                "guarded_tools": [
                    "kill_process",
                    "quarantine_file",
                    "isolate_host",
                    "unisolate_host",
                    "revoke_user_sessions",
                    "disable_user_account",
                    "force_password_reset",
                    "reset_user_mfa",
                    "block_ip",
                    "block_domain_or_url",
                    "block_hash_globally",
                    "quarantine_email",
                    "block_email_sender",
                    "revoke_cloud_access_key",
                    "revoke_oauth_app_token",
                ],
            },
            indent=2,
        )
