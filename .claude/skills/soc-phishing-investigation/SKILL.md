---
name: soc-phishing-investigation
description: Workflow for investigating suspected phishing emails, sender spoofing, malicious links, and credential lures.
---

# SOC Phishing Investigation

## Workflow
1. **Sender Intelligence**: Call `enrich_email_sender(include_whois=True)` and `lookup_whois` for the sender domain. Check `check_credential_leaks` if internal addresses are targeted.
2. **Message & Campaign Scope**: Call `search_emails`, `get_email_headers`, `extract_email_artifacts`, and `find_similar_emails`. If the email gateway returns `integration_not_configured`, document the limitation and rely on SIEM/proxy logs.
3. **Artifact Analysis**: Enrich extracted URLs, domains, and hashes via `enrich_url`, `enrich_domain`, `enrich_file_hash`, `get_ssl_certificate_info`, and `get_passive_dns`. Use `submit_url_to_sandbox` / `get_sandbox_report` when dynamic analysis is needed.
4. **Exposure Check**: Pivot into `search_dns_logs`, `search_proxy_web_logs`, and `search_authentication_logs` to identify clicks, downloads, or post-phish logins.
5. **Case & Containment Prep**: Create a case (`create_case`) and add IOCs (`add_case_observable`). Preview `quarantine_email`, `block_email_sender`, `block_domain_or_url`, and `revoke_user_sessions` with `dry_run=True`.

## Decision Criteria
- Confirmed malicious link + click/login observed -> Escalate as credential compromise (`soc-identity-compromise`).
- Unclicked spoofed lure -> Record IOCs on watchlist (`add_ioc_to_watchlist`) and prepare sender/domain block preview.

## HITL Safety Rules
- Always keep `dry_run=True` when preparing `quarantine_email`, `block_email_sender`, `block_domain_or_url`, or IAM actions until a human approves with `approval_token`.
