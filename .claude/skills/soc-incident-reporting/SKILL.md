---
name: soc-incident-reporting
description: Workflow for generating technical and executive incident reports and exporting IOCs in JSON, CSV, or STIX 2.1 format.
---

# SOC Incident Reporting

## Workflow
1. **Gather Context**: Call `get_case_details` and `list_case_comments` to verify timeline, linked alerts, and analyst notes.
2. **Generate Report**: Call `generate_incident_report(case_id=..., audience_type="technical")` (or `"executive"` for leadership summaries).
3. **Export IOCs**: Call `export_iocs(case_id=..., format="json"|"csv"|"stix")` to extract deduplicated indicators.
4. **Enrich Narrative**: Map observed adversary behaviors to MITRE ATT&CK using `map_to_mitre_attack`, and note any referenced CVEs via `lookup_cve` / `check_cisa_kev`.
5. **Publish & Close**: Attach summary notes via `update_case`, optionally notify stakeholders via `notify_channel`.

## Decision Criteria
- **Executive audience**: Omit raw IOC lists; focus on business impact, timeline, containment status, and remediation.
- **Technical audience**: Include full IOC table, STIX bundle reference, detection rules, and ATT&CK mapping.

## HITL Safety Rules
- Redact secrets, tokens, and PII before sharing exported reports externally.
