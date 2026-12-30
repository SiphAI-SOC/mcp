---
name: soc-detection-tuning
description: Workflow for analyzing noisy detection rules, testing candidate queries, and proposing suppression rules for human review.
---

# SOC Detection Tuning

## Workflow
1. **Measure Noise**: Call `get_rule_false_positive_rate(rule_id=..., days=30)` to quantify alert volume and closed/FP ratio.
2. **Inspect Rule**: Fetch the rule query and metadata with `get_siem_rule_definition`.
3. **Analyze Samples**: Call `search_past_incidents` and `aggregate_siem_logs` to identify recurring benign patterns (hosts, users, processes, IPs).
4. **Validate Candidate Query**: Dry-run refined KQL/Lucene logic with `test_detection_rule` to confirm reduced noise without blinding true positives.
5. **Propose Exception**: Submit the exception via `propose_suppression_rule` with `rule_id`, `condition`, `justification`, and `author`.

## Decision Criteria
- FP rate > 50% with consistent benign signature -> Propose scoped suppression rule (never wildcard the entire rule).
- Threat-relevant IOCs discovered during review -> Add to watchlist via `add_ioc_to_watchlist`.

## HITL Safety Rules
- Suppression rules are always stored as `status: "proposed"` for human detection-engineering review; never auto-activate exceptions.
