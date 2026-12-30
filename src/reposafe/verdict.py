"""Turn findings into SAFE / REVIEW / DO NOT RUN."""

from __future__ import annotations

from reposafe.models import SEVERITY_RANK, Finding, Rule


def compute_verdict(findings: list[Finding], rules: dict[str, Rule]) -> str:
    severities = [rules[item.rule_id].severity for item in findings if item.rule_id in rules]
    if any(level == "critical" for level in severities):
        return "DO NOT RUN"
    high_count = sum(1 for level in severities if level == "high")
    medium_count = sum(1 for level in severities if level == "medium")
    if high_count or medium_count >= 3:
        return "REVIEW"
    return "SAFE"


def top_reasons(findings: list[Finding], rules: dict[str, Rule], limit: int = 3) -> list[str]:
    ranked = sorted(
        findings,
        key=lambda item: (
            SEVERITY_RANK.get(rules[item.rule_id].severity, 99),
            item.rule_id,
            item.path,
            item.line,
        ),
    )
    reasons: list[str] = []
    seen: set[str] = set()
    for item in ranked:
        if item.rule_id in seen:
            continue
        seen.add(item.rule_id)
        rule = rules[item.rule_id]
        reasons.append(f"{rule.title} ({item.location})")
        if len(reasons) >= limit:
            break
    return reasons
