"""Run the read-only scan over a local path."""

from __future__ import annotations

from pathlib import Path

from reposafe.catalog import RULES
from reposafe.checks import CHECKS
from reposafe.inventory import collect
from reposafe.models import Finding, ScanResult
from reposafe.verdict import compute_verdict, top_reasons


def scan_path(target: Path, skills: bool = False, display_target: str | None = None) -> ScanResult:
    inventory = collect(target)
    findings: list[Finding] = []
    for rule_id, check in CHECKS.items():
        rule = RULES[rule_id]
        if rule.skills_only and not skills:
            continue
        findings.extend(check(inventory))

    unique: list[Finding] = []
    seen: set[tuple[str, str, int]] = set()
    for item in findings:
        key = (item.rule_id, item.path, item.line)
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    findings = unique

    findings.sort(
        key=lambda item: (
            item.rule_id,
            item.path,
            item.line,
        )
    )
    verdict = compute_verdict(findings, RULES)
    skipped = len(inventory.skipped)
    return ScanResult(
        target=display_target or str(target),
        verdict=verdict,
        findings=findings,
        rules=RULES,
        files_scanned=len(inventory.files),
        files_skipped=skipped,
        skills_mode=skills,
        top_reasons=top_reasons(findings, RULES),
    )
