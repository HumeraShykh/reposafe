"""Shared data types for rules, findings, and scan results."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable


SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITY_ORDER)}


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    title: str
    explanation: str
    fix: str
    skills_only: bool = False


@dataclass(frozen=True)
class Finding:
    rule_id: str
    path: str
    line: int
    snippet: str
    detail: str = ""

    @property
    def location(self) -> str:
        if self.line > 0:
            return f"{self.path}:{self.line}"
        return self.path


@dataclass
class ScanFile:
    abs_path: Path
    rel_path: str
    size: int
    is_binary: bool
    skipped_reason: str = ""
    text: str = ""
    raw_prefix: bytes = b""


@dataclass
class Inventory:
    root: Path
    files: list[ScanFile] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)

    def text_files(self) -> Iterable[ScanFile]:
        for item in self.files:
            if not item.is_binary and item.text:
                yield item

    def by_name(self, name: str) -> list[ScanFile]:
        lowered = name.lower()
        return [item for item in self.files if Path(item.rel_path).name.lower() == lowered]

    def matching(self, predicate) -> list[ScanFile]:
        return [item for item in self.files if predicate(item)]


@dataclass
class ScanResult:
    target: str
    verdict: str
    findings: list[Finding]
    rules: dict[str, Rule]
    files_scanned: int
    files_skipped: int
    skills_mode: bool
    top_reasons: list[str] = field(default_factory=list)

    def findings_for(self, rule_id: str) -> list[Finding]:
        return [item for item in self.findings if item.rule_id == rule_id]
