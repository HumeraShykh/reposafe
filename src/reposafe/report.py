"""Render scan results as text, Markdown, HTML, or JSON."""

from __future__ import annotations

import html
import json
from collections import defaultdict

from reposafe import __version__
from reposafe.models import SEVERITY_ORDER, ScanResult


def _grouped(result: ScanResult) -> dict[str, list]:
    groups: dict[str, list] = {level: [] for level in SEVERITY_ORDER}
    for finding in result.findings:
        rule = result.rules[finding.rule_id]
        groups[rule.severity].append(finding)
    return groups


def render_text(result: ScanResult) -> str:
    lines = [
        f"RepoSafe {__version__}",
        f"Target: {result.target}",
        f"Files scanned: {result.files_scanned}  skipped: {result.files_skipped}",
        f"Skills mode: {'on' if result.skills_mode else 'off'}",
        "",
        f"VERDICT: {result.verdict}",
        "",
    ]
    if result.top_reasons:
        lines.append("Top reasons:")
        for index, reason in enumerate(result.top_reasons, start=1):
            lines.append(f"  {index}. {reason}")
        lines.append("")
    elif result.verdict == "SAFE":
        lines.append("No high or critical issues were found by these static checks.")
        lines.append("")

    groups = _grouped(result)
    for severity in SEVERITY_ORDER:
        items = groups[severity]
        if not items:
            continue
        lines.append(severity.upper())
        for finding in items:
            rule = result.rules[finding.rule_id]
            lines.append(f"  [{finding.rule_id}] {rule.title}")
            lines.append(f"    {finding.location}")
            if finding.snippet:
                lines.append(f"    {finding.snippet}")
            lines.append(f"    Why: {rule.explanation}")
            lines.append(f"    Fix: {rule.fix}")
            lines.append("")
    lines.append("RepoSafe is a static heuristic checker, not antivirus. False positives are possible.")
    lines.append("It never executes, imports, builds, or installs code from the target.")
    return "\n".join(lines) + "\n"


def render_markdown(result: ScanResult) -> str:
    lines = [
        f"# RepoSafe report",
        "",
        f"**Verdict:** {result.verdict}",
        "",
        f"- Target: `{result.target}`",
        f"- Files scanned: {result.files_scanned}",
        f"- Skills mode: {'on' if result.skills_mode else 'off'}",
        "",
    ]
    if result.top_reasons:
        lines.append("## Top reasons")
        lines.append("")
        for reason in result.top_reasons:
            lines.append(f"- {reason}")
        lines.append("")
    groups = _grouped(result)
    for severity in SEVERITY_ORDER:
        items = groups[severity]
        if not items:
            continue
        lines.append(f"## {severity.capitalize()}")
        lines.append("")
        for finding in items:
            rule = result.rules[finding.rule_id]
            lines.append(f"### {finding.rule_id}: {rule.title}")
            lines.append("")
            lines.append(f"- Location: `{finding.location}`")
            if finding.snippet:
                lines.append(f"- Evidence: `{finding.snippet}`")
            lines.append(f"- Why: {rule.explanation}")
            lines.append(f"- Fix: {rule.fix}")
            lines.append("")
    lines.append("RepoSafe is a static heuristic checker, not antivirus. False positives are possible.")
    lines.append("")
    return "\n".join(lines)


def render_html(result: ScanResult) -> str:
    verdict_class = {
        "SAFE": "safe",
        "REVIEW": "review",
        "DO NOT RUN": "block",
    }.get(result.verdict, "review")
    reasons = "".join(f"<li>{html.escape(reason)}</li>" for reason in result.top_reasons)
    if not reasons:
        reasons = "<li>No high or critical issues were found by these static checks.</li>"

    sections = []
    groups = _grouped(result)
    for severity in SEVERITY_ORDER:
        items = groups[severity]
        if not items:
            continue
        cards = []
        for finding in items:
            rule = result.rules[finding.rule_id]
            cards.append(
                "<article class='finding'>"
                f"<h3>{html.escape(finding.rule_id)}: {html.escape(rule.title)}</h3>"
                f"<p class='loc'>{html.escape(finding.location)}</p>"
                f"<pre>{html.escape(finding.snippet)}</pre>"
                f"<p><strong>Why:</strong> {html.escape(rule.explanation)}</p>"
                f"<p><strong>Fix:</strong> {html.escape(rule.fix)}</p>"
                "</article>"
            )
        sections.append(
            f"<section><h2>{html.escape(severity.capitalize())}</h2>{''.join(cards)}</section>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>RepoSafe report: {html.escape(result.verdict)}</title>
  <style>
    :root {{
      --bg: #f6f4ef;
      --card: #fff;
      --ink: #1d1b16;
      --muted: #5c574c;
      --line: #ddd6c8;
      --safe: #1f7a4d;
      --review: #9a6700;
      --block: #b42318;
    }}
    body {{
      margin: 0;
      font-family: "Segoe UI", Helvetica, Arial, sans-serif;
      background: var(--bg);
      color: var(--ink);
      line-height: 1.5;
    }}
    main {{
      max-width: 860px;
      margin: 0 auto;
      padding: 32px 20px 64px;
    }}
    h1 {{ margin: 0 0 8px; font-size: 1.6rem; }}
    .meta {{ color: var(--muted); margin-bottom: 20px; }}
    .verdict {{
      display: inline-block;
      padding: 8px 14px;
      border-radius: 999px;
      color: #fff;
      font-weight: 700;
      letter-spacing: 0.02em;
    }}
    .verdict.safe {{ background: var(--safe); }}
    .verdict.review {{ background: var(--review); }}
    .verdict.block {{ background: var(--block); }}
    section, .panel {{
      background: var(--card);
      border: 1px solid var(--line);
      border-radius: 12px;
      padding: 16px 18px;
      margin: 16px 0;
    }}
    .finding {{
      border-top: 1px solid var(--line);
      padding-top: 12px;
      margin-top: 12px;
    }}
    .finding:first-of-type {{ border-top: 0; padding-top: 0; margin-top: 0; }}
    .loc {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; color: var(--muted); }}
    pre {{
      background: #f3efe6;
      padding: 10px 12px;
      overflow-x: auto;
      border-radius: 8px;
      white-space: pre-wrap;
    }}
    footer {{ color: var(--muted); font-size: 0.92rem; margin-top: 24px; }}
  </style>
</head>
<body>
  <main>
    <h1>RepoSafe report</h1>
    <p class="meta">Target: {html.escape(result.target)} · Files scanned: {result.files_scanned} · Skills mode: {"on" if result.skills_mode else "off"}</p>
    <p><span class="verdict {verdict_class}">{html.escape(result.verdict)}</span></p>
    <div class="panel">
      <h2>Top reasons</h2>
      <ol>{reasons}</ol>
    </div>
    {''.join(sections)}
    <footer>
      RepoSafe {html.escape(__version__)} is a static heuristic checker, not antivirus.
      False positives are possible. It never executes, imports, builds, or installs code from the target.
    </footer>
  </main>
</body>
</html>
"""


def render_json(result: ScanResult) -> str:
    payload = {
        "tool": "reposafe",
        "version": __version__,
        "target": result.target,
        "verdict": result.verdict,
        "skills_mode": result.skills_mode,
        "files_scanned": result.files_scanned,
        "files_skipped": result.files_skipped,
        "top_reasons": result.top_reasons,
        "findings": [
            {
                "rule_id": finding.rule_id,
                "severity": result.rules[finding.rule_id].severity,
                "title": result.rules[finding.rule_id].title,
                "path": finding.path,
                "line": finding.line,
                "location": finding.location,
                "snippet": finding.snippet,
                "detail": finding.detail,
                "explanation": result.rules[finding.rule_id].explanation,
                "fix": result.rules[finding.rule_id].fix,
            }
            for finding in result.findings
        ],
    }
    return json.dumps(payload, indent=2) + "\n"


RENDERERS = {
    "text": render_text,
    "md": render_markdown,
    "html": render_html,
    "json": render_json,
}
