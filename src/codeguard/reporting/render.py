"""Deterministic JSON and Markdown rendering."""

from __future__ import annotations

import json

from codeguard.core.models import AuditReport


def render_json(report: AuditReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False, sort_keys=True)


def render_markdown(report: AuditReport) -> str:
    lines = ["# CodeGuard AI Audit Report", "", f"- Project: `{report.project_root}`",
        f"- Generated: {report.generated_at}", f"- Files inventoried: {len(report.inventory.files)}",
        f"- Findings: {len(report.findings)}", "", "## Project overview", "",
        f"- Languages: {', '.join(f'{k} ({v} files)' for k, v in report.inventory.languages.items()) or 'Not detected'}",
        f"- Frameworks: {', '.join(report.inventory.frameworks) or 'Not detected'}",
        f"- Package managers: {', '.join(report.inventory.package_managers) or 'Not detected'}",
        f"- Entry points: {', '.join(f'`{x}`' for x in report.inventory.entry_points) or 'Not detected'}", "", "## Findings", ""]
    if not report.findings:
        lines.append("No findings were emitted by the implemented checks. This is not proof of safety or correctness.")
    for item in report.findings:
        location = f"`{item.path}:{item.line}`" if item.path and item.line else (f"`{item.path}`" if item.path else "Project-wide")
        lines += [f"### {item.id} — {item.title}", "", f"- Severity: {item.severity.value}",
            f"- Confidence: {item.confidence}", f"- Classification: {item.classification.value}",
            f"- Location: {location}", f"- Evidence: {item.evidence}", f"- Why it matters: {item.why_it_matters}",
            f"- Recommendation: {item.recommendation}", f"- Automatic fix: {item.auto_fix}", ""]
    lines.extend(["## Verification", ""])
    lines.extend(f"- {check['name']}: {check['status']} — {check['detail']}" for check in report.checks)
    lines.extend(["", "## Limitations", ""])
    lines.extend(f"- {limitation}" for limitation in report.limitations)
    return "\n".join(lines) + "\n"
