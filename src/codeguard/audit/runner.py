"""Read-only audit orchestration."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from codeguard.audit.checks import (
    configuration_findings,
    dependency_findings,
    python_import_findings,
    python_performance_findings,
    python_quality_findings,
    python_security_findings,
    python_undefined_function_findings,
    python_unused_function_findings,
)
from codeguard.context.inventory import inventory_project
from codeguard.context.snapshot import validate_snapshot
from codeguard.core.models import (
    AuditReport,
    Classification,
    Evidence,
    Finding,
    Severity,
)
from codeguard.hallucination.claims import assess_project_claim as _assess_project_claim
from codeguard.hallucination.references import missing_file_references

LIMITATIONS = [
    "Static analysis is heuristic and cannot prove security, correctness, or absence of defects.",
    "Cross-language symbol and dependency analysis is not implemented; Python symbols/imports are inventoried only.",
    "Framework and package-manager detection uses filenames and local manifest text, not complete dependency resolution.",
    "Unused-function checks only flag unreferenced private top-level Python functions; reflection, plugins, and external callers may still use them.",
    "Import validation only resolves project-local Python modules. It does not verify third-party package availability or every dynamic import pattern.",
    "Undefined-call checks are file-local and heuristic; dynamic globals, plugins, and cross-module runtime binding are not resolved.",
    "Configuration validation currently covers pyproject.toml project.scripts targets only.",
    "Performance findings are theoretical unless explicitly measured; CodeGuard does not run benchmarks.",
    "Dependency advisories require an external vulnerability database and are not checked by this offline core.",
]


def run_audit(root: str | Path) -> AuditReport:
    inventory = inventory_project(root)
    findings: list[Finding] = []
    findings.extend(missing_file_references(inventory.root, inventory.files))
    findings.extend(python_import_findings(inventory.root, inventory.files))
    findings.extend(python_undefined_function_findings(inventory.root, inventory.files))
    findings.extend(python_security_findings(inventory.root, inventory.files))
    findings.extend(python_quality_findings(inventory.root, inventory.files))
    findings.extend(python_unused_function_findings(inventory.root, inventory.files))
    findings.extend(python_performance_findings(inventory.root, inventory.files))
    findings.extend(dependency_findings(inventory.root, inventory.files))
    findings.extend(configuration_findings(inventory.root, inventory.files))
    snapshot = validate_snapshot(inventory.root)
    if snapshot["status"] == "invalid":
        findings.append(Finding("CG-CTX-001", "Context integrity", Severity.MEDIUM, "High",
            "Project context snapshot is invalid", snapshot["path"], None, snapshot.get("error", "Unsupported structure."),
            "A malformed context map cannot provide reliable navigation hints.",
            "Regenerate or remove the advisory snapshot after verifying current source directly.",
            classification=Classification.DISPROVEN))
    elif snapshot["status"] == "valid" and snapshot["stale"]:
        findings.append(Finding("CG-CTX-001", "Context integrity", Severity.LOW, "High",
            "Project context snapshot contains stale file hashes", snapshot["path"], None,
            "Changed or missing paths: " + ", ".join(snapshot["stale"]),
            "An outdated context map can send an agent to changed or missing interfaces.",
            "Refresh the advisory snapshot and inspect current source before relying on it.",
            classification=Classification.VERIFIED))
    checks = [
        {"name": "Read-only inventory and static checks", "status": "COMPLETED", "detail": "Source was read locally; the audit does not write to the target project."},
        {"name": "Tests, type checks, lint, build, dependency audit, benchmarks", "status": "NOT RUN", "detail": "The audit CLI does not execute project commands."},
    ]
    return AuditReport("1", str(inventory.root), datetime.now(UTC).isoformat(), inventory,
        findings, checks=checks, limitations=LIMITATIONS.copy())


def assess_project_claim(root: str | Path, claim: str, *, supporting: tuple[Evidence, ...] = (),
                         contradicting: tuple[Evidence, ...] = ()):
    """Public audit-facing wrapper validating evidence against the current project."""
    return _assess_project_claim(root, claim, supporting=supporting, contradicting=contradicting)
