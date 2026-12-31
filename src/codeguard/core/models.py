"""Stable data structures used by inventory, analysis, and reporting."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any


class Classification(StrEnum):
    VERIFIED = "VERIFIED"
    DISPROVEN = "DISPROVEN"
    UNVERIFIED = "UNVERIFIED"


class Severity(StrEnum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"


@dataclass(frozen=True)
class Evidence:
    path: str | None
    line: int | None
    detail: str


@dataclass(frozen=True)
class ClaimAssessment:
    claim: str
    classification: Classification
    evidence: tuple[Evidence, ...] = ()
    rationale: str = ""


@dataclass(frozen=True)
class Finding:
    id: str
    category: str
    severity: Severity
    confidence: str
    title: str
    path: str | None
    line: int | None
    evidence: str
    why_it_matters: str
    recommendation: str
    auto_fix: str = "Requires approval"
    classification: Classification = Classification.VERIFIED


@dataclass
class ProjectInventory:
    root: Path
    files: list[str] = field(default_factory=list)
    languages: dict[str, int] = field(default_factory=dict)
    frameworks: list[str] = field(default_factory=list)
    package_managers: list[str] = field(default_factory=list)
    entry_points: list[str] = field(default_factory=list)
    python_symbols: list[dict[str, Any]] = field(default_factory=list)
    python_imports: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["root"] = str(self.root)
        return result


@dataclass
class AuditReport:
    schema_version: str
    project_root: str
    generated_at: str
    inventory: ProjectInventory
    findings: list[Finding]
    claims: list[ClaimAssessment] = field(default_factory=list)
    checks: list[dict[str, str]] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "project_root": self.project_root,
            "generated_at": self.generated_at,
            "inventory": self.inventory.to_dict(),
            "findings": [{**asdict(item), "severity": item.severity.value,
                          "classification": item.classification.value} for item in self.findings],
            "claims": [{"claim": item.claim, "classification": item.classification.value,
                        "evidence": [asdict(e) for e in item.evidence], "rationale": item.rationale}
                       for item in self.claims],
            "checks": self.checks,
            "limitations": self.limitations,
        }
