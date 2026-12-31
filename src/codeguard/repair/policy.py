"""Explicit approval boundaries for proposed repairs."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class ChangeRisk(StrEnum):
    LOW = "low"
    HIGH = "high"


PROTECTED_AREAS = frozenset({"business_logic", "authentication", "authorization", "cryptography",
    "database_schema", "production_data", "public_api", "dependencies", "deployment",
    "concurrency", "observable_behavior"})


@dataclass(frozen=True)
class RepairPlan:
    summary: str
    paths: tuple[str, ...]
    areas: frozenset[str]
    reversible: bool
    semantics_preserving: bool

    @property
    def requires_approval(self) -> bool:
        return bool(self.areas & PROTECTED_AREAS) or not self.reversible or not self.semantics_preserving

    @property
    def eligible_for_automatic_application(self) -> bool:
        return not self.requires_approval


def inspect_repair_plan(plan: RepairPlan) -> dict[str, object]:
    """Describe approval requirements. This function never applies a repair."""
    protected = sorted(plan.areas & PROTECTED_AREAS)
    return {"summary": plan.summary, "paths": list(plan.paths), "protected_areas": protected,
            "reversible": plan.reversible, "semantics_preserving": plan.semantics_preserving,
            "requires_approval": plan.requires_approval,
            "eligible_for_automatic_application": plan.eligible_for_automatic_application}
