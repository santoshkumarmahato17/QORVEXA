"""Claim classification that requires explicit project evidence."""

from __future__ import annotations

from pathlib import Path

from codeguard.core.models import ClaimAssessment, Classification, Evidence


def assess_claim(claim: str, *, supporting: tuple[Evidence, ...] = (),
                 contradicting: tuple[Evidence, ...] = ()) -> ClaimAssessment:
    """Classify a claim only from supplied evidence; conflicting evidence stays unverified."""
    if supporting and contradicting:
        return ClaimAssessment(claim, Classification.UNVERIFIED, supporting + contradicting,
                               "Evidence both supports and contradicts the claim.")
    if contradicting:
        return ClaimAssessment(claim, Classification.DISPROVEN, contradicting,
                               "The supplied project evidence contradicts the claim.")
    if supporting:
        return ClaimAssessment(claim, Classification.VERIFIED, supporting,
                               "The supplied project evidence supports the claim.")
    return ClaimAssessment(claim, Classification.UNVERIFIED, (),
                           "No project evidence was supplied; no inference was made.")


def validate_evidence(root: str | Path, evidence: Evidence) -> bool:
    """Require an in-root file and exact source-line match for project evidence."""
    if not evidence.path or evidence.line is None or evidence.line < 1:
        return False
    base = Path(root).resolve()
    target = (base / evidence.path).resolve()
    try:
        target.relative_to(base)
        lines = target.read_text(encoding="utf-8").splitlines()
    except (ValueError, OSError, UnicodeError):
        return False
    return evidence.line <= len(lines) and lines[evidence.line - 1].strip() == evidence.detail.strip()


def assess_project_claim(root: str | Path, claim: str, *,
                         supporting: tuple[Evidence, ...] = (),
                         contradicting: tuple[Evidence, ...] = ()) -> ClaimAssessment:
    """Assess only against evidence records that match actual in-project source lines."""
    verified_support = tuple(item for item in supporting if validate_evidence(root, item))
    verified_contradiction = tuple(item for item in contradicting if validate_evidence(root, item))
    assessment = assess_claim(claim, supporting=verified_support, contradicting=verified_contradiction)
    if not verified_support and not verified_contradiction and (supporting or contradicting):
        return ClaimAssessment(claim, Classification.UNVERIFIED, supporting + contradicting,
                               "Supplied evidence did not match an in-project source line.")
    return assessment
