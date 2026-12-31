"""Conservative detection of missing literal project file references."""

from __future__ import annotations

import re
from pathlib import Path

from codeguard.core.models import Classification, Finding, Severity

MARKDOWN_LINK = re.compile(r"(?<!!)\[[^\]]*\]\(([^)\s]+)(?:\s+[^)]*)?\)")
IGNORED_SCHEMES = ("http://", "https://", "mailto:", "#", "data:")


def missing_file_references(root: Path, files: list[str]) -> list[Finding]:
    """Report explicit relative links in Markdown/reStructuredText documents."""
    known = set(files)
    findings: list[Finding] = []
    for rel in files:
        if Path(rel).suffix.lower() not in {".md", ".mdx", ".rst"}:
            continue
        path = root / rel
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError):
            continue
        for number, line in enumerate(lines, 1):
            refs = [match.group(1) for match in MARKDOWN_LINK.finditer(line)]
            for ref in refs:
                if ref.startswith(IGNORED_SCHEMES) or "{" in ref or "}" in ref:
                    continue
                candidate = (path.parent / ref.split("#", 1)[0]).resolve()
                try:
                    normalized = candidate.relative_to(root.resolve()).as_posix()
                except ValueError:
                    normalized = ""
                if normalized and normalized not in known and not candidate.exists():
                    findings.append(Finding(
                        id=f"CG-HAL-{len(findings)+1:03d}", category="AI hallucination / file reference",
                        severity=Severity.MEDIUM, confidence="Medium",
                        title=f"Literal file reference does not resolve: {ref}", path=rel, line=number,
                        evidence=f"The literal relative reference `{ref}` appears here, but no file at the resolved project path was inventoried.",
                        why_it_matters="A stale or invented file reference can mislead an agent or a project contributor.",
                        recommendation="Verify the intended target, then correct the link or add the missing file if required.",
                        classification=Classification.DISPROVEN))
    return findings
