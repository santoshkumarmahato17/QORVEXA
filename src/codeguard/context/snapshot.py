"""Validation of optional user-maintained CodeGuard context snapshots."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def validate_snapshot(root: Path, snapshot_path: Path | None = None) -> dict[str, Any]:
    """Compare recorded hashes with current files; the map is advisory only."""
    path = snapshot_path or root / ".codeguard" / "context.json"
    if not path.is_file():
        return {"status": "absent", "path": path.as_posix(), "stale": []}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return {"status": "invalid", "path": path.as_posix(), "error": str(exc), "stale": []}
    if not isinstance(payload, dict) or payload.get("schema_version") != "1" or not isinstance(payload.get("files"), dict):
        return {"status": "invalid", "path": path.as_posix(), "error": "Unsupported snapshot structure", "stale": []}
    stale: list[str] = []
    for rel, expected in payload["files"].items():
        if not isinstance(rel, str) or not isinstance(expected, str):
            stale.append(str(rel))
            continue
        target = (root / rel).resolve()
        try:
            target.relative_to(root.resolve())
        except ValueError:
            stale.append(rel)
            continue
        try:
            digest = hashlib.sha256(target.read_bytes()).hexdigest() if target.is_file() else None
        except OSError:
            digest = None
        if digest != expected:
            stale.append(rel)
    return {"status": "valid", "path": path.as_posix(), "stale": sorted(stale), "checked": len(payload["files"])}
