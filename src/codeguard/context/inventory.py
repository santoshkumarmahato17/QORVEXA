"""Read-only project inventory with conservative Python AST extraction."""

from __future__ import annotations

import ast
import os
from collections import Counter
from pathlib import Path

from codeguard.core.models import ProjectInventory

IGNORE_DIRS = {".git", ".hg", ".svn", ".venv", "venv", "env", "node_modules",
               "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache", "dist", "build"}
EXTENSIONS = {".py": "Python", ".pyi": "Python", ".js": "JavaScript", ".jsx": "JavaScript",
              ".ts": "TypeScript", ".tsx": "TypeScript", ".java": "Java", ".go": "Go",
              ".rs": "Rust", ".rb": "Ruby", ".php": "PHP", ".cs": "C#", ".cpp": "C++",
              ".c": "C", ".h": "C/C++", ".kt": "Kotlin", ".swift": "Swift", ".sh": "Shell"}
MANAGERS = {"pyproject.toml": "Python (pyproject)", "requirements.txt": "pip", "Pipfile": "Pipenv",
            "poetry.lock": "Poetry", "uv.lock": "uv", "package.json": "npm-compatible",
            "pnpm-lock.yaml": "pnpm", "yarn.lock": "Yarn", "bun.lockb": "Bun",
            "Cargo.toml": "Cargo", "go.mod": "Go modules", "Gemfile": "Bundler",
            "pom.xml": "Maven", "build.gradle": "Gradle", "composer.json": "Composer"}
ENTRY_NAMES = {"main.py", "app.py", "manage.py", "wsgi.py", "asgi.py", "__main__.py",
               "main.ts", "main.js", "index.ts", "index.js", "server.py"}


def _python_details(path: Path, rel: str, result: ProjectInventory) -> None:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
    except (OSError, UnicodeError, SyntaxError) as exc:
        result.errors.append(f"{rel}: Python parse/read failed: {exc}")
        return
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            result.python_symbols.append({"path": rel, "name": node.name, "kind": type(node).__name__, "line": node.lineno})
        elif isinstance(node, ast.Import):
            for alias in node.names:
                result.python_imports.append({"path": rel, "module": alias.name,
                    "name": alias.asname or alias.name.split(".")[0], "line": node.lineno})
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                result.python_imports.append({"path": rel, "module": node.module or "",
                    "name": alias.asname or alias.name, "line": node.lineno})


def inventory_project(root: str | Path) -> ProjectInventory:
    """Inventory files beneath root without writing to the project."""
    resolved = Path(root).expanduser().resolve()
    if not resolved.is_dir():
        raise NotADirectoryError(f"Project root is not a directory: {resolved}")
    result = ProjectInventory(root=resolved)
    language_counts: Counter[str] = Counter()
    names: set[str] = set()
    for directory, dirs, files in os.walk(resolved, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in IGNORE_DIRS and not (Path(directory) / d).is_symlink())
        for filename in sorted(files):
            path = Path(directory) / filename
            if path.is_symlink():
                continue
            rel = path.relative_to(resolved).as_posix()
            result.files.append(rel)
            names.add(filename)
            if language := EXTENSIONS.get(path.suffix.lower()):
                language_counts[language] += 1
            if path.suffix.lower() in {".py", ".pyi"}:
                _python_details(path, rel, result)
            if filename in ENTRY_NAMES:
                result.entry_points.append(rel)
    result.files.sort()
    result.languages = dict(sorted(language_counts.items()))
    result.package_managers = sorted({manager for name, manager in MANAGERS.items() if name in names})
    manifest = resolved / "pyproject.toml"
    package = resolved / "package.json"
    try:
        if manifest.is_file():
            data = manifest.read_text(encoding="utf-8").lower()
            result.frameworks.extend(name for token, name in (("django", "Django"), ("flask", "Flask"),
                ("fastapi", "FastAPI")) if token in data)
        if package.is_file():
            data = package.read_text(encoding="utf-8").lower()
            result.frameworks.extend(name for token, name in (("react", "React"), ("next", "Next.js"),
                ("vue", "Vue"), ("@angular", "Angular")) if token in data)
    except (OSError, UnicodeError) as exc:
        result.errors.append(f"Framework marker read failed: {exc}")
    result.frameworks = sorted(set(result.frameworks))
    return result
