"""Small, explainable static checks. Findings are leads, not proofs of safety."""

from __future__ import annotations

import ast
import builtins
import re
import sys
import tomllib
from pathlib import Path

from codeguard.core.models import Classification, Finding, Severity


def _finding(fid: str, category: str, severity: Severity, confidence: str, title: str,
             path: str, line: int, evidence: str, why: str, recommendation: str,
             classification: Classification = Classification.VERIFIED) -> Finding:
    return Finding(fid, category, severity, confidence, title, path, line, evidence, why,
                   recommendation, auto_fix="Requires approval", classification=classification)


def python_security_findings(root: Path, files: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for rel in files:
        if Path(rel).suffix != ".py":
            continue
        try:
            tree = ast.parse((root / rel).read_text(encoding="utf-8"), filename=rel)
        except (OSError, UnicodeError, SyntaxError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
                findings.append(_finding(f"CG-SEC-{len(findings)+1:03d}", "Security", Severity.HIGH, "Medium",
                    f"Dynamic code execution via {node.func.id}()", rel, node.lineno,
                    f"AST call to `{node.func.id}()` found at line {node.lineno}.",
                    "Untrusted input reaching dynamic code execution can execute attacker-controlled code.",
                    "Trace the data source and replace dynamic execution with a constrained parser or explicit dispatch."))
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "Popen"
                    and any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
                            for k in node.keywords)):
                findings.append(_finding(f"CG-SEC-{len(findings)+1:03d}", "Security", Severity.HIGH, "Medium",
                    "subprocess.Popen uses shell=True", rel, node.lineno, "The call explicitly passes shell=True.",
                    "Shell interpretation can create command injection when arguments contain untrusted data.",
                    "Prefer an argument list with shell=False and validate inputs; assess actual data flow."))
    return findings


def _python_module_index(files: list[str]) -> tuple[set[str], set[str], dict[str, str]]:
    """Index importable Python modules and packages represented by project files."""
    modules: set[str] = set()
    packages: set[str] = set()
    path_modules: dict[str, str] = {}
    source_layout = "src" in {Path(rel).parts[0] for rel in files if Path(rel).parts} and "src/__init__.py" not in files
    for rel in files:
        path = Path(rel)
        if path.suffix not in {".py", ".pyi"}:
            continue
        parts = list(path.with_suffix("").parts)
        if source_layout and parts[0] == "src":
            parts.pop(0)
        if parts[-1] == "__init__":
            parts.pop()
        if not parts:
            continue
        module = ".".join(parts)
        modules.add(module)
        path_modules[rel] = module
        packages.update(".".join(parts[:i]) for i in range(1, len(parts)))
        if path.name == "__init__.py":
            packages.add(module)
    return modules, packages, path_modules


def _module_exists(name: str, modules: set[str], packages: set[str]) -> bool:
    return name in modules or name in packages


def python_import_findings(root: Path, files: list[str]) -> list[Finding]:
    """Find unresolved imports only when their root is known to be project-local."""
    modules, packages, path_modules = _python_module_index(files)
    local_roots = {name.split(".", 1)[0] for name in modules | packages}
    findings: list[Finding] = []
    for rel, module_name in path_modules.items():
        try:
            tree = ast.parse((root / rel).read_text(encoding="utf-8"), filename=rel)
        except (OSError, UnicodeError, SyntaxError):
            continue
        current_parts = module_name.split(".")
        current_is_package = Path(rel).name in {"__init__.py", "__init__.pyi"}
        package_parts = current_parts if current_is_package else current_parts[:-1]
        for node in ast.walk(tree):
            imported: str | None = None
            if isinstance(node, ast.Import):
                for alias in node.names:
                    first = alias.name.split(".", 1)[0]
                    if first in local_roots and not _module_exists(alias.name, modules, packages):
                        imported = alias.name
                        line = node.lineno
                        break
                else:
                    continue
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    trim = node.level - 1
                    if trim >= len(package_parts):
                        base_parts: list[str] = []
                    else:
                        base_parts = package_parts[:len(package_parts) - trim]
                    target_parts = base_parts + (node.module.split(".") if node.module else [])
                    target = ".".join(target_parts)
                    if target and not _module_exists(target, modules, packages):
                        imported = target
                        line = node.lineno
                elif node.module:
                    first = node.module.split(".", 1)[0]
                    if first in local_roots and not _module_exists(node.module, modules, packages):
                        imported = node.module
                        line = node.lineno
            if imported:
                findings.append(_finding(f"CG-IMP-{len(findings)+1:03d}", "Correctness / import", Severity.MEDIUM, "Medium",
                    f"Import does not resolve to a project Python module: {imported}", rel, line,
                    f"The imported module `{imported}` is absent from the inventoried project modules and packages.",
                    "A project-local import typo can prevent the module from loading.",
                    "Check the module path and package layout. External imports are not validated by this check."))
    return findings


def python_undefined_function_findings(root: Path, files: list[str]) -> list[Finding]:
    """Flag unresolved bare-name calls after accounting for file-level bindings and builtins."""
    findings: list[Finding] = []
    builtins_names = set(dir(builtins))
    for rel in files:
        if Path(rel).suffix not in {".py", ".pyi"}:
            continue
        try:
            tree = ast.parse((root / rel).read_text(encoding="utf-8"), filename=rel)
        except (OSError, UnicodeError, SyntaxError):
            continue
        bound = set(builtins_names)
        wildcard_import = False
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                bound.add(node.name)
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    bound.update(arg.arg for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs))
                    if node.args.vararg:
                        bound.add(node.args.vararg.arg)
                    if node.args.kwarg:
                        bound.add(node.args.kwarg.arg)
            elif isinstance(node, ast.Import):
                bound.update(alias.asname or alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                wildcard_import |= any(alias.name == "*" for alias in node.names)
                bound.update(alias.asname or alias.name for alias in node.names if alias.name != "*")
            elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Param)):
                bound.add(node.id)
        if wildcard_import:
            continue
        seen: set[tuple[str, int]] = set()
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id not in bound and (node.func.id, node.lineno) not in seen):
                seen.add((node.func.id, node.lineno))
                findings.append(_finding(f"CG-UND-{len(findings)+1:03d}", "Correctness / unresolved call", Severity.MEDIUM, "Low",
                    f"Call target is not defined or imported in this Python file: {node.func.id}", rel, node.lineno,
                    f"Bare call `{node.func.id}(...)` has no matching function/class/import/binding in the file and is not a Python builtin.",
                    "An unresolved call can raise NameError when the path executes.",
                    "Check spelling and scope. Dynamic globals, plugin injection, and cross-module runtime binding can make this heuristic miss or misclassify calls."))
    return findings


def python_unused_function_findings(root: Path, files: list[str]) -> list[Finding]:
    """Report unreferenced private top-level functions as low-confidence review candidates."""
    parsed: list[tuple[str, ast.Module]] = []
    for rel in files:
        if Path(rel).suffix not in {".py", ".pyi"}:
            continue
        try:
            parsed.append((rel, ast.parse((root / rel).read_text(encoding="utf-8"), filename=rel)))
        except (OSError, UnicodeError, SyntaxError):
            continue
    references: set[str] = set()
    exported: set[str] = set()
    for _, tree in parsed:
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                references.add(node.id)
            elif isinstance(node, ast.Attribute):
                references.add(node.attr)
            elif isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == "__all__" for target in node.targets):
                exported.update(item.value for item in ast.walk(node.value) if isinstance(item, ast.Constant) and isinstance(item.value, str))
    findings: list[Finding] = []
    for rel, tree in parsed:
        for node in tree.body:
            if (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("_")
                    and not node.name.startswith("__") and not node.decorator_list
                    and node.name not in references and node.name not in exported):
                findings.append(_finding(f"CG-UNU-{len(findings)+1:03d}", "Code quality / possible unused function", Severity.LOW, "Low",
                    f"Private function has no inventoried references: {node.name}", rel, node.lineno,
                    f"No Python name or attribute reference to `{node.name}` was found in the inventoried Python files.",
                    "Unreferenced code adds maintenance cost, but plugins, reflection, or external callers may still use it.",
                    "Inspect dynamic registration and external callers before considering removal."))
    return findings


def configuration_findings(root: Path, files: list[str]) -> list[Finding]:
    """Validate Python console-script module/function targets in pyproject.toml."""
    config_path = "pyproject.toml"
    if config_path not in files:
        return []
    try:
        data = tomllib.loads((root / config_path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError):
        return []
    scripts = data.get("project", {}).get("scripts", {})
    if not isinstance(scripts, dict):
        return []
    modules, packages, path_modules = _python_module_index(files)
    parsed: dict[str, ast.Module] = {}
    for rel, module_name in path_modules.items():
        try:
            parsed[module_name] = ast.parse((root / rel).read_text(encoding="utf-8"), filename=rel)
        except (OSError, UnicodeError, SyntaxError):
            continue
    findings: list[Finding] = []
    lines = (root / config_path).read_text(encoding="utf-8").splitlines()
    for entry, target in scripts.items():
        if not isinstance(target, str) or ":" not in target:
            continue
        module_name, symbol = target.split(":", 1)
        tree = parsed.get(module_name)
        symbol_names: set[str] = set()
        if tree:
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    symbol_names.add(node.name)
                elif isinstance(node, ast.Import):
                    symbol_names.update(alias.asname or alias.name.split(".", 1)[0] for alias in node.names)
                elif isinstance(node, ast.ImportFrom):
                    symbol_names.update(alias.asname or alias.name for alias in node.names if alias.name != "*")
                elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    symbol_names.update(target.id for target in targets
                                        for target in ast.walk(target) if isinstance(target, ast.Name))
        symbol_root = symbol.split(".", 1)[0]
        if not _module_exists(module_name, modules, packages) or symbol_root not in symbol_names:
            line = next((i for i, text in enumerate(lines, 1) if entry in text and target in text), 1)
            findings.append(_finding(f"CG-CFG-{len(findings)+1:03d}", "Configuration", Severity.MEDIUM, "High",
                f"Console script target does not resolve: {entry} -> {target}", config_path, line,
                f"`{target}` names a Python module/function pair not found in the project inventory.",
                "The generated command may fail to import or resolve its configured entry point.",
                "Update the target to an existing project function or implement the advertised entry point."))
    return findings


def python_quality_findings(root: Path, files: list[str]) -> list[Finding]:
    """Report exact duplicate top-level Python function bodies as review candidates."""
    bodies: dict[str, tuple[str, int, str]] = {}
    findings: list[Finding] = []
    for rel in files:
        if Path(rel).suffix != ".py":
            continue
        try:
            tree = ast.parse((root / rel).read_text(encoding="utf-8"), filename=rel)
        except (OSError, UnicodeError, SyntaxError):
            continue
        for node in tree.body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or (len(node.body) == 1 and isinstance(node.body[0], ast.Pass)):
                continue
            normalized = ast.dump(ast.Module(body=node.body, type_ignores=[]), include_attributes=False)
            if normalized in bodies:
                prev_path, prev_line, prev_name = bodies[normalized]
                findings.append(_finding(f"CG-QLT-{len(findings)+1:03d}", "Code quality", Severity.LOW, "Medium",
                    f"Exact duplicate function body: {node.name}", rel, node.lineno,
                    f"Function `{node.name}` at {rel}:{node.lineno} has an AST-identical body to `{prev_name}` at {prev_path}:{prev_line}.",
                    "Repeated implementations can drift as bug fixes are made.",
                    "Compare intended semantics and callers before extracting shared behavior; duplication may be deliberate."))
            else:
                bodies[normalized] = (rel, node.lineno, node.name)
    return findings


def python_performance_findings(root: Path, files: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for rel in files:
        if Path(rel).suffix != ".py":
            continue
        try:
            tree = ast.parse((root / rel).read_text(encoding="utf-8"), filename=rel)
        except (OSError, UnicodeError, SyntaxError):
            continue
        for node in ast.walk(tree):
            if (isinstance(node, (ast.For, ast.AsyncFor)) and isinstance(node.iter, ast.Call)
                    and isinstance(node.iter.func, ast.Name) and node.iter.func.id == "range"
                    and any(child is not node and isinstance(child, ast.For) for child in ast.walk(node))):
                findings.append(_finding(f"CG-PER-{len(findings)+1:03d}", "Performance", Severity.INFORMATIONAL, "Low",
                    "Nested range loop has potentially multiplicative cost", rel, node.lineno,
                    "A range-based loop contains another for-loop.",
                    "Nested loops can have O(n×m) runtime, though small or bounded inputs may make this harmless.",
                    "Inspect input bounds and measure representative workloads before optimizing."))
    return findings


def dependency_findings(root: Path, files: list[str]) -> list[Finding]:
    """Flag placeholder-looking pins and third-party imports not declared in Python manifests."""
    findings: list[Finding] = []
    for rel in files:
        if Path(rel).name not in {"requirements.txt", "pyproject.toml", "package.json"}:
            continue
        try:
            lines = (root / rel).read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError):
            continue
        for number, line in enumerate(lines, 1):
            if re.search(r"(?:==|=\s*\"|:\s*\")\s*(?:0\.0\.0|999\.999(?:\.\d+)?)\b", line):
                findings.append(_finding(f"CG-DEP-{len(findings)+1:03d}", "Dependency", Severity.MEDIUM, "Low",
                    "Dependency version resembles a placeholder", rel, number,
                    f"Literal version on line {number} matches a narrow placeholder pattern: {line.strip()}",
                    "A placeholder may fail resolution or conceal that supported versions were never checked.",
                    "Verify the version against the package registry or lockfile; this heuristic does not establish availability."))
    declared: set[str] = set()
    pyproject = root / "pyproject.toml"
    if "pyproject.toml" in files:
        try:
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            project = data.get("project", {})
            declarations = list(project.get("dependencies", []))
            for group in project.get("optional-dependencies", {}).values():
                declarations.extend(group if isinstance(group, list) else [])
            for spec in declarations:
                if isinstance(spec, str):
                    match = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", spec)
                    if match:
                        declared.add(re.sub(r"[-_.]+", "-", match.group(1)).lower())
        except (OSError, UnicodeError, tomllib.TOMLDecodeError):
            pass
    for rel in files:
        if Path(rel).name != "requirements.txt":
            continue
        try:
            lines = (root / rel).read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError):
            continue
        for line in lines:
            match = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(?:[<>=!~; ]|$)", line)
            if match and not line.lstrip().startswith(("#", "-", "http://", "https://", "git+")):
                declared.add(re.sub(r"[-_.]+", "-", match.group(1)).lower())
    modules, packages, _ = _python_module_index(files)
    local_roots = {name.split(".", 1)[0] for name in modules | packages}
    stdlib = set(getattr(sys, "stdlib_module_names", ()))
    known_aliases = {"PIL": "pillow", "yaml": "pyyaml", "sklearn": "scikit-learn",
                     "cv2": "opencv-python", "bs4": "beautifulsoup4"}
    seen: set[tuple[str, str]] = set()
    for rel in files:
        if Path(rel).suffix not in {".py", ".pyi"}:
            continue
        try:
            tree = ast.parse((root / rel).read_text(encoding="utf-8"), filename=rel)
        except (OSError, UnicodeError, SyntaxError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports = [(alias.name.split(".", 1)[0], node.lineno) for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                imports = [(node.module.split(".", 1)[0], node.lineno)]
            else:
                continue
            for module, line in imports:
                normalized = known_aliases.get(module, re.sub(r"[-_.]+", "-", module).lower())
                key = (rel, module)
                if (key in seen or module in stdlib or module in local_roots or module.startswith("_")
                        or normalized in declared):
                    continue
                seen.add(key)
                findings.append(_finding(f"CG-DEP-{len(findings)+1:03d}", "Dependency / possible undeclared import", Severity.LOW, "Low",
                    f"Third-party-looking import is not declared in inventoried Python manifests: {module}", rel, line,
                    f"`{module}` is not a known Python standard-library or project-local module and no matching dependency declaration was found.",
                    "A clean environment may fail to import an undeclared runtime dependency; this may also be an optional or environment-provided dependency.",
                    "Check package-to-import naming and declare the dependency in the appropriate runtime or development manifest if required.",
                    classification=Classification.UNVERIFIED))
    return findings
