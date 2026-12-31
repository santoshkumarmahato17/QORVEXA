---
name: codeguard-ai
description: Audit software projects for correctness, security, performance, architecture, code quality, stale context, and AI-generated hallucinations using local evidence. Use when reviewing or auditing a codebase, validating claims about files or APIs, or preparing a cautious repair plan.
license: MIT
metadata:
  version: "0.1.0"
  project: CodeGuard AI
---

# CodeGuard AI

Perform an evidence-led, read-only project audit. Treat inventory and context maps as navigation aids, never as ground truth.

## Workflow

1. Read repository instructions (`AGENTS.md`, `CONTRIBUTING.md`, package manifests, and relevant docs). Identify the project root and existing user changes.
2. Inventory the whole project while excluding generated/vendor directories. Map languages, frameworks, package managers, entry points, modules, interfaces, and tests.
3. Before reporting a suspected defect, inspect its implementation, callers, interfaces, configuration, and relevant tests. Do not infer an API from memory.
4. Validate every important factual claim against project evidence. Mark it `VERIFIED` when supported, `DISPROVEN` when contradicted, or `UNVERIFIED` when evidence is insufficient. Cite exact paths and line numbers where possible.
5. Review security, correctness, architecture, maintainability, performance, duplicated code, and possible unused code. Consider reflection, registration, dynamic imports, and external callers before calling code unused.
6. Use existing tests, type checks, linters, build checks, and security tools when safe. Do not install dependencies or run destructive commands. Report every unrun check as `NOT RUN`.
7. Keep audit mode read-only. Do not edit the target project while auditing. Separate heuristic findings from measured results and state limitations.
8. For a repair task, inspect the working tree and explain the planned diff first. Get explicit approval for business logic, authentication/authorization, cryptography, schemas/data, public APIs, dependencies, deployment, concurrency, or observable behavior. Preserve unrelated changes, review the resulting diff, run relevant checks, and report observed results.

## Local tool

This repository provides a dependency-free Python CLI. From this repository, run with `PYTHONPATH=src` (PowerShell: `$env:PYTHONPATH='src'`):

```text
python -m codeguard.cli inventory <project-root>
python -m codeguard.cli scan <project-root> --format markdown
python -m codeguard.cli scan <project-root> --format json
```

By default reports go to standard output. If `--output` is used, the CLI refuses a destination inside the audited project. The CLI does not run project tests or claim comprehensive security coverage.

See [audit methodology](../../../references/audit-methodology.md) for finding standards and limitations.
