# QORVEXA — CodeGuard AI

<p align="center">
  <img src="assets/qorvexa-codeguard-logo.svg" alt="QORVEXA CodeGuard AI logo" width="520">
</p>

QORVEXA packages **CodeGuard AI**, a local-first Agent Skill and Python CLI for evidence-led software project audits. It helps coding agents check project context, selected Python correctness and security risks, and links or configuration that point to missing files or symbols.

The core runs locally, uses the Python standard library, calls no AI API, and does not upload source code.

## Use the Agent Skill

The skill is in [`.agents/skills/codeguard-ai/SKILL.md`](.agents/skills/codeguard-ai/SKILL.md). It guides an agent through a read-only, evidence-based audit and asks it to cite paths and lines, distinguish `VERIFIED`, `DISPROVEN`, and `UNVERIFIED` claims, and label checks it did not run.

### Google Antigravity

This repository already places the skill at `.agents/skills/codeguard-ai/`, Antigravity's workspace skill location. Open this repository as the workspace and refresh or restart Antigravity if the skill list is stale. Invoke `/codeguard-ai` in the agent chat, or ask the agent to use the CodeGuard AI skill for a project audit. Antigravity also supports personal skills under `~/.gemini/config/skills/codeguard-ai/`; see the [Antigravity skills guide](https://antigravity.google/docs/skills/) for current discovery details.

### Other compatible agents

Copy the complete `codeguard-ai` directory, including `SKILL.md` and its references, into the agent's supported skills directory. Keep the folder name `codeguard-ai` so it matches the skill frontmatter `name`.

## Run the local scanner

Requires Python 3.11 or newer. From the repository root:

```powershell
$env:PYTHONPATH = "src"
python -m codeguard.cli inventory C:\path\to\project
python -m codeguard.cli scan C:\path\to\project --format markdown
python -m codeguard.cli scan C:\path\to\project --format json
```

On macOS or Linux, set `PYTHONPATH=src` before the Python commands. `scan` reads the target project and prints its report to standard output. If you pass `--output`, the CLI refuses to write the report inside the audited project.

## What it checks

- Inventories files, language extensions, common package-manager markers, entry points, and Python symbols/imports.
- Finds broken relative Markdown/reStructuredText links.
- Checks unresolved relative and project-local Python imports, same-file bare-name calls, and stale context snapshots.
- Reports exact AST-identical top-level Python function bodies and low-confidence candidates for unreferenced private top-level functions.
- Checks `eval`, `exec`, `subprocess.Popen(shell=True)`, nested `range` loops, placeholder-looking dependency versions, undeclared-looking Python imports, and `pyproject.toml` console-script targets.
- Produces JSON or Markdown findings with locations, evidence, confidence, and recommendations.

The checks are static review signals. In particular, an undeclared-looking import is `UNVERIFIED`; CodeGuard does not query package registries. A finding does not prove exploitability, and a clean report does not prove safety or correctness.

## Development and tests

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -v
ruff check src tests
```

The exact detection fixture is [`tests/fixtures/accuracy-project`](tests/fixtures/accuracy-project). It includes both deliberately broken cases and valid controls. Tests compare actual findings against an explicit expected set.

## Scope and limitations

The current checks analyze Python only. Other languages are inventoried by extension but do not receive import, call, unused-code, configuration, or security analysis. Python import checking does not validate imported symbol names or every dynamic import. Undefined-call checks are file-local. Unused-function reports are low-confidence because reflection, plugins, and external callers may use a function. Dependency heuristics do not verify package availability or vulnerabilities. Configuration validation currently covers console scripts in `pyproject.toml` only. Performance findings are theoretical and are not benchmarks. CodeGuard does not automatically repair source files.

See the [audit methodology](references/audit-methodology.md) for evidence rules and analysis boundaries.
