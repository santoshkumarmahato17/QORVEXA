# Audit methodology

## Evidence labels

- **VERIFIED:** direct project evidence supports the claim. This does not imply the whole system is proven correct.
- **DISPROVEN:** direct project evidence contradicts the claim. Record the evidence that establishes the contradiction.
- **UNVERIFIED:** there is not enough inspected evidence, or evidence conflicts. Do not convert absence of a search hit into proof unless the search scope is complete and relevant.

Each finding should identify source path and line when available, show the exact observation, explain impact, and give a bounded recommendation. Severity describes plausible impact; confidence describes evidence strength. Never imply a heuristic proves exploitability or safety.

## Context integrity

Inventory the current tree first. A generated context map can accelerate navigation but may be incomplete or stale. Re-open source before citing interfaces, routes, fields, configuration, or callers. CodeGuard's optional snapshot uses SHA-256 hashes for explicitly listed paths; it checks changes and missing files, not semantic validity or completeness.

## Security and correctness

Follow data flow and trust boundaries. Inspect relevant callers, framework wiring, tests, and configuration. A syntactic match such as `eval` is a risk signal; impact depends on whether an attacker can control its input. Distinguish unsupported static coverage from a clean result.

The current scanner's invalid-import check reports unresolved relative imports and imports rooted in project-local Python modules. It does not validate imported symbols or infer whether an unknown third-party import is a typo. The undefined-call check only considers bare-name calls and file-local bindings. Dynamic globals, plugin registration, and runtime injection are outside its model. Unused-function findings are limited to private top-level Python functions with no inventoried Python name or attribute reference; treat them as low-confidence review candidates. The dependency checks recognize a narrow placeholder-looking version pattern and flag third-party-looking imports absent from `pyproject.toml` or `requirements.txt` as `UNVERIFIED`; they do not query a package registry and do not know every import-name/distribution-name mapping. Configuration validation currently checks `pyproject.toml` console-script targets only.

## Accuracy validation

`tests/fixtures/accuracy-project` is a controlled fixture with an explicit expected finding set. `test_detection_accuracy.py` compares category, path, line, and title exactly. The resulting false-positive and false-negative counts apply only to this fixture's designed cases, not to arbitrary projects or languages.

## Performance

State complexity assumptions and input bounds. Label static complexity concerns as theoretical. Claim measured improvement only after running a representative benchmark and recording the command and result. Avoid performance changes that alter observable behavior without approval.

## Repair policy

Audit mode does not modify the target. For repair mode, inspect existing changes before editing. A change is eligible for automatic application only if it is low-risk, reversible, and semantics-preserving. Require explicit approval for protected areas listed in `codeguard.repair.policy`. Verify actual diffs and checks; report failures and checks not run.
