# CLAUDE.md

BELIEF (`belief-sec`, package `belief/`) is a local, offline AppSec triage layer: it turns scanner,
PDX and static-analysis signals into audit cases, and refuses to call anything reportable without a
ledger-verified proof. Module map, trust boundaries and known defects: `docs/ARCHITECTURE.md`.

## Setup

```bash
uv venv --python 3.11 .venv
uv pip install -e ".[dev,z3,multilang,web-validation]"
source .venv/bin/activate
```

Use Python 3.11 or 3.12, as CI does. `pyproject.toml` allows 3.10, but the validation worker crashes there.
The `full` extra does not include `web-validation`.

## Checks (the CI gates)

Run everything from the repository root: some tests use relative paths.

```bash
python -m belief.source_classification --root .
python -m pytest -q -m security                                   # ~75 s
python -m pytest -q -m "not slow and not external and not llm"    # ~90 s
python -m ruff check belief tests tests_bridges
python -m pip check          # needs: uv pip install pip
git diff --check
```

The local suite gives 1706 passed, 20 skipped. Most skips need `belief/examples`, which is not in the repo.
One test: `python -m pytest -q tests/test_dataflow.py`. The README "Quick Offline Flow" is the
end-to-end smoke test.

## Invariants: do not break

- **Promotion is fail-closed.** `reportable_candidate` needs a `bypassed` proof from
  `ValidationProofLedger.load_scope()`. Without it the score is capped at 79. Tests freeze this.
- **Nothing grants itself authority.** `tested`, `human_validated`, PDX verdicts, serialized
  `metadata.reportability` and LLM output are claims. Recompute; never trust the serialized block.
- **Quarantine wins** over any other proof state.
- **External intelligence** (OSV, KEV, NVD, GitHub) is `context_only`, never proof.
- **SFT v2** labels are recomputed on export; imported labels have no effect.
- **LLM output cannot claim C1/C2.** It is demoted to C6. C1 needs a proof artifact.
- **`belief/semantic/` stays benchmark-neutral**: no benchmark names, CVE ids, commit SHAs or result paths
  (`tests/test_semantic_anti_overfit.py`).
- **Holdouts stay sealed** (SusVibes 49 reserved cases, web-validation 16). Never open them, never tune on them.
  Results and preregistrations are create-only and digest-bound: add a new version, never edit one.
- **Reviewer changes** (`patch_review`, `security_patterns`, `semantic`) go in the append-only
  `docs/REVIEWER_PROVENANCE_CHANGES.md`, stating whether they break a digest or a behaviour.
- **Validation runs only the 8 registered fixtures**, never target code.
- Core commands stay offline. Network needs an explicit opt-in flag.

## Conventions

- Ruff, line length 100, `py310` target. Security tests carry `pytest.mark.security`.
- Parse untrusted JSON with `belief.json_contracts` (rejects duplicate keys, NaN, oversized input).
- Contract objects: frozen dataclass, `schema_version`, canonical digest, strict `from_dict`, sorted output.
- Do not use `bool(value)` on external booleans: `bool("false")` is true.
- Script exit codes: 0 ok, 1 gate failed, 2 contract error. PDX attestation import: 0 accept, 2 reject, 3 quarantine.
- Changing a detector that feeds `scan`? Check `_ENGINE_RELATIVE_PATHS` in `belief/source_snapshot.py`,
  or the engine revision will not change.

## Do not edit (third-party)

`belief/security_rules/`, `belief/semgrep_db/rules_data.py`, `*_adapted/`, `*_examples/`, and
`belief/tools_bundled/` except `capabilities/`, `manifests/` and `profiles/`, which are BELIEF config.
`tools_bundled/z3_playground` is hashed: any change breaks the source-classification gate.

## Easy to confuse

| Use | Not |
| --- | --- |
| `static_analysis_pipeline.py` (powers `scan`, MCP, benchmarks) | `pipeline.py`, `orchestrator.py` (LLM path) |
| `exporters/` | `export/` (legacy, does not escape HTML) |
| `benchmark/` | `bench/`, `benchmark_suite/` (legacy) |
| `tool_results/mapper.py` (redacts) | `tools/normalize.py` (does not) |
