# BELIEF architecture

State analysed: commit `9f58765`, December 2026. Every first-party file was read; third-party code was only
inventoried. The per-file list is in [`CODE_ANALYSIS_COVERAGE.md`](CODE_ANALYSIS_COVERAGE.md).

Defects below are marked **reproduced** (executed during this analysis) or **read** (seen in the code, not executed).
None has been fixed.

## In short

- The proof core is solid: `validation/`, `reportability/`, `mcp/`, `semantic/`, `datasets/`, `intelligence/`.
  It is strict, bounded, fail-closed and well tested.
- The detectors are the weak side. They miss common flows and over-match on substrings.
- By design, no real target can reach `reportable_candidate` today: the only proof producer accepts
  built-in fixtures.
- A legacy layer (LLM path, bridges, `cognitive/`, `export/`, `bench/`) is less tested and holds most risky behaviour.

## Main flow

```text
source tree ─> source_snapshot ─> detectors ─> hypotheses ─┐
scanner / PDX files ─> importers ─> tool_results ──────────┴─> audit cases ─> reportability ─> audit JSON
                                                                                  ▲               │
                             validation ledger ─> verified proof snapshot ────────┘               ├─> reason (offline)
                                                                                                  ├─> feedback (exact case)
                                                                                                  └─> SFT v2 dataset
```

`belief scan` runs `static_analysis_pipeline.analyze_static_target`. The order is: snapshot, dataflow, invariants,
structural + security + taint + temporal detectors, cycles, tool imports, hypotheses, audit cases, routes, dedup,
reportability. MCP, `review-patch` and the static benchmarks use the same entry point.

There are three other flows:

| Flow | Entry | Notes |
| --- | --- | --- |
| LLM analysis | `belief analyze` → `orchestrator.py` | Parse, extract beliefs with an LLM, find conflicts with Z3. `pipeline.py` is a second, unused orchestrator for the same job. |
| Patch review | `belief review-patch`, `claude_hooks.py` → `patch_review.py` | Compares HEAD with the worktree. Semantic modes: `off`, `summaries` (default, no effect on the verdict), `flow_states`, `evidence_graph`, `full`. |
| Tool runs | `belief plan / execute-plan / run` → `orchestration/` | Sequential, no shell; network and dynamic tools are refused. |

## Modules

Coverage is statement coverage from the local suite (1706 passed): 71 % overall, third-party `tools_bundled` included.

### Analysis

| Module | Role | Coverage |
| --- | --- | --- |
| `source_snapshot` | Reads each file once, with limits (2 MiB per file, 32 MiB total). Produces the analysis id. | top-level files: 73 % |
| `dataflow`, `security_taxonomy` | Intra-function source-to-sink paths and guards | same |
| `security_patterns`, `web_security_semantics` | CWE detectors; largest module. Profiles `default` and `patch_review` | same |
| `structural`, `invariant_miner`, `guarantee_index` | Implicit assumptions, guarantees, one-level cross-file guards | same |
| `hypothesis_engine`, `logic_ir`, `belief_logic_adapter` | Match finding against guarantee; five families only | same |
| `z3_verifier`, `predicate_logic` | Conflicts between beliefs (LLM path) | same |
| `taint/`, `temporal/` | Second taint engine; resource and lock heuristics | 87 %, 92 % |
| `routes/`, `access_model/` | Flask, FastAPI, Django routes; access-control heuristics | 84 %, 76 % |
| `semantic/` | Function summaries, 13 flow contracts, evidence graph, before/after comparison | 92 % |

### Decision and proof

| Module | Role | Coverage |
| --- | --- | --- |
| `models`, `json_contracts` | Belief and finding models, strict JSON | see top-level |
| `audit_case`, `audit_dedup` | The central triage record | see top-level |
| `reportability/` | Score, guards, proof gate | 85 % |
| `validation/` | Plans, evidence policy, ledger, isolated worker, 8 web fixtures | 73 % (child processes are not measured) |
| `reasoning/`, `feedback/`, `datasets/` | Offline explanation, append-only feedback, SFT v2 | 87 %, 89 %, 84 % |

### Integration

| Module | Role | Coverage |
| --- | --- | --- |
| `mcp/` | stdio server, 10 closed tools, per-session stores | 84 % |
| `importers/`, `tool_results/`, `tools/` | Passive imports, normalisation, 14 tool bridges | 64 %, 87 %, 76 % |
| `pdx/` | PDX data and attestations; never proof | 81 % |
| `intelligence/` | OSV, KEV, NVD, GitHub advisories; no consumer yet | 82 % |
| `exporters/` | SARIF, Markdown, PDX, Dradis, Faraday and others | 79 % |
| `scope/`, `targeting/`, `orchestration/` | Authorisation policy, target type, run plans | 85 %, 76 %, 67 % |
| `bridges/`, `cognitive/`, `sources/` | Older scanner bridges, investigation loop, HAR source | 62 %, 70 %, 74 % |

### Research

`benchmark/` (81 %), `generalization/` (63 %), `exploration/` (86 %), `hunter/` (75 %) and `scripts/`.
Only `benchmark/static_analysis.py` and the web-validation, SusVibes, CyberSecEval and open-source-pair runners measure
the engine.

### Unused or legacy

| Code | Status |
| --- | --- |
| `bench/`, `drift.py`, `metrics.py`, `symbolic/`, `validation/web/_shared.py` | No importer in the repo; 0 % covered |
| `pipeline.py`, `import_resolver.py`, `sources/`, `exploration/`, `intelligence/` | No production importer; reached by tests, scripts or direct API use |
| `export/`, `meta/`, `benchmark_suite/` | Reached from the CLI (`export`, `self-check`, `benchmark`), 0 % covered |
| `enhanced_orchestrator.py` | Deprecated shim |
| `belief/test_llm_key_pool.py` | Manual script that ships in the wheel and prints parts of API keys |

## Trust boundaries

| Input | What it may do |
| --- | --- |
| Scanner, PDX or taint signal | Create a candidate, score at most 79 |
| Serialized reportability, `tested`, `human_validated` | Nothing; unverified claim |
| External advisory | Give context |
| LLM output | Create a belief; C1 and C2 claims are demoted to C6 |
| Verified ledger snapshot, outcome `bypassed`, exact subject, plan, result and evidence digests | Allow `reportable_candidate` |

- `proof_state` is `signal_only`, `unresolved`, `quarantined` or `verified`.
- **No path promotes an audit case.** The producer refuses project targets (`belief/validation/ledger.py:2005`)
  and only accepts `validation_contract_seed` subjects, while reportability resolves `audit_case`. The README says so too.
- The ledger cannot detect a rollback by itself. Pin the authority digest and `ledger_snapshot_id` outside the store.
- The worker is a spawned process with Python-level restrictions, not an OS sandbox. That fits closed fixtures only;
  running target code there would need a real sandbox.
- Six consumers still show serialized reportability without recomputing it: reasoning router, CLI summary/filter,
  MCP explanation, static-pipeline filters and two benchmark adapters.
- These legacy bridges **execute target code**: `belief/bridges/crosshair_bridge.py:79`,
  `belief/bridges/pyexz3_bridge.py:73`.

## Known defects

### Fix first

| # | Defect | Where | Evidence |
| --- | --- | --- | --- |
| 1 | The Google API key appears in logs. It is sent as `?key=`, and INFO logging is always on, so httpx prints the URL. | `belief/llm_client.py:473`, `belief/cli.py:1859` | reproduced with a fake key |
| 2 | The validation worker crashes on Python 3.10, a declared supported version (`co_qualname` is 3.11+). | `belief/validation/worker/registry.py:835`, `pyproject.toml:10` | reproduced: worker tests fail on 3.10 |
| 3 | A security oracle marked evaluated but with no verdict yields `enforced`. No built-in executor produces this today. | `belief/validation/evidence_policy.py:139` | reproduced |
| 4 | A scope file with `"allow_network": "false"` (string) allows network. Same pattern in PDX `tested`. | `belief/scope/models.py:26`, `belief/pdx/models.py:216` | reproduced |
| 5 | The HTML export escapes nothing, so analysed code can inject script into the report. | `belief/export/__init__.py:231`, `belief/export/__init__.py:242` | reproduced |
| 6 | Real hardcoded secrets become `false_positive_likely` when the text has "authorization" plus "header" or "bearer". A test freezes the header case. | `belief/audit_case.py:699` | reproduced |
| 7 | MCP output says it exposes no absolute path, but `/root`, `/opt`, `/workspace` and paths inside a sentence pass. | `belief/mcp/publication.py:243` | reproduced |

### Missed vulnerabilities

| Defect | Where | Evidence |
| --- | --- | --- |
| Dataflow loses taint through `for` targets and `+=`, inside `async with` and `match`, and at module level. | `belief/dataflow.py:699`, `belief/dataflow.py:715`, `belief/dataflow.py:731` | reproduced |
| Any sanitizer protects a command sink. | `belief/dataflow.py:1558` | read |
| SQL injection is missed when the query is first stored in a variable. | `belief/security_patterns.py:266` | reproduced |
| Secrets and `DEBUG=True` at module level are missed. | `belief/security_patterns.py:215` | reproduced |
| Function summaries do not count `self`, so method calls lose or shift the tainted argument; keyword arguments are ignored. | `belief/semantic/summaries.py:916` | reproduced |
| A target stored under `build`, `dist` or `venv` is classified with zero files. | `belief/targeting/classifier.py:71` | reproduced |
| The semgrep bridge defaults to `--severity INFO`, which filters out errors and warnings. | `belief/bridges/semgrep_bridge.py:47` | read |

### False positives

| Defect | Where | Evidence |
| --- | --- | --- |
| Taint names match as substrings: `cursor.execute` matches `exec` (CWE-95), `re.compile` matches `compile`. | `belief/taint/__init__.py:53` | reproduced |
| `int()`, `float()` and `bool()` never count as sanitizers, because their names contain a parenthesis. | `belief/taint/__init__.py:160` | reproduced |
| `cursor.fetchmany(n)` is reported as SSRF. | `belief/security_patterns.py:865` | reproduced |
| `if` guards written as length, `None` or zero checks are not recognised. | `belief/structural.py:721` | reproduced |
| Files opened with `with` are reported as not closed. | `belief/temporal/__init__.py:208` | reproduced |
| Z3 reports a "conflict" for compatible beliefs such as `x > 0` and `x < 100`. | `belief/z3_verifier.py:629` | reproduced |
| Z3 parsing is wrong for `not in {…}`, `not a and b`, `a and b or c` and decimals. | `belief/z3_verifier.py:169`, `belief/z3_verifier.py:303` | reproduced |

### Integration and data

| Defect | Where | Evidence |
| --- | --- | --- |
| Tools that exit 1 when they find something (bandit, gitleaks) are recorded as failed. | `belief/orchestration/executor.py:47` | reproduced |
| Rerunning in the same folder keeps the old raw output of tools that write to stdout. | `belief/orchestration/executor.py:213` | reproduced |
| External tools receive the full environment, secrets included. | `belief/orchestration/executor.py:198` | read |
| OSV answers `{}` when a package has no vulnerability; the parser rejects it as invalid. | `belief/intelligence/parsers.py:45` | reproduced |
| A class attribute `remove_headers_on_redirect` annotated without a value crashes semantic analysis. | `belief/semantic/contracts/protocol_boundaries.py:250` | reproduced |
| Changing taxonomy, web semantics or reportability does not change the engine revision. | `belief/source_snapshot.py:37` | read |
| A PDX attestation imported before its engagement stays quarantined after registration. | `belief/pdx/attestation_store.py:248` | read |
| A refuted finding is saved as a false positive in `~/.belief/memory` for every project. | `belief/cognitive/cognitive_loop.py:619` | read |
| The cognitive loop can "confirm" a finding by rerunning the bridge that produced it. | `belief/cognitive/cognitive_loop.py:614` | read |
| AuthMatrix rows where denial is the expected result are imported as missing guards. | `belief/tools/bridges/authmatrix.py:40` | read |
| Blueprint and router prefixes are ignored; a file importing both Flask and FastAPI lists routes twice. | `belief/routes/extractor.py` | reproduced |
| An unknown reasoning engine silently falls back to `offline`. | `belief/reasoning/router.py:32` | read |
| `belief_knowledge_base.py` is not in the wheel, so LLM grounding is off once installed. | `belief/extractor.py:53` | reproduced |
| The user's bandit exclusions are overridden by a second `-x`. | `belief/bridges/bandit_bridge.py:193` | read |

## Tests

| Check | Result |
| --- | --- |
| Local suite, Python 3.11 | 1706 passed, 20 skipped |
| `security` marker | 1017 passed, 2 skipped |
| CI core subset, Python 3.12 | 200 passed |
| Python 3.10 worker tests | fail (defect 2) |
| Source classification, ruff, `pip check`, `git diff --check` | pass |
| README Quick Offline Flow | all 7 commands exit 0 |
| Windows job | not run |

Weak spots:

- At least 13 skips come from `tests/test_integration.py:16`, which needs the missing `belief/examples`.
- Some tests cannot fail: `tests/test_cache_trust.py:309`, `tests_bridges/test_combined_sources.py:141`.
- Z3 translation tests only check that a result exists, which is why the parsing defects pass.
- The CLI is 25 % covered in-process; many CLI tests use subprocesses, which are not measured.
- The LLM path is barely covered: `extractor.py` 10 %, `llm_client.py` 14 %, `orchestrator.py` 19 %.

## Benchmarks: how to read them

| Benchmark | Result | Caution |
| --- | --- | --- |
| `benchmark reportability` | 100 % | Copies the expected verdict (`belief/benchmark/reportability.py:63`). It does not measure the engine; the README says so. |
| Static analysis, 8 cases | 6 of 8 | Really runs the engine, but is very small |
| Web validation v1, then v2 | 0 %, then 100 % recall | v2 was tuned on this public corpus |
| CyberSecEval v1, then v2 | 6 %, then 72 % lower bound | Vulnerable samples only, so no false-positive rate; v2 tuned on the same corpus |
| Open-source pairs | 0 of 3 | The only independent real-project sample here |
| Generalization, final variant | 60 % recall, 33 % false positives, 29 % paired | Fails its own gates, so the holdout stays sealed and its development cohort can no longer be used for tuning |

## Documentation that disagrees with the code

| Document | Says | Code |
| --- | --- | --- |
| `docs/ISOLATED_WEB_VALIDATION_WORKER.md:39`, `docs/ISOLATED_WEB_VALIDATION_SECURITY_REVIEW.md:109` | Request v2, response v3, attestation v3 | v3, v4, v4 (`belief/validation/worker/contracts.py:21`) |
| `docs/LOCAL_VALIDATION_EXECUTION.md:15`, `docs/EVIDENCE_GUIDED_VALIDATION.md:5` | `validation_plan.v1` | v2 (`belief/validation/plan_models.py:16`) |
| `docs/MCP_SERVER.md:393` | Absolute paths are removed or relativised | Only some prefixes (defect 7) |
| `docs/EXTERNAL_INTELLIGENCE.md:26` | Valid empty results stay distinguishable | OSV `{}` is an error |
| `docs/OFFLINE_REPRODUCIBILITY.md` | PowerShell lines continue with `\` | PowerShell needs a backtick |
| `belief_knowledge_base.py` docstring | 110 sources, 233 sinks, 42 Bandit patterns | 48, 65, 24 |

Still open from `docs/PROOF_STATE_AUDIT_2026_08_24.md`: no promotion path for audit cases, the six serialized
consumers, no public schemas for the four ledger records, no consumer for `intelligence/`, no ledger CLI.

## Third-party code

About 3,400 files, licences not normalised (see `BUNDLED_ASSETS.md`).

| Folder | Used by |
| --- | --- |
| `security_rules/semgrep` | `bridges/semgrep_bridge.py`, `bridges/semgrep_indexer.py` |
| `security_rules/{nuclei,codeql,joern,joern_core}` | No Python consumer found |
| `semgrep_db/rules_data.py` | `semgrep_db/__init__.py` |
| `tools_bundled/{pyt,pyexz3,safety_db,contextgem}` | The matching bridge |
| `tools_bundled/{capabilities,manifests,profiles}` | `tools/` (BELIEF configuration, not vendored) |
| Other `tools_bundled/*`, `*_adapted/`, `*_examples/` | Mostly reference copies; check for an import before removing one |

## Suggested next steps

1. Fix defects 1 to 7. They are small and touch secrets, safety or a supported Python version.
2. Close the dataflow and SQL gaps, with one failing test per gap. This is the cheapest gain in recall.
3. Replace substring matching in `taint/` with exact call names, then re-measure noise.
4. Build a new development cohort from real projects before tuning detectors again.
5. Design the audit-case promotion path: an executor for authorised project targets, with an OS sandbox.
6. Remove or archive the legacy modules, starting with those that have no importer.
