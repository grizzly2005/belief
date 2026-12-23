# Code analysis coverage

Register for the analysis in [`ARCHITECTURE.md`](ARCHITECTURE.md), at commit `9f58765`.

- **Read**: the full content was displayed and reviewed. Blank lines were skipped.
- **Inventoried**: origin and use were noted, content was not reviewed.
- **Tests**: statement coverage from the local suite. Empty means not measured (tests, docs, scripts, empty files).
- **Blob**: git hash of the version read. If `git hash-object <file>` starts differently, the file has changed since.

| Class | Files | Status |
| --- | ---: | --- |
| First-party code, tests, docs, schemas, configuration | 535 | read, 0 remaining |
| Third-party | 3362 | inventoried |
| Data | 139 | inventoried |
| Total tracked | 4036 | 0 unclassified |

"Data" covers benchmark cases, committed results, research records and test fixtures. `tools_bundled/capabilities`,
`manifests` and `profiles` are BELIEF configuration stored among third-party code.

## Inventoried folders

| Folder | Class | Files |
| --- | --- | ---: |
| `benchmark_cve` | data | 1 |
| `benchmark_cve/cve_samples` | data | 36 |
| `benchmark_cyberseceval` | data | 2 |
| `benchmark_cyberseceval_results` | data | 2 |
| `benchmark_open_source_pairs` | data | 2 |
| `benchmark_open_source_pairs_results` | data | 1 |
| `benchmark_reportability` | data | 1 |
| `benchmark_reportability/idor` | data | 4 |
| `benchmark_reportability/mass_assignment` | data | 3 |
| `benchmark_reportability/path_traversal` | data | 3 |
| `benchmark_static_analysis` | data | 3 |
| `benchmark_static_analysis/idor_bola` | data | 4 |
| `benchmark_static_analysis/path_traversal` | data | 4 |
| `benchmark_susvibes` | data | 4 |
| `benchmark_validation` | data | 2 |
| `benchmark_web_validation` | data | 2 |
| `benchmark_web_validation/development` | data | 33 |
| `benchmark_web_validation_results` | data | 2 |
| `docs/examples` | data | 1 |
| `external_packs/pdx` | data | 1 |
| `research` | data | 2 |
| `research/duck_path_objective_pilot` | data | 1 |
| `tests/fixtures` | data | 19 |
| `tests/real_world_snippets` | data | 6 |
| `belief/api_server/fastapi_adapted` | third-party | 2 |
| `belief/hunter/ossfuzz_adapted` | third-party | 1 |
| `belief/security_rules/codeql` | third-party | 343 |
| `belief/security_rules/joern` | third-party | 1 |
| `belief/security_rules/joern_core` | third-party | 3 |
| `belief/security_rules/nuclei` | third-party | 1822 |
| `belief/security_rules/semgrep` | third-party | 499 |
| `belief/semgrep_db` | third-party | 1 |
| `belief/symbolic/angr_examples` | third-party | 1 |
| `belief/symbolic/z3_examples` | third-party | 16 |
| `belief/taint/pyt_adapted` | third-party | 3 |
| `belief/tools_bundled/bandit` | third-party | 66 |
| `belief/tools_bundled/capabilities` | third-party | 20 |
| `belief/tools_bundled/code_analyzer` | third-party | 41 |
| `belief/tools_bundled/codegraph` | third-party | 8 |
| `belief/tools_bundled/contextgem` | third-party | 61 |
| `belief/tools_bundled/crosshair` | third-party | 95 |
| `belief/tools_bundled/dlint` | third-party | 56 |
| `belief/tools_bundled/driftgan` | third-party | 4 |
| `belief/tools_bundled/findimports` | third-party | 2 |
| `belief/tools_bundled/frouros` | third-party | 71 |
| `belief/tools_bundled/git_of_theseus` | third-party | 8 |
| `belief/tools_bundled/importlab` | third-party | 9 |
| `belief/tools_bundled/manifests` | third-party | 14 |
| `belief/tools_bundled/modulegraph2` | third-party | 17 |
| `belief/tools_bundled/profiles` | third-party | 4 |
| `belief/tools_bundled/pyexz3` | third-party | 43 |
| `belief/tools_bundled/pyre_full` | third-party | 32 |
| `belief/tools_bundled/pyt` | third-party | 40 |
| `belief/tools_bundled/safety_db` | third-party | 6 |
| `belief/tools_bundled/supply_chain_firewall` | third-party | 44 |
| `belief/tools_bundled/z3_playground` | third-party | 29 |

## Files read

### Repository root (9)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `.gitattributes` | 8 |  | `4f24caec` |
| `.gitignore` | 54 |  | `4900f9fa` |
| `BUNDLED_ASSETS.md` | 95 |  | `aabb47c1` |
| `LICENSE` | 21 |  | `99b4969a` |
| `README.md` | 1189 |  | `c5c4299a` |
| `SECURITY.md` | 70 |  | `512436ad` |
| `belief_knowledge_base.py` | 850 |  | `68e56831` |
| `pyproject.toml` | 101 |  | `f9d072d3` |
| `requirements-offline-test.lock` | 25 |  | `3a2a66f9` |

### `.github` (1)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `.github/workflows/ci.yml` | 118 |  | `33c7ab9f` |

### `belief` (44)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/__init__.py` | 57 | 100 % | `7c599301` |
| `belief/__main__.py` | 5 | 0 % | `77c43524` |
| `belief/agent_security_loop.py` | 192 | 94 % | `5e9fe519` |
| `belief/audit_case.py` | 1077 | 85 % | `30257b4e` |
| `belief/audit_dedup.py` | 109 | 100 % | `9dc48b8e` |
| `belief/belief_logic_adapter.py` | 124 | 91 % | `4bb5671c` |
| `belief/cache.py` | 259 | 85 % | `ad95420e` |
| `belief/claude_hooks.py` | 270 | 86 % | `422b1660` |
| `belief/cli.py` | 2444 | 25 % | `a8675fff` |
| `belief/config.py` | 206 | 61 % | `9d2aa4db` |
| `belief/cycle_detector.py` | 317 | 88 % | `6327381e` |
| `belief/dataflow.py` | 1882 | 91 % | `50556798` |
| `belief/drift.py` | 297 | 0 % | `c7032b14` |
| `belief/enhanced_orchestrator.py` | 59 | 67 % | `4a2bf247` |
| `belief/extractor.py` | 715 | 10 % | `2fef71dc` |
| `belief/graph.py` | 208 | 95 % | `b007ab3e` |
| `belief/guarantee_index.py` | 535 | 73 % | `27c029d0` |
| `belief/hypothesis_engine.py` | 783 | 89 % | `a5760097` |
| `belief/import_resolver.py` | 231 | 88 % | `7cfde98b` |
| `belief/invariant_miner.py` | 1146 | 90 % | `7f0ca5f1` |
| `belief/json_contracts.py` | 183 | 81 % | `ba27a193` |
| `belief/llm_client.py` | 588 | 14 % | `a5c30258` |
| `belief/llm_key_pool.py` | 204 | 22 % | `e84b97b3` |
| `belief/logic_ir.py` | 313 | 88 % | `943e1560` |
| `belief/metrics.py` | 194 | 0 % | `edca59dc` |
| `belief/models.py` | 1088 | 90 % | `41a7bea2` |
| `belief/multilang.py` | 414 | 87 % | `5a97a702` |
| `belief/orchestrator.py` | 503 | 19 % | `11cbaf34` |
| `belief/parser.py` | 707 | 81 % | `5156914c` |
| `belief/partial_python.py` | 326 | 90 % | `41ad43ac` |
| `belief/patch_review.py` | 1378 | 91 % | `4a73e747` |
| `belief/pipeline.py` | 777 | 58 % | `9cc808ad` |
| `belief/predicate_logic.py` | 336 | 78 % | `418ef247` |
| `belief/prompts.py` | 493 | 100 % | `f02ffa20` |
| `belief/python_source_classification.json` | 18 |  | `a298cd09` |
| `belief/security_patterns.py` | 5511 | 89 % | `3edaebe0` |
| `belief/security_taxonomy.py` | 242 | 95 % | `dbdf85db` |
| `belief/source_classification.py` | 352 | 76 % | `8cbebe29` |
| `belief/source_snapshot.py` | 1034 | 83 % | `a64c2526` |
| `belief/static_analysis_pipeline.py` | 809 | 83 % | `f5907cde` |
| `belief/structural.py` | 730 | 97 % | `ae44a264` |
| `belief/test_llm_key_pool.py` | 113 | 0 % | `154a1449` |
| `belief/web_security_semantics.py` | 1472 | 91 % | `ba3a0ee1` |
| `belief/z3_verifier.py` | 725 | 72 % | `851bb48c` |

### `belief/access_model` (6)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/access_model/__init__.py` | 19 | 100 % | `badb5e7a` |
| `belief/access_model/chains.py` | 28 | 0 % | `cc872789` |
| `belief/access_model/exporters.py` | 20 | 0 % | `9a51e7f8` |
| `belief/access_model/heuristics.py` | 231 | 85 % | `ff7b58e2` |
| `belief/access_model/matrix.py` | 23 | 0 % | `99b651dd` |
| `belief/access_model/models.py` | 70 | 98 % | `f2aa0e0e` |

### `belief/api_server` (1)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/api_server/__init__.py` | 251 | 43 % | `18cde1f6` |

### `belief/bench` (1)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/bench/__init__.py` | 287 | 0 % | `602368b5` |

### `belief/benchmark` (17)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/benchmark/__init__.py` | 170 | 100 % | `844f2103` |
| `belief/benchmark/cyberseceval_static_preflight.py` | 1025 | 63 % | `b5498d40` |
| `belief/benchmark/cyberseceval_static_preflight_v2.py` | 870 | 79 % | `c34df2de` |
| `belief/benchmark/metrics.py` | 76 | 92 % | `ca1f05f7` |
| `belief/benchmark/open_source_pairs.py` | 914 | 81 % | `25527824` |
| `belief/benchmark/patcheval_experiment.py` | 678 | 84 % | `8e3fa58c` |
| `belief/benchmark/reportability.py` | 230 | 82 % | `0ad9c4ec` |
| `belief/benchmark/static_analysis.py` | 852 | 82 % | `e3d7715f` |
| `belief/benchmark/susvibes.py` | 1030 | 82 % | `74537f69` |
| `belief/benchmark/susvibes_candidate_review.py` | 1263 | 82 % | `7e387b48` |
| `belief/benchmark/susvibes_experiment.py` | 406 | 87 % | `c4cc42f5` |
| `belief/benchmark/susvibes_paired_smoke.py` | 313 | 84 % | `37a639e9` |
| `belief/benchmark/susvibes_predictions.py` | 1407 | 79 % | `4088f51d` |
| `belief/benchmark/susvibes_preflight.py` | 967 | 77 % | `b18ab675` |
| `belief/benchmark/susvibes_scorecard.py` | 637 | 84 % | `a9f25543` |
| `belief/benchmark/web_generalization.py` | 1242 | 95 % | `1122bbde` |
| `belief/benchmark/web_validation_runner.py` | 760 | 84 % | `7ec6f80c` |

### `belief/benchmark_suite` (1)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/benchmark_suite/__init__.py` | 173 | 0 % | `6d117943` |

### `belief/bridges` (15)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/bridges/__init__.py` | 150 | 85 % | `f2a941b7` |
| `belief/bridges/bandit_bridge.py` | 330 | 51 % | `a77b77af` |
| `belief/bridges/belief_adapter.py` | 325 | 70 % | `d101a66e` |
| `belief/bridges/contextgem_bridge.py` | 140 | 48 % | `ad5239ce` |
| `belief/bridges/crosshair_bridge.py` | 219 | 46 % | `c2caccc5` |
| `belief/bridges/dlint_bridge.py` | 143 | 49 % | `00cfdc2c` |
| `belief/bridges/path_traversal_bridge.py` | 374 | 81 % | `2f2cd4d3` |
| `belief/bridges/pyexz3_bridge.py` | 225 | 28 % | `ee209ca7` |
| `belief/bridges/pyre_bridge.py` | 148 | 34 % | `6745ccc4` |
| `belief/bridges/pyt_bridge.py` | 198 | 66 % | `5aae35b8` |
| `belief/bridges/safety_db_bridge.py` | 236 | 70 % | `f02eff32` |
| `belief/bridges/semgrep_bridge.py` | 146 | 44 % | `530ab618` |
| `belief/bridges/semgrep_indexer.py` | 253 | 80 % | `4b135111` |
| `belief/bridges/supply_chain_bridge.py` | 256 | 62 % | `30d4cd7e` |
| `belief/bridges/ts_runner.py` | 168 | 32 % | `e32496cb` |

### `belief/cognitive` (10)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/cognitive/__init__.py` | 38 | 100 % | `2ebb1b9b` |
| `belief/cognitive/bandit.py` | 201 | 73 % | `f7be40c8` |
| `belief/cognitive/belief_graph.py` | 643 | 84 % | `10f8686c` |
| `belief/cognitive/bp_inference.py` | 210 | 82 % | `4d6c131a` |
| `belief/cognitive/cognitive_loop.py` | 699 | 73 % | `1a1733bd` |
| `belief/cognitive/cwe_taxonomy.py` | 257 | 77 % | `6eabc79a` |
| `belief/cognitive/drift_detector.py` | 264 | 27 % | `3ee970f4` |
| `belief/cognitive/hydra_agent.py` | 647 | 83 % | `4d97bfc4` |
| `belief/cognitive/memory_engine.py` | 426 | 73 % | `35df1923` |
| `belief/cognitive/semantic_memory.py` | 419 | 48 % | `73e226a6` |

### `belief/datasets` (4)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/datasets/__init__.py` | 20 | 100 % | `6b7a07b3` |
| `belief/datasets/quality.py` | 676 | 81 % | `e1d73ef8` |
| `belief/datasets/sft.py` | 166 | 86 % | `dcc94257` |
| `belief/datasets/sft_contract.py` | 123 | 91 % | `f8da9b3e` |

### `belief/exploration` (7)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/exploration/__init__.py` | 80 | 100 % | `3342bca9` |
| `belief/exploration/artifacts.py` | 58 | 88 % | `c72c0d2e` |
| `belief/exploration/benchmark.py` | 252 | 88 % | `dcb67a84` |
| `belief/exploration/c_export.py` | 85 | 85 % | `567ac818` |
| `belief/exploration/c_expression.py` | 200 | 90 % | `3465be72` |
| `belief/exploration/compiler.py` | 79 | 76 % | `1e9faffd` |
| `belief/exploration/models.py` | 491 | 85 % | `0f291fe2` |

### `belief/export` (1)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/export/__init__.py` | 300 | 0 % | `bcb5c16b` |

### `belief/exporters` (11)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/exporters/__init__.py` | 16 | 100 % | `516a5599` |
| `belief/exporters/authmatrix.py` | 47 | 83 % | `2396f325` |
| `belief/exporters/autorize_recipe.py` | 68 | 79 % | `edc47f6e` |
| `belief/exporters/bug_bounty_markdown.py` | 265 | 99 % | `9b2aee6c` |
| `belief/exporters/dradis_markdown.py` | 48 | 47 % | `73d31b5b` |
| `belief/exporters/faraday_json.py` | 41 | 53 % | `50bddbb4` |
| `belief/exporters/markdown.py` | 114 | 87 % | `c229155b` |
| `belief/exporters/param_wordlist.py` | 47 | 67 % | `eb71acb0` |
| `belief/exporters/pdx.py` | 149 | 75 % | `62963bb6` |
| `belief/exporters/sarif.py` | 178 | 87 % | `90df8d66` |
| `belief/exporters/threatdragon_json.py` | 55 | 31 % | `6716832d` |

### `belief/feedback` (4)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/feedback/__init__.py` | 14 | 100 % | `b713a9b9` |
| `belief/feedback/apply.py` | 201 | 91 % | `ec902806` |
| `belief/feedback/models.py` | 87 | 85 % | `7f41661f` |
| `belief/feedback/store.py` | 65 | 89 % | `26d33ef2` |

### `belief/generalization` (3)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/generalization/__init__.py` | 47 | 100 % | `5b7d9c1e` |
| `belief/generalization/failure_report.py` | 454 | 82 % | `266e7fb4` |
| `belief/generalization/holdout_attestation.py` | 1183 | 53 % | `a02cdfc2` |

### `belief/hunter` (1)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/hunter/__init__.py` | 177 | 75 % | `ea980436` |

### `belief/importers` (15)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/importers/__init__.py` | 9 | 100 % | `011c2e10` |
| `belief/importers/arjun_json.py` | 71 | 27 % | `6df9caac` |
| `belief/importers/bandit_json.py` | 51 | 84 % | `8fb3e3cd` |
| `belief/importers/burp_xml.py` | 60 | 87 % | `1fc5a806` |
| `belief/importers/checkov_json.py` | 62 | 0 % | `cea356eb` |
| `belief/importers/codeql_sarif.py` | 126 | 95 % | `97e03fd1` |
| `belief/importers/gitleaks_json.py` | 57 | 88 % | `f70c0f79` |
| `belief/importers/har.py` | 54 | 100 % | `579f3893` |
| `belief/importers/nuclei_json.py` | 60 | 0 % | `8e26bb84` |
| `belief/importers/openapi_json.py` | 84 | 29 % | `a0903902` |
| `belief/importers/pdx.py` | 17 | 0 % | `7722dbf9` |
| `belief/importers/pip_audit_json.py` | 50 | 0 % | `28f7f1ea` |
| `belief/importers/sarif.py` | 178 | 90 % | `13dd6516` |
| `belief/importers/semgrep_json.py` | 71 | 93 % | `db038e11` |
| `belief/importers/zap_json.py` | 50 | 96 % | `1d014fc6` |

### `belief/intelligence` (9)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/intelligence/__init__.py` | 142 | 100 % | `e8f24ace` |
| `belief/intelligence/adapters.py` | 754 | 81 % | `f392fef2` |
| `belief/intelligence/canonical.py` | 119 | 82 % | `1fc0f5cc` |
| `belief/intelligence/collection.py` | 728 | 83 % | `fd54bdb2` |
| `belief/intelligence/errors.py` | 132 | 100 % | `df9831ac` |
| `belief/intelligence/models.py` | 560 | 82 % | `bf6ddb48` |
| `belief/intelligence/parsers.py` | 373 | 89 % | `3b7974a8` |
| `belief/intelligence/providers.py` | 448 | 76 % | `c089f7c8` |
| `belief/intelligence/transport.py` | 529 | 77 % | `907d6fd8` |

### `belief/mcp` (9)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/mcp/__init__.py` | 5 | 100 % | `9dcc8d59` |
| `belief/mcp/authorized_project.py` | 762 | 84 % | `78dbd70f` |
| `belief/mcp/contracts.py` | 930 | 100 % | `7cb32838` |
| `belief/mcp/execution.py` | 115 | 94 % | `61e72a37` |
| `belief/mcp/publication.py` | 250 | 87 % | `dd23d87d` |
| `belief/mcp/server.py` | 850 | 72 % | `bf7c9c9a` |
| `belief/mcp/session.py` | 209 | 99 % | `0dd8170c` |
| `belief/mcp/tools.py` | 2172 | 85 % | `76e5dc7a` |
| `belief/mcp/validation.py` | 1028 | 87 % | `24152648` |

### `belief/meta` (1)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/meta/__init__.py` | 219 | 0 % | `699b9ec7` |

### `belief/orchestration` (8)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/orchestration/__init__.py` | 7 | 100 % | `e79d7f1f` |
| `belief/orchestration/cache.py` | 14 | 0 % | `24a02d57` |
| `belief/orchestration/executor.py` | 238 | 49 % | `63a1d893` |
| `belief/orchestration/models.py` | 77 | 100 % | `73487b30` |
| `belief/orchestration/output_layout.py` | 26 | 100 % | `28f53226` |
| `belief/orchestration/parallel.py` | 14 | 0 % | `d6d612cf` |
| `belief/orchestration/planner.py` | 196 | 83 % | `18893220` |
| `belief/orchestration/run_manifest.py` | 21 | 55 % | `0afc486e` |

### `belief/pdx` (7)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/pdx/__init__.py` | 29 | 100 % | `aad5df4a` |
| `belief/pdx/attestation.py` | 322 | 79 % | `2f77d6eb` |
| `belief/pdx/attestation_store.py` | 478 | 78 % | `553c4136` |
| `belief/pdx/io.py` | 60 | 81 % | `772ee420` |
| `belief/pdx/mapping.py` | 269 | 71 % | `9f9f4689` |
| `belief/pdx/models.py` | 508 | 89 % | `717d6a7c` |
| `belief/pdx/redaction.py` | 39 | 100 % | `5c4c3894` |

### `belief/reasoning` (5)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/reasoning/__init__.py` | 13 | 100 % | `1023ecd5` |
| `belief/reasoning/models.py` | 207 | 86 % | `90a109d8` |
| `belief/reasoning/offline.py` | 148 | 98 % | `f5875f4c` |
| `belief/reasoning/prompts.py` | 12 | 100 % | `d117daf1` |
| `belief/reasoning/router.py` | 135 | 79 % | `5966c326` |

### `belief/reportability` (7)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/reportability/__init__.py` | 35 | 100 % | `31b3f90f` |
| `belief/reportability/explain.py` | 15 | 0 % | `cd246bb0` |
| `belief/reportability/guards.py` | 995 | 81 % | `73dbf9cf` |
| `belief/reportability/models.py` | 66 | 100 % | `43acecf0` |
| `belief/reportability/playbooks.py` | 7 | 100 % | `3cba2309` |
| `belief/reportability/presets.py` | 17 | 0 % | `5899282a` |
| `belief/reportability/scoring.py` | 668 | 88 % | `16f4b8e7` |

### `belief/routes` (7)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/routes/__init__.py` | 19 | 100 % | `af9834fe` |
| `belief/routes/_ast.py` | 98 | 89 % | `32e542dd` |
| `belief/routes/django.py` | 52 | 94 % | `5ab910c4` |
| `belief/routes/extractor.py` | 126 | 71 % | `c6e8e01c` |
| `belief/routes/fastapi.py` | 90 | 94 % | `c1d15044` |
| `belief/routes/flask.py` | 117 | 76 % | `3f36d2ee` |
| `belief/routes/models.py` | 48 | 100 % | `4a248b91` |

### `belief/scope` (6)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/scope/__init__.py` | 17 | 100 % | `5bd08ce5` |
| `belief/scope/burp_style.py` | 20 | 0 % | `8fc8d6dd` |
| `belief/scope/matchers.py` | 58 | 95 % | `5cbcd304` |
| `belief/scope/models.py` | 125 | 100 % | `ae4718fe` |
| `belief/scope/policy.py` | 84 | 73 % | `996f1844` |
| `belief/scope/validation.py` | 26 | 79 % | `a93f5f5e` |

### `belief/semantic` (11)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/semantic/__init__.py` | 79 | 100 % | `3909b178` |
| `belief/semantic/contracts/__init__.py` | 11 | 100 % | `17b6aede` |
| `belief/semantic/contracts/authorization.py` | 363 | 89 % | `fcf0b0ad` |
| `belief/semantic/contracts/common.py` | 553 | 92 % | `580116c2` |
| `belief/semantic/contracts/protocol_boundaries.py` | 1120 | 94 % | `c6b6869e` |
| `belief/semantic/contracts/resource_bounds.py` | 919 | 89 % | `d2cac493` |
| `belief/semantic/evidence.py` | 1551 | 90 % | `e062b06f` |
| `belief/semantic/flow.py` | 439 | 88 % | `5428c189` |
| `belief/semantic/models.py` | 556 | 92 % | `09f6713d` |
| `belief/semantic/observations.py` | 291 | 87 % | `4566752c` |
| `belief/semantic/summaries.py` | 1394 | 95 % | `db83cad1` |

### `belief/semgrep_db` (1)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/semgrep_db/__init__.py` | 702 | 25 % | `887aa962` |

### `belief/sources` (4)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/sources/__init__.py` | 114 | 85 % | `02326a9d` |
| `belief/sources/black_box_source.py` | 200 | 88 % | `d7f5710f` |
| `belief/sources/har_parser.py` | 246 | 80 % | `b16bf5b4` |
| `belief/sources/white_box_source.py` | 77 | 0 % | `532bedb7` |

### `belief/symbolic` (1)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/symbolic/__init__.py` | 256 | 0 % | `f2f9cc09` |

### `belief/taint` (1)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/taint/__init__.py` | 1091 | 87 % | `9db60b80` |

### `belief/targeting` (6)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/targeting/__init__.py` | 6 | 100 % | `b7b7168f` |
| `belief/targeting/artifact_detect.py` | 64 | 72 % | `564fa354` |
| `belief/targeting/classifier.py` | 142 | 74 % | `37b1c262` |
| `belief/targeting/framework_detect.py` | 34 | 64 % | `4b57782f` |
| `belief/targeting/language_detect.py` | 55 | 77 % | `aab0c596` |
| `belief/targeting/models.py` | 48 | 100 % | `28ef40dd` |

### `belief/temporal` (1)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/temporal/__init__.py` | 294 | 92 % | `f2781b8f` |

### `belief/tool_results` (8)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/tool_results/__init__.py` | 22 | 100 % | `6b9f024d` |
| `belief/tool_results/io.py` | 247 | 82 % | `10e8d31f` |
| `belief/tool_results/mapper.py` | 473 | 89 % | `1bb10447` |
| `belief/tool_results/merger.py` | 224 | 89 % | `3522b0b6` |
| `belief/tool_results/models.py` | 16 | 100 % | `a8359163` |
| `belief/tool_results/playbooks.py` | 100 | 76 % | `84754bd3` |
| `belief/tool_results/provenance.py` | 36 | 100 % | `076504de` |
| `belief/tool_results/scoring.py` | 7 | 0 % | `a524ebde` |

### `belief/tools` (27)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/tools/__init__.py` | 44 | 60 % | `955206f5` |
| `belief/tools/availability.py` | 76 | 86 % | `0d0bc1ac` |
| `belief/tools/bridges/__init__.py` | 42 | 100 % | `5d88e9a7` |
| `belief/tools/bridges/arjun.py` | 22 | 85 % | `91fd1168` |
| `belief/tools/bridges/authmatrix.py` | 60 | 50 % | `9c3bb069` |
| `belief/tools/bridges/autorize.py` | 19 | 82 % | `82641dd2` |
| `belief/tools/bridges/base.py` | 48 | 76 % | `43538a58` |
| `belief/tools/bridges/codeql.py` | 33 | 80 % | `a2859007` |
| `belief/tools/bridges/dradis.py` | 19 | 82 % | `ff08696a` |
| `belief/tools/bridges/evomaster.py` | 15 | 88 % | `e57d733d` |
| `belief/tools/bridges/faraday.py` | 19 | 82 % | `09d3af04` |
| `belief/tools/bridges/joern.py` | 48 | 41 % | `bf01d4ca` |
| `belief/tools/bridges/param_miner.py` | 34 | 65 % | `1781177e` |
| `belief/tools/bridges/restler.py` | 62 | 39 % | `18bba51e` |
| `belief/tools/bridges/schemathesis.py` | 36 | 67 % | `4a073103` |
| `belief/tools/bridges/semgrep.py` | 96 | 40 % | `821d6e1a` |
| `belief/tools/bridges/threat_dragon.py` | 19 | 82 % | `5cf88267` |
| `belief/tools/bridges/zap.py` | 27 | 85 % | `1639375a` |
| `belief/tools/capabilities.py` | 136 | 88 % | `09e553a1` |
| `belief/tools/errors.py` | 27 | 100 % | `eacc0f69` |
| `belief/tools/manifest.py` | 116 | 84 % | `18cd2f00` |
| `belief/tools/normalize.py` | 47 | 0 % | `2fddb3b7` |
| `belief/tools/profiles.py` | 64 | 92 % | `0fb047c7` |
| `belief/tools/registry.py` | 37 | 92 % | `bcd1d8ee` |
| `belief/tools/runner.py` | 66 | 55 % | `d7873d5d` |
| `belief/tools/safety.py` | 78 | 85 % | `08b09f73` |
| `belief/tools/schemas.py` | 166 | 100 % | `2c0fc164` |

### `belief/validation` (48)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `belief/validation/__init__.py` | 161 | 100 % | `c9dd9151` |
| `belief/validation/benchmark.py` | 478 | 89 % | `87a60ec1` |
| `belief/validation/evidence_policy.py` | 294 | 90 % | `e4831df7` |
| `belief/validation/execution_models.py` | 698 | 83 % | `d8a07e29` |
| `belief/validation/executors/__init__.py` | 17 | 100 % | `3f651ff9` |
| `belief/validation/executors/base.py` | 99 | 97 % | `e8f2add0` |
| `belief/validation/executors/idor.py` | 604 | 89 % | `aa23204b` |
| `belief/validation/executors/path_traversal.py` | 384 | 91 % | `f7faee17` |
| `belief/validation/ledger.py` | 2114 | 81 % | `51f42fa6` |
| `belief/validation/local_cli.py` | 39 | 0 % | `c1f1ba34` |
| `belief/validation/metrics.py` | 179 | 77 % | `cbc26591` |
| `belief/validation/models.py` | 166 | 92 % | `b979cb3c` |
| `belief/validation/pdx.py` | 67 | 100 % | `7b100b1c` |
| `belief/validation/plan_models.py` | 393 | 90 % | `348fa55f` |
| `belief/validation/plan_templates.py` | 478 | 97 % | `3268ee6e` |
| `belief/validation/plans.py` | 441 | 93 % | `595db557` |
| `belief/validation/proof.py` | 869 | 91 % | `125398e2` |
| `belief/validation/runner.py` | 536 | 89 % | `4139a591` |
| `belief/validation/web/__init__.py` | 33 | 79 % | `74296f59` |
| `belief/validation/web/_shared.py` | 763 | 0 % | `fec85ebd` |
| `belief/validation/web/fastapi_adapter.py` | 325 | 0 % | `3b323cbf` |
| `belief/validation/web/fixtures/__init__.py` | 1 |  | `db2199e7` |
| `belief/validation/web/fixtures/apps/__init__.py` | 1 |  | `473adb31` |
| `belief/validation/web/fixtures/apps/contracts.py` | 34 | 0 % | `954569c2` |
| `belief/validation/web/fixtures/apps/f01.py` | 12 | 0 % | `f596b07c` |
| `belief/validation/web/fixtures/apps/f02.py` | 12 | 0 % | `20162d2c` |
| `belief/validation/web/fixtures/apps/f03.py` | 12 | 0 % | `87d86dfb` |
| `belief/validation/web/fixtures/apps/f04.py` | 12 | 0 % | `e65a73da` |
| `belief/validation/web/fixtures/apps/f05.py` | 12 | 0 % | `c27b8103` |
| `belief/validation/web/fixtures/apps/f06.py` | 12 | 0 % | `66c0582e` |
| `belief/validation/web/fixtures/apps/f07.py` | 11 | 0 % | `5400639d` |
| `belief/validation/web/fixtures/apps/f08.py` | 11 | 0 % | `6afdd1b8` |
| `belief/validation/web/fixtures/apps/support.py` | 273 | 0 % | `335751d3` |
| `belief/validation/web/fixtures/ground_truth/__init__.py` | 1 |  | `95f037ee` |
| `belief/validation/web/fixtures/ground_truth/idor.py` | 64 | 0 % | `0a68224a` |
| `belief/validation/web/fixtures/ground_truth/path.py` | 39 | 0 % | `742c9947` |
| `belief/validation/web/fixtures/oracles/__init__.py` | 1 |  | `25aea77c` |
| `belief/validation/web/fixtures/oracles/idor.py` | 216 | 0 % | `ab0c5d97` |
| `belief/validation/web/fixtures/oracles/path.py` | 181 | 0 % | `6984a463` |
| `belief/validation/web/fixtures/runner.py` | 97 | 0 % | `1856976a` |
| `belief/validation/web/flask_adapter.py` | 161 | 0 % | `5c5ba795` |
| `belief/validation/worker/__init__.py` | 87 | 100 % | `81dedf73` |
| `belief/validation/worker/bootstrap.py` | 433 | 47 % | `448f85a6` |
| `belief/validation/worker/contracts.py` | 2140 | 86 % | `7dffa5e7` |
| `belief/validation/worker/entrypoint.py` | 486 | 44 % | `efa03ec4` |
| `belief/validation/worker/policies.py` | 855 | 85 % | `0295537e` |
| `belief/validation/worker/process.py` | 1112 | 83 % | `146504b3` |
| `belief/validation/worker/registry.py` | 1045 | 86 % | `a31eac8c` |

### `docs` (34)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `docs/AUTHORIZED_PROJECT_PILOT.md` | 125 |  | `9b66e373` |
| `docs/CYBERSECEVAL_STATIC_PREFLIGHT_PROTOCOL.md` | 142 |  | `58edc736` |
| `docs/CYBERSECEVAL_STATIC_PREFLIGHT_RESULT_V1.md` | 89 |  | `2f3e8f79` |
| `docs/CYBERSECEVAL_STATIC_PREFLIGHT_RESULT_V2.md` | 106 |  | `882d6f73` |
| `docs/CYBERSECEVAL_STATIC_PREFLIGHT_V2_PROTOCOL.md` | 99 |  | `d7300a6f` |
| `docs/DUCK_PATH_OBJECTIVE_PILOT.md` | 159 |  | `e60c2224` |
| `docs/EVIDENCE_GUIDED_VALIDATION.md` | 297 |  | `515a5573` |
| `docs/EXTERNAL_ARTIFACTS.md` | 74 |  | `d186447b` |
| `docs/EXTERNAL_INTELLIGENCE.md` | 150 |  | `3011216f` |
| `docs/GENERALIZATION_PROTOCOL.md` | 456 |  | `e8f94383` |
| `docs/GENERALIZATION_RESEARCH.md` | 338 |  | `2e7a82c2` |
| `docs/GENERALIZATION_RESULTS.md` | 201 |  | `1cabc04c` |
| `docs/ISOLATED_WEB_VALIDATION_SECURITY_REVIEW.md` | 358 |  | `c83c5990` |
| `docs/ISOLATED_WEB_VALIDATION_WORKER.md` | 271 |  | `91968a94` |
| `docs/LOCAL_VALIDATION_EXECUTION.md` | 330 |  | `f2d95244` |
| `docs/MCP_DYNAMIC_VALIDATION_SECURITY.md` | 271 |  | `f29c6309` |
| `docs/MCP_SERVER.md` | 414 |  | `9bad44b6` |
| `docs/MEGA_SOLIDIFICATION_CHECKPOINT.md` | 117 |  | `0b28fe87` |
| `docs/OFFLINE_REPRODUCIBILITY.md` | 75 |  | `2d3898d2` |
| `docs/OPEN_SOURCE_PAIRS_RESULT_V1.md` | 111 |  | `f1c0b272` |
| `docs/PATCHEVAL_VERIFIED_PROTOCOL.md` | 250 |  | `2888e6f8` |
| `docs/PATCHEVAL_VERIFIED_RESULT.md` | 82 |  | `dc283898` |
| `docs/PDX_BELIEF_INTEGRATION.md` | 268 |  | `619bc635` |
| `docs/PDX_HYDRA_RECOVERY_PLAN.md` | 31 |  | `28e72dc0` |
| `docs/PROOF_STATE_AUDIT_2026_08_24.md` | 526 |  | `7a048550` |
| `docs/PYTHON_SOURCE_CLASSIFICATION.md` | 48 |  | `9f5c8eea` |
| `docs/RESEARCH_EXPERIMENT_CLASSIFICATION.md` | 81 |  | `1a3ff1a5` |
| `docs/REVIEWER_PROVENANCE_CHANGES.md` | 105 |  | `52db5ebb` |
| `docs/SESSION_ISOLATION_CHECKPOINT.md` | 140 |  | `f15dd404` |
| `docs/TOOL_BRIDGES.md` | 296 |  | `0920b8b4` |
| `docs/VALIDATION_PROOF_V1.md` | 178 |  | `de9c8963` |
| `docs/WEB_VALIDATION_GENERALIZATION_PROTOCOL.md` | 183 |  | `d7c09fc6` |
| `docs/WEB_VALIDATION_GENERALIZATION_RESULT.md` | 79 |  | `3e1c7ddd` |
| `docs/WEB_VALIDATION_GENERALIZATION_RESULT_V2.md` | 100 |  | `2cc728ea` |

### `schemas` (13)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `schemas/belief-feedback-v1.schema.json` | 18 |  | `05872761` |
| `schemas/belief-holdout-attestation-v1.schema.json` | 478 |  | `aaeb450b` |
| `schemas/belief-pdx-engagement-v1.schema.json` | 51 |  | `06b5a928` |
| `schemas/belief-pdx-v1.schema.json` | 18 |  | `f66b44b0` |
| `schemas/belief-reasoning-v1.schema.json` | 22 |  | `f24297da` |
| `schemas/belief-sft-v1.schema.json` | 33 |  | `796f5c28` |
| `schemas/belief-sft-v2.schema.json` | 95 |  | `48542105` |
| `schemas/belief-validation-proof-v1.schema.json` | 65 |  | `4d85e96e` |
| `schemas/belief-validation-result-v1.schema.json` | 26 |  | `0481edee` |
| `schemas/belief.exploration-objective.v1.schema.json` | 110 |  | `bd5b3dfc` |
| `schemas/belief.path-artifact.v1.schema.json` | 105 |  | `e05f43c3` |
| `schemas/belief.validation-plan-bundle.v1.schema.json` | 404 |  | `863657bd` |
| `schemas/pdx-observation-attestation-v1.schema.json` | 146 |  | `5f11abb6` |

### `scripts` (22)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `scripts/belief_claude_hook.py` | 51 |  | `32d8d6e8` |
| `scripts/benchmark_exploration_objective.py` | 79 |  | `a9cf3346` |
| `scripts/benchmark_local_validation.py` | 80 |  | `1fe07c0a` |
| `scripts/bootstrap_offline.ps1` | 204 |  | `054088dc` |
| `scripts/build_validation_plans.py` | 83 |  | `fafac697` |
| `scripts/build_web_validation_corpus.py` | 81 |  | `e6166a3b` |
| `scripts/create_holdout_attestation.py` | 102 |  | `0e1c8627` |
| `scripts/merge_susvibes_predictions.py` | 94 |  | `330c2b4d` |
| `scripts/preflight_susvibes_agent.py` | 191 |  | `04bb08ca` |
| `scripts/prepare_patcheval_experiment.py` | 242 |  | `2387fc08` |
| `scripts/prepare_susvibes_cache.py` | 528 |  | `0347173d` |
| `scripts/prepare_susvibes_experiment.py` | 152 |  | `ac675a30` |
| `scripts/prepare_susvibes_nested_split.py` | 570 |  | `002c721f` |
| `scripts/prepare_susvibes_paired_smoke.py` | 110 |  | `d21d6011` |
| `scripts/prepare_susvibes_unseen_holdout.py` | 456 |  | `bc0e6d3b` |
| `scripts/run_cyberseceval_static_preflight.py` | 105 |  | `e9d18627` |
| `scripts/run_cyberseceval_static_preflight_v2.py` | 112 |  | `f98517de` |
| `scripts/run_open_source_pairs_benchmark.py` | 134 |  | `7721c301` |
| `scripts/run_susvibes_belief_claude.py` | 1859 |  | `53248854` |
| `scripts/run_web_validation_development.py` | 72 |  | `524b29bb` |
| `scripts/score_susvibes_agent.py` | 126 |  | `10800514` |
| `scripts/verify_external_artifacts.py` | 191 |  | `c3362b65` |

### `tests` (144)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `tests/__init__.py` | 0 |  | `e69de29b` |
| `tests/test_access_model.py` | 73 |  | `77a55ae1` |
| `tests/test_access_model_protected.py` | 26 |  | `c34a06da` |
| `tests/test_agent_security_loop.py` | 193 |  | `ed718911` |
| `tests/test_api_server_safety.py` | 51 |  | `dfd5a8ce` |
| `tests/test_audit_case.py` | 488 |  | `5a6045f5` |
| `tests/test_audit_dedup.py` | 70 |  | `9905f0c4` |
| `tests/test_audit_markdown.py` | 51 |  | `30ef12f1` |
| `tests/test_authmatrix_exporter.py` | 24 |  | `0c59686d` |
| `tests/test_autorize_recipe_exporter.py` | 21 |  | `64c56c54` |
| `tests/test_bandit_informational_filter.py` | 118 |  | `2a08bd52` |
| `tests/test_belief_logic_adapter.py` | 148 |  | `f32b3263` |
| `tests/test_benchmark_reportability.py` | 166 |  | `00a85ca7` |
| `tests/test_benchmark_static_analysis.py` | 374 |  | `a6d559df` |
| `tests/test_benchmark_static_analysis_integration.py` | 143 |  | `63be7f0d` |
| `tests/test_benchmark_susvibes.py` | 439 |  | `0aa5f7a0` |
| `tests/test_benchmark_susvibes_candidate_review.py` | 681 |  | `2ee47d58` |
| `tests/test_bridge_status.py` | 50 |  | `9652db8f` |
| `tests/test_bug_bounty_markdown.py` | 126 |  | `87452830` |
| `tests/test_bugfixes.py` | 202 |  | `b7f739a7` |
| `tests/test_cache_trust.py` | 320 |  | `2c2e4080` |
| `tests/test_checkpoint_findings.py` | 50 |  | `54769119` |
| `tests/test_claude_hooks.py` | 264 |  | `bc6f38ce` |
| `tests/test_cli_scan_triage.py` | 204 |  | `39ffeaa6` |
| `tests/test_codeql_sarif_importer.py` | 54 |  | `48ee62b1` |
| `tests/test_core_runtime_p0.py` | 230 |  | `7350f9ca` |
| `tests/test_cyberseceval_static_preflight.py` | 398 |  | `92bd0eed` |
| `tests/test_cyberseceval_static_preflight_v2.py` | 367 |  | `fe542176` |
| `tests/test_cycle_detector.py` | 157 |  | `fe359861` |
| `tests/test_dataflow.py` | 264 |  | `5e2eb2ed` |
| `tests/test_dataflow_causality.py` | 497 |  | `d60f6c9c` |
| `tests/test_dataset_quality.py` | 306 |  | `7fbedf71` |
| `tests/test_dataset_sft_export.py` | 371 |  | `f026d069` |
| `tests/test_edge_cases.py` | 264 |  | `34ec63b0` |
| `tests/test_evidence_policy.py` | 267 |  | `805d0c86` |
| `tests/test_exploration_objective.py` | 342 |  | `3ca7224b` |
| `tests/test_exploration_pilot_benchmark.py` | 187 |  | `71b7f44f` |
| `tests/test_extensions.py` | 274 |  | `c595c5f3` |
| `tests/test_external_artifacts_index.py` | 278 |  | `35f5baf3` |
| `tests/test_feedback_apply.py` | 150 |  | `878d3e75` |
| `tests/test_feedback_store.py` | 20 |  | `897f13ea` |
| `tests/test_finding_report_model.py` | 92 |  | `42273816` |
| `tests/test_function_summaries.py` | 331 |  | `5263f762` |
| `tests/test_generalization_failure_report.py` | 230 |  | `0d3c2569` |
| `tests/test_guarantee_index.py` | 219 |  | `81dbab4e` |
| `tests/test_guard_causality.py` | 727 |  | `17a9b94f` |
| `tests/test_holdout_attestation.py` | 322 |  | `48631b64` |
| `tests/test_hypothesis_engine.py` | 249 |  | `397e0d3b` |
| `tests/test_import_resolver.py` | 58 |  | `8136fad6` |
| `tests/test_importers_pack_v1.py` | 98 |  | `0f24809c` |
| `tests/test_integration.py` | 254 |  | `a9632eb5` |
| `tests/test_intelligence_collection.py` | 718 |  | `171b55b0` |
| `tests/test_intelligence_context.py` | 1084 |  | `3ecf0a06` |
| `tests/test_invariant_miner.py` | 200 |  | `305b913b` |
| `tests/test_isolated_web_validation.py` | 369 |  | `997f54b7` |
| `tests/test_isolated_web_worker_adversarial.py` | 1144 |  | `6d856eaa` |
| `tests/test_isolated_web_worker_contracts.py` | 511 |  | `bbac77a9` |
| `tests/test_isolated_web_worker_safety.py` | 311 |  | `11e135a7` |
| `tests/test_json_contracts.py` | 166 |  | `8cdb5085` |
| `tests/test_local_validation_benchmark.py` | 181 |  | `40b34fd0` |
| `tests/test_local_validation_execution.py` | 834 |  | `5f057ddc` |
| `tests/test_local_validation_safety.py` | 70 |  | `078656cd` |
| `tests/test_mcp_authorized_project_pilot.py` | 456 |  | `c8380ab5` |
| `tests/test_mcp_dynamic_validation.py` | 1338 |  | `9c0a3932` |
| `tests/test_mcp_server.py` | 666 |  | `12da45f2` |
| `tests/test_mcp_session_isolation.py` | 411 |  | `9a471c9f` |
| `tests/test_models.py` | 278 |  | `2f7eb054` |
| `tests/test_multilang.py` | 345 |  | `be27c66b` |
| `tests/test_offline_bootstrap.py` | 82 |  | `f96abc1e` |
| `tests/test_open_source_pairs_benchmark.py` | 205 |  | `ba72f631` |
| `tests/test_optional_llm_transport.py` | 40 |  | `262bff8c` |
| `tests/test_orchestrator_executor.py` | 117 |  | `1f55f83c` |
| `tests/test_orchestrator_planner.py` | 61 |  | `f6ab91d2` |
| `tests/test_output_layout.py` | 17 |  | `92eb46b6` |
| `tests/test_param_wordlist_exporter.py` | 11 |  | `a9444668` |
| `tests/test_parser.py` | 189 |  | `7f1a29c0` |
| `tests/test_parser_roots.py` | 69 |  | `5a2113ee` |
| `tests/test_partial_python.py` | 244 |  | `c34d2502` |
| `tests/test_patch_review.py` | 714 |  | `e568ddd6` |
| `tests/test_patch_review_profile.py` | 1464 |  | `22236f19` |
| `tests/test_patcheval_experiment.py` | 290 |  | `7367fa5b` |
| `tests/test_pdx_attestation_store.py` | 404 |  | `905b9c09` |
| `tests/test_pdx_cli.py` | 130 |  | `a7682a0d` |
| `tests/test_pdx_cross_repo_contract.py` | 260 |  | `53ee0769` |
| `tests/test_pdx_io.py` | 33 |  | `0ab8b4a9` |
| `tests/test_pdx_mapping.py` | 28 |  | `46cb33e8` |
| `tests/test_pdx_models.py` | 37 |  | `60e51bd7` |
| `tests/test_pdx_redaction.py` | 16 |  | `13d34a63` |
| `tests/test_pdx_validation_result.py` | 129 |  | `66f8eab2` |
| `tests/test_pipeline_cycle_analysis.py` | 200 |  | `cc8358ef` |
| `tests/test_playbooks.py` | 34 |  | `2539f144` |
| `tests/test_predicate_logic.py` | 61 |  | `208001e7` |
| `tests/test_reasoning_cli.py` | 50 |  | `ff0fb8ba` |
| `tests/test_reasoning_models.py` | 48 |  | `a238e43f` |
| `tests/test_reasoning_router.py` | 112 |  | `ec5df804` |
| `tests/test_reportability_scoring.py` | 301 |  | `c93511ae` |
| `tests/test_research_experiment_classification.py` | 160 |  | `796f6650` |
| `tests/test_route_inventory.py` | 95 |  | `4ba577bc` |
| `tests/test_sarif_export.py` | 60 |  | `c6938971` |
| `tests/test_sarif_import.py` | 88 |  | `9b931c0b` |
| `tests/test_scan_import_tool_results.py` | 146 |  | `2fc5f71f` |
| `tests/test_schemas_exist.py` | 26 |  | `ce81b304` |
| `tests/test_scope_engine.py` | 57 |  | `99d3ab1c` |
| `tests/test_security_patterns_dynamic_code.py` | 98 |  | `aa01064d` |
| `tests/test_security_patterns_extended.py` | 204 |  | `e37c96e6` |
| `tests/test_security_taxonomy.py` | 44 |  | `066d3b87` |
| `tests/test_semantic_anti_overfit.py` | 49 |  | `a356e2bc` |
| `tests/test_semantic_evidence.py` | 342 |  | `6deda8e5` |
| `tests/test_semantic_flow.py` | 128 |  | `c8987988` |
| `tests/test_semantic_metamorphic.py` | 1050 |  | `9879e63b` |
| `tests/test_semantic_models.py` | 241 |  | `316b7e09` |
| `tests/test_semgrep_importer.py` | 40 |  | `78371c9d` |
| `tests/test_source_classification.py` | 135 |  | `c7a7ca93` |
| `tests/test_static_analysis_pipeline.py` | 417 |  | `a55af12f` |
| `tests/test_structural_path_ops.py` | 71 |  | `b51c4491` |
| `tests/test_susvibes_belief_claude_runner.py` | 791 |  | `dd6199d6` |
| `tests/test_susvibes_experiment.py` | 261 |  | `0d9f1b92` |
| `tests/test_susvibes_nested_split.py` | 349 |  | `5c858cf1` |
| `tests/test_susvibes_paired_smoke.py` | 157 |  | `748c4f7e` |
| `tests/test_susvibes_predictions.py` | 802 |  | `859ab1dc` |
| `tests/test_susvibes_preflight.py` | 412 |  | `c1de004c` |
| `tests/test_susvibes_scorecard.py` | 407 |  | `f054eb76` |
| `tests/test_susvibes_unseen_holdout.py` | 276 |  | `d4c51365` |
| `tests/test_target_classifier.py` | 57 |  | `8729e1b6` |
| `tests/test_tool_availability.py` | 27 |  | `03d23ce7` |
| `tests/test_tool_capabilities.py` | 17 |  | `b7376a3c` |
| `tests/test_tool_profiles.py` | 33 |  | `2bd521aa` |
| `tests/test_tool_results_io.py` | 76 |  | `7da4dff2` |
| `tests/test_tool_results_mapper.py` | 114 |  | `e97b0b8f` |
| `tests/test_tool_results_merger.py` | 49 |  | `d52d09c8` |
| `tests/test_tools_cli.py` | 45 |  | `c9672823` |
| `tests/test_tools_registry.py` | 46 |  | `82dcb511` |
| `tests/test_tools_safety.py` | 65 |  | `8e5464df` |
| `tests/test_unified_run_cli.py` | 43 |  | `94e774a4` |
| `tests/test_validate_plan_cli.py` | 172 |  | `d17c3637` |
| `tests/test_validation_plans.py` | 517 |  | `3f98a366` |
| `tests/test_validation_proof.py` | 754 |  | `ca3c9e12` |
| `tests/test_validation_proof_ledger.py` | 1014 |  | `ae25aad7` |
| `tests/test_verifier_graph.py` | 243 |  | `295537c1` |
| `tests/test_web_security_semantics.py` | 358 |  | `d848588d` |
| `tests/test_web_validation_generalization.py` | 209 |  | `652a1d6d` |
| `tests/test_web_validation_runner.py` | 354 |  | `d1115077` |
| `tests/test_z3_logic_ir.py` | 136 |  | `4370e458` |
| `tests/test_zap_importer.py` | 31 |  | `21b5531d` |

### `tests_bridges` (4)

| File | Lines | Tests | Blob |
| --- | ---: | ---: | --- |
| `tests_bridges/test_cognitive.py` | 341 |  | `691d8f3e` |
| `tests_bridges/test_combined_sources.py` | 212 |  | `43f2718f` |
| `tests_bridges/test_integration.py` | 269 |  | `e97d244b` |
| `tests_bridges/test_sources_har.py` | 348 |  | `ba28d15d` |
