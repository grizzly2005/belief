# BELIEF functional readiness - completion contract

Started: 2026-09-26. Goal owner: Codex. Bridge root: `task_fgscnj0yqy`,
run `run_3bn8hjjraz`. Reference: the 10-page report
`output/pdf/belief-etat-roadmap-2026-09-26.pdf`.

## Required final outcome

A usable BELIEF tool with solid, reproducible evidence on non-artificial
corpora, the report's remaining engineering/integration work resolved, and an
updated PDF explaining verified results and residual limitations. Synthetic
tests are necessary regressions, not sufficient evidence of this outcome.
Passing a selected subset does not close this goal.

## Acceptance matrix

| ID | Requirement | Authoritative completion evidence | Current state |
|---|---|---|---|
| R1 | Correct provenance and cached enrichment | Regression tests plus full offline suite on final diff; source/file/function binding adversarial checks | 2026-11-11: exact attribution v2, multiple origins and mutation ambiguity verified. Windows 2251 passed/41 skipped; Linux 2272 passed/20 skipped. Historical v1 unchanged; unmodeled aliases/side effects remain explicit coverage limits |
| R2 | Commit and integrate a reviewed revision | Exact commit, PR review, Linux/Windows CI, remote revision verification | Historical c4f6ef8 CI is not evidence for the new local diff. Claude diagnosis and bounded implementation received; changes remain uncommitted and unmerged, final-revision CI/review open |
| R3 | Git consolidation and main protection | Semantic branch inventory, protected main, recorded disposition of every old branch | Fresh origin fetch and branch inventory verified. Main protection API reports Branch not protected. No branch deletion or new backup requested or performed |
| R4 | Real bounded execution tied to AuditCase | Immutable real source/image, explicit scope, OS isolation, bounded resources, timeout/cancel, oracle and evidence recorded | Pinned known-source Mistune pilot executed: four Docker invocations, vulnerable=bypassed and fixed=enforced, actual scan cases and source/image/subject/oracle grants, no remaining labelled container. Arbitrary targets and a general hostile-code oracle remain outside this bounded pilot |
| R5 | Durable authority and replay | Fresh process replay, alteration rejection, policy/revision/subject binding, no self-promoted proof | Real pilot reloaded in fresh Linux and Windows processes. External pins digest, exact ledger generation, case/plan/policy and CAS reverified; tamper and rollback-generation regressions pass. Complete for the bounded pilot, no independent signed authority claimed |
| R6 | Non-artificial independent evaluation | Frozen protocol and unseen project cohort selected before outputs; repeated runs, negative controls, mechanism adjudication, complete denominators | Frozen independent-v1 remains failed; new evaluation not created |
| R7 | Functional user workflow | Clean installation and documented CLI, input-to-proof/export replay on real targets by a fresh environment | Built wheel installed into existing isolated Windows/Linux environments. CLI runs outside checkout; pinned known-source ledger replay passes. Environments were reused, not recreated as empty installations; strict empty-environment gate remains open |
| R8 | Attestation interoperability and signatures | External consumer verifies emitted statement and signature; tamper rejection and documented trust inputs | Optional DSSE/Ed25519 sign/verify implemented with independent key, exact statement, subject and policy pins. OpenSSL plus a standard-library consumer outside BELIEF accepts a valid statement and rejects tamper/subject/policy substitutions. Test key only; no production authority provisioned |
| R9 | Bridge budgets, cancellation and review validity | Retry semantics clear; total budget and authorized-parent cancellation tested; terminal states and usage coverage explicit | Current server 0.3.1 exposes total deadlines and parent recovery/cancellation contracts. Two real Claude delegations returned; one COMPLETE and one PARTIAL because an intentional pre-fix failure is in canonical checks. Full budget/cancellation acceptance not rerun here |
| R10 | Evidence-based agent allocation | Task attribution with effort, acceptance, rework and measured token coverage; unknown costs remain unknown | Actual diagnosis and implementation task attribution plus runtime telemetry available for the implementation. Manager totals and comparative savings remain unknown |
| R11 | Final reproducibility package and PDF | Exact commands, hashes, environment, manifests, outputs, limitations, rendered report and requirement-by-requirement audit | Current inventory, coverage, logs, source pins, real ledger and progress report delivered. This is a progress package; global final acceptance remains open |

## Invariants

- Preserve frozen independent-v1 inputs, thresholds, outputs and failed verdict.
- Do not tune on the new held-out evaluation after seeing its output. If it
  becomes development data, label it as such and use a new cohort for any new
  independent claim.
- Do not equate a scanner hit, imported label, public advisory or child process
  exit zero with verified exploitability.
- Execution authorization, trusted oracle and untrusted target are distinct.
- No production target or unrelated local application is part of this work.
- A failed or empty Claude review cannot be recorded as an approval.
- Completion requires all matrix rows to have adequate evidence, not merely
  absence of an observed failure. Keep the thread goal active otherwise.

## Baseline evidence, 26 September

- Current branch `grizzly/resume-validation-2026-09-14`; HEAD `0d0a592`.
- Dirty code files: `belief/dataflow.py`, `tests/test_dataflow_causality.py`.
  Reports under `docs/research/`, `output/`, `tmp/` also pre-exist this goal.
- Full offline run launched with BelowNormal process priority:
  `.venv/Scripts/python.exe -B -m pytest -q -p no:cacheprovider --tb=short -m 'not llm and not external and not slow'`.
  Initial result: 5 failed, 1911 passed, 38 skipped. Fresh detector provenance
  had been removed together with stale imported metadata. Correction in
  `c4f6ef8` preserves only producer-owned payloads bound to the current file and
  finding span. Rerun: exit 0, 1919 passed, 38 skipped, 6 warnings in 156.67s.
  This result precedes the uncommitted Docker backend and is not its full-suite gate.
- Separate current check:
  `.venv/Scripts/python.exe -B -m pytest tests/test_audit_case.py tests/test_audit_case_in_toto_integration.py tests/test_audit_case_proof_executor.py -q -p no:cacheprovider --tb=short`
  -> exit 0, 38 passed in 2.53 seconds. These include synthetic contracts only.
- `wsl -e bash -lc 'docker info --format "{{.ServerVersion}}"; docker image ls --format "{{.Repository}}:{{.Tag}} {{.ID}}"; unshare -Urn true'`
  -> exit 0, Docker 29.4.3; namespace probe successful. Existing unrelated
  images were inventoried, not run, changed or removed.

## Reprise du 8 novembre 2026

The [development review](DEVELOPMENT_REVIEW_2026_11_08.md) records code coverage,
the independent Claude findings and two completed engineering increments:
fail-closed multi-sink attribution and the real Mistune Docker/ledger workflow.
The [pilot protocol](REAL_SOURCE_VALIDATION.md) gives exact replay commands.
The frozen independent-v1 failure and thresholds remain unchanged.

## Next dependency order

1. Finish a shared path-guard contract with adversarial counterexamples and a
   versioned sink/file localization metric; do not rescore the frozen v1 result.
2. Review and integrate an exact revision with Linux/Windows CI, preserving the
   passing local checks and the negative independent result.
3. Extend real-source evidence only through reviewed scenario/subject contracts;
   freeze a genuinely new independent evaluation before observing its outputs.
4. Close the distribution/clean-environment gate and the signature/external
   consumer boundary, with explicit operator trust inputs.
5. Verify the current bridge budget/cancellation contracts, then make the Git
   consolidation decisions and audit every matrix row before a final PDF.

The order can change when evidence exposes a dependency; the end-state scope
must not be reduced to make a smaller test set pass.

## Livraison technique du 11 novembre 2026

Le contrat et les contre-exemples sont documentés dans
[COMPLETION_CONTRACT_2026_11_11.md](COMPLETION_CONTRACT_2026_11_11.md),
[EXACT_ATTRIBUTION_AND_ATTESTATIONS.md](EXACT_ATTRIBUTION_AND_ATTESTATIONS.md)
et [REVIEW_REMEDIATIONS_2026_11_11.md](REVIEW_REMEDIATIONS_2026_11_11.md).

La revue corrective de Claude confirme un GO borné sur B1/B2/B3 avec 100 tests
existants et 28 sondes adversariales réussis. Son état canonique PARTIAL conserve
un échec initial de sonde de revue ; la revue générale FAILED/NO-GO n'a pas été
reclassée. Les tests finaux du coordinateur passent sous Windows et Linux.
Les passages antérieurs en échec et les avertissements restent conservés.

Le paquet, les journaux, les inventaires de dépendances et le manifeste des
sources sont sous `out/completion-2026-11-11/`. Le rapport PDF de livraison
reporte la révision locale exacte. Aucune CI distante ou publication ne résulte
de ces vérifications locales ; les conditions scientifiques R6 restent ouvertes.

Conformément à la nouvelle demande utilisateur, la prochaine phase porte sur
les échanges avec les universitaires et la comparaison des techniques BELIEF
aux publications et projets à résultats empiriques vérifiables. Cette phase
est une analyse scientifique, sans nouvelles corrections de code.
