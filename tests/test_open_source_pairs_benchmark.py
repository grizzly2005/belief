from __future__ import annotations

import hashlib
import json
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

from belief.benchmark.open_source_pairs import (
    OPEN_SOURCE_PAIRS_RESULT_SCHEMA_VERSION,
    OpenSourcePairsError,
    evaluate_open_source_pairs_benchmark,
    load_open_source_pairs_manifest,
    open_source_pairs_projection_digest,
    write_open_source_pairs_result,
)


def _git(root: Path, *arguments: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(root), *arguments],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return completed.stdout.decode("utf-8").strip()


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _fixture(tmp_path: Path) -> tuple[Path, Path]:
    repositories = tmp_path / "repos"
    repository = repositories / "example__demo"
    repository.mkdir(parents=True)
    _git(repository, "init")
    _git(repository, "config", "user.email", "benchmark@example.invalid")
    _git(repository, "config", "user.name", "Benchmark Fixture")
    _git(repository, "remote", "add", "origin", "https://github.com/example/demo.git")

    target = repository / "src" / "app.py"
    target.parent.mkdir()
    (repository / "LICENSE").write_text("MIT test fixture\n", encoding="utf-8")
    vulnerable = b"from pathlib import Path\n\ndef read(name):\n    return Path(name).read_text()\n"
    target.write_bytes(vulnerable)
    _git(repository, "add", "LICENSE", "src/app.py")
    _git(repository, "commit", "-m", "vulnerable")
    vulnerable_revision = _git(repository, "rev-parse", "HEAD")

    fixed = (
        b"from pathlib import Path\n\ndef read(name):\n"
        b"    root = Path('/safe').resolve()\n"
        b"    candidate = (root / name).resolve()\n"
        b"    candidate.relative_to(root)\n"
        b"    return candidate.read_text()\n"
    )
    target.write_bytes(fixed)
    _git(repository, "add", "src/app.py")
    _git(repository, "commit", "-m", "fixed")
    fixed_revision = _git(repository, "rev-parse", "HEAD")

    manifest = {
        "schema_version": "belief.open_source_pairs_corpus.v1",
        "corpus_id": "test-public-pair-v1",
        "classification": {
            "role": "unit_fixture",
            "evaluation_mode": "oracle_localized_changed_file_pair",
            "project_disjoint_from_susvibes_v1": True,
            "negative_controls_present": True,
            "dynamic_execution": False,
            "secpass_comparable": False,
            "claim_boundary": "unit fixture only",
        },
        "thresholds": {
            "minimum_vulnerable_warning_recall": 1.0,
            "maximum_fixed_warning_false_positive_rate": 0.0,
            "minimum_paired_discrimination_rate": 1.0,
            "minimum_deterministic_repetition_rate": 1.0,
            "maximum_analysis_error_count": 0,
        },
        "cases": [
            {
                "id": "demo-cve-2026-99999",
                "project": "example/demo",
                "repository_url": "https://github.com/example/demo.git",
                "checkout_dir": "example__demo",
                "advisory_url": "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
                "cve_id": "CVE-2026-99999",
                "cwe": "CWE-22",
                "case_type": "path_traversal_possible",
                "license": {"spdx": "MIT", "path": "LICENSE"},
                "vulnerable_revision": vulnerable_revision,
                "fixed_revision": fixed_revision,
                "targets": [
                    {
                        "path": "src/app.py",
                        "vulnerable_sha256": _sha256(vulnerable),
                        "fixed_sha256": _sha256(fixed),
                        "relevant_line_range": [1, 20],
                    }
                ],
            }
        ],
    }
    manifest_path = tmp_path / "cases.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    return manifest_path, repositories


def _analyzer(root: Path, _options) -> dict:
    source = (root / "src" / "app.py").read_text(encoding="utf-8")
    status = "protected" if "relative_to" in source else "needs_review"
    return {
        "records": [{"category": "security"}],
        "audit_cases": [
            {
                "case_id": "case_fixture",
                "case_type": "path_traversal_possible",
                "cwe": "CWE-22",
                "status": status,
                "file": "src/app.py",
                "line": 4,
                "source": "name",
                "sink": "read_text",
                "metadata": {
                    "reportability": {
                        "proof_state": "signal_only",
                        "score": 10,
                        "verdict": "likely_false_positive",
                    }
                },
            }
        ],
    }


def test_open_source_pair_runner_discriminates_vulnerable_and_fixed(tmp_path):
    manifest, repositories = _fixture(tmp_path)

    result = evaluate_open_source_pairs_benchmark(
        manifest,
        repositories,
        belief_revision="a" * 40,
        analyzer=_analyzer,
    )

    assert result["schema_version"] == OPEN_SOURCE_PAIRS_RESULT_SCHEMA_VERSION
    assert result["status"] == "passed"
    assert result["metrics"]["vulnerable_warning_recall"] == 1.0
    assert result["metrics"]["fixed_warning_false_positive_rate"] == 0.0
    assert result["metrics"]["paired_discrimination_rate"] == 1.0
    assert result["metrics"]["deterministic_repetition_rate"] == 1.0
    assert result["boundaries"]["third_party_code_executed"] is False


def test_open_source_pair_manifest_rejects_source_digest_change(tmp_path):
    manifest, repositories = _fixture(tmp_path)
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    payload["cases"][0]["targets"][0]["vulnerable_sha256"] = "0" * 64
    manifest.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(OpenSourcePairsError, match="source digest mismatch"):
        evaluate_open_source_pairs_benchmark(
            manifest,
            repositories,
            belief_revision="a" * 40,
            analyzer=_analyzer,
        )


def test_open_source_pair_result_is_create_only(tmp_path):
    manifest, repositories = _fixture(tmp_path)
    output = tmp_path / "result.json"

    write_open_source_pairs_result(
        manifest,
        repositories,
        output,
        belief_revision="a" * 40,
        analyzer=_analyzer,
    )

    with pytest.raises(OpenSourcePairsError, match="already exists"):
        write_open_source_pairs_result(
            manifest,
            repositories,
            output,
            belief_revision="a" * 40,
            analyzer=_analyzer,
        )


def test_committed_open_source_pair_manifest_is_strictly_valid():
    root = Path(__file__).resolve().parents[1]
    payload = load_open_source_pairs_manifest(
        root / "benchmark_open_source_pairs" / "cases.json"
    )

    assert len(payload["cases"]) == 3
    assert {case["project"] for case in payload["cases"]} == {
        "pypa/setuptools",
        "ormar-orm/ormar",
        "Mayuri-Chan/pyrofork",
    }


def test_recovery_manifest_freezes_v1_cases_and_thresholds() -> None:
    root = Path(__file__).resolve().parents[1] / "benchmark_open_source_pairs"
    baseline = load_open_source_pairs_manifest(root / "cases.json")
    recovery = load_open_source_pairs_manifest(root / "cases-recovery-v2.json")

    assert recovery["cases"] == baseline["cases"]
    assert recovery["thresholds"] == baseline["thresholds"]
    assert recovery["corpus_id"] == "belief-open-source-pairs-public-recovery-v2"
    assert recovery["classification"]["role"] == "public_development_recovery"
    assert "post-development" in recovery["classification"]["claim_boundary"]
    assert recovery["classification"] != baseline["classification"]


def test_output_projection_ignores_revision_environment_and_durations(tmp_path):
    manifest, repositories = _fixture(tmp_path)
    first = evaluate_open_source_pairs_benchmark(
        manifest, repositories, belief_revision="a" * 40, analyzer=_analyzer,
    )
    second = evaluate_open_source_pairs_benchmark(
        manifest, repositories, belief_revision="b" * 40, analyzer=_analyzer,
    )
    second["execution_environment"]["python"]["version"] = "other-runtime"
    second["duration_seconds"] = 999.0

    assert first["projection_digest"] == second["projection_digest"]
    assert open_source_pairs_projection_digest(first) == open_source_pairs_projection_digest(second)
    assert first["deterministic_digest"] != second["deterministic_digest"]
    assert first["execution_environment"]["python"]["version"]
    assert isinstance(first["execution_environment"]["z3"]["import_available"], bool)


def test_output_projection_reads_legacy_v1_without_mutating_it(tmp_path):
    manifest, repositories = _fixture(tmp_path)
    current = evaluate_open_source_pairs_benchmark(
        manifest, repositories, belief_revision="a" * 40, analyzer=_analyzer,
    )
    legacy = deepcopy(current)
    legacy["schema_version"] = "belief.open_source_pairs_result.v1"
    legacy["runner_version"] = "open_source_pairs_static_v1"
    for key in ("projection_digest", "projection_version", "execution_environment"):
        legacy.pop(key)
    before = deepcopy(legacy)

    assert open_source_pairs_projection_digest(legacy) == current["projection_digest"]
    assert legacy == before


@pytest.mark.parametrize("field", ["cases", "thresholds", "metrics", "belief"])
def test_output_projection_preserves_observed_differences(tmp_path, field):
    manifest, repositories = _fixture(tmp_path)
    result = evaluate_open_source_pairs_benchmark(
        manifest, repositories, belief_revision="a" * 40, analyzer=_analyzer,
    )
    changed = deepcopy(result)
    if field == "cases":
        changed[field][0]["fixed_warning_false_positive"] = True
    elif field == "thresholds":
        changed[field]["minimum_paired_discrimination_rate"] = 0.5
    elif field == "metrics":
        changed[field]["analysis_error_count"] = 1
    else:
        changed[field]["analysis_options"]["max_files"] += 1
    assert open_source_pairs_projection_digest(changed) != result["projection_digest"]


def test_output_projection_rejects_unknown_or_incomplete_schema():
    with pytest.raises(OpenSourcePairsError, match="unsupported"):
        open_source_pairs_projection_digest({"schema_version": "unknown"})
    with pytest.raises(OpenSourcePairsError, match="incomplete"):
        open_source_pairs_projection_digest({"schema_version": "belief.open_source_pairs_result.v1"})


def test_environment_records_missing_z3_without_claiming_solver_use(monkeypatch):
    from belief import logic_ir
    from belief.benchmark import open_source_pairs

    def missing(_distribution):
        raise open_source_pairs.PackageNotFoundError

    monkeypatch.setattr(open_source_pairs, "distribution_version", missing)
    monkeypatch.setattr(logic_ir, "Z3_AVAILABLE", False)
    environment = open_source_pairs._execution_environment()
    assert environment["z3"] == {
        "distribution": "z3-solver", "installed_version": None,
        "import_available": False, "runtime_version": None,
    }


def test_pair_observability_does_not_change_detection_projection(tmp_path):
    manifest, repositories = _fixture(tmp_path)
    plain = evaluate_open_source_pairs_benchmark(manifest, repositories, belief_revision="a" * 40, analyzer=_analyzer, clock=lambda: 0.0)

    def annotated(root, options):
        result = _analyzer(root, options)
        result["audit_cases"][0]["structured_dataflow"] = {"guard_rejections": [{"guard_id": "g1", "file": "src/app.py", "line": 3, "sink_line": 4, "reason": "root_trust_unknown"}]}
        result["dataflow_summaries"] = {"src/app.py": {"analysis_statistics": {"dataflow_nodes_visited": 7, "path_binding_nodes_visited": 2}}}
        return result

    observed = evaluate_open_source_pairs_benchmark(manifest, repositories, belief_revision="a" * 40, analyzer=annotated, clock=lambda: 0.0)
    assert observed["cases"] == plain["cases"]
    assert observed["projection_digest"] == plain["projection_digest"]
    assert observed["deterministic_digest"] != plain["deterministic_digest"]
    assert len(observed["observability"]["analyses"]) == 4
    sample = observed["observability"]["analyses"][0]
    assert sample["guard_rejection_occurrences"] == {"root_trust_unknown": 1}
    assert sample["analysis_statistics_by_file"]["src/app.py"]["dataflow_nodes_visited"] == 7


def test_pair_observability_reports_truncations_per_file(tmp_path):
    manifest, repositories = _fixture(tmp_path)

    def truncated(root, options):
        result = _analyzer(root, options)
        result["diagnostics"] = [{"code": "analysis_truncated_max_nodes", "file": "src/app.py", "line": 4}, {"code": "analysis_truncated_max_depth", "file": "src/app.py", "line": 3}]
        return result

    result = evaluate_open_source_pairs_benchmark(manifest, repositories, belief_revision="a" * 40, analyzer=truncated)
    assert result["observability"]["analyses"][0]["truncations_by_file"] == {"src/app.py": {"analysis_truncated_max_nodes": 1, "analysis_truncated_max_depth": 1}}


def test_observability_collection_error_is_visible_without_rewriting_detector_result(tmp_path, monkeypatch):
    from belief.benchmark import open_source_pairs
    manifest, repositories = _fixture(tmp_path)

    def broken(*args):
        raise RuntimeError("synthetic diagnostic failure")

    monkeypatch.setattr(open_source_pairs, "_analysis_observability", broken)
    result = evaluate_open_source_pairs_benchmark(manifest, repositories, belief_revision="a" * 40, analyzer=_analyzer)
    assert result["status"] == "passed"
    assert "synthetic diagnostic failure" in result["observability"]["analyses"][0]["collection_error"]
