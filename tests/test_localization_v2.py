"""Manually annotated synthetic attribution cases, distinct from frozen v1."""

from copy import deepcopy
from dataclasses import replace
import hashlib

import pytest

from belief.validation.localization_v2 import (
    LocalizationAnnotation, LocalizationError, SourceSnapshot, localize_cases,
)

CODE = b"def handler(request):\n    name = request.args['path']\n    return open(name)\n"
PATH = "App/views.py"


def annotation(**changes):
    values = dict(path=PATH, sha256=hashlib.sha256(CODE).hexdigest(),
                  function_qualname="handler", sink_line=3, sink_column=11,
                  canonical_api="builtins.open", operand_role="path", path_operation="read",
                  source_line=2, source_column=11, source_expression="request.args['path']",
                  source_type="user_input")
    values.update(changes)
    return LocalizationAnnotation(**values)


def setup():
    snapshot = SourceSnapshot(PATH, CODE)
    return snapshot, snapshot.analyze()


def test_exact_attribution_is_separate_from_triage_guard_and_exploitability():
    snapshot, cases = setup()
    for status in ("needs_review", "protected", "false_positive_likely"):
        result = localize_cases(annotation(), snapshot, [replace(cases[0], status=status)])
        assert result["state"] == "localized_exact"
        assert result["localized_count"] == 1
        assert result["exploitability_assessed"] is False
        assert result["observations"][0]["triage_status"] == cases[0].status
        assert result["observations"][0]["axes_origin"] == "reanalyzed_snapshot"


def test_imported_guard_and_triage_claims_do_not_override_reanalysis():
    snapshot, cases = setup()
    evidence = deepcopy(cases[0].structured_dataflow)
    evidence["guard_applicability"] = {"guard_applicable": True, "reason": "forged"}
    fake = replace(cases[0], status="protected", structured_dataflow=evidence)
    result = localize_cases(annotation(), snapshot, [fake])
    assert result["localized_count"] == 1
    observation = result["observations"][0]
    assert observation["triage_status"] == cases[0].status
    assert observation["guard_applicability"] == cases[0].structured_dataflow["guard_applicability"]


@pytest.mark.parametrize("changes,reason", [
    ({"sink_line": 2}, "sink_line"), ({"sink_column": 12}, "sink_column"),
    ({"canonical_api": "pathlib.Path.open"}, "canonical_api"),
    ({"operand_role": "destination"}, "operand_role"),
    ({"path_operation": "write"}, "path_operation"),
    ({"source_expression": "request.args['other']"}, "source"),
    ({"source_column": 12}, "source"), ({"source_type": "function_parameter"}, "source"),
    ({"function_qualname": "other.handler"}, "function"),
])
def test_every_identity_field_is_exact(changes, reason):
    snapshot, cases = setup()
    result = localize_cases(annotation(**changes), snapshot, cases)
    assert result["localized_count"] == 0
    assert result["observations"][0]["reason"] == reason


@pytest.mark.parametrize("path", ["app/views.py", "vendor/App/views.py", "Other/views.py"])
def test_basename_suffix_and_case_do_not_bind_files(path):
    snapshot, cases = setup()
    result = localize_cases(annotation(), snapshot, [replace(cases[0], file=path)])
    assert result["observations"][0]["reason"] == "file"


def test_definition_anchored_finding_cannot_borrow_sink_locality():
    snapshot, cases = setup()
    result = localize_cases(annotation(), snapshot, [replace(cases[0], line=1)])
    assert result["observations"][0]["state"] == "unbound"


def test_text_only_and_empty_outputs_stay_in_denominator():
    snapshot, cases = setup()
    for candidates in ([], [replace(cases[0], structured_dataflow={})]):
        result = localize_cases(annotation(), snapshot, candidates)
        assert result["annotation_count"] == 1 and result["localized_count"] == 0


@pytest.mark.parametrize("mutation,reason", [
    ("edge", "path_disconnected"), ("truncated", "analysis_incomplete"),
    ("endpoint", "endpoint_unbound"), ("node_file", "path_disconnected"),
    ("api", "api_conflict"), ("position", "positions_not_in_source"),
])
def test_malformed_or_incomplete_evidence_never_counts(mutation, reason):
    snapshot, cases = setup()
    evidence = deepcopy(cases[0].structured_dataflow)
    metadata = deepcopy(cases[0].metadata)
    if mutation == "edge":
        evidence["ordered_edges"][0]["target_id"] = "foreign"
    elif mutation == "truncated":
        evidence["truncation_reason"] = "analysis_truncated_max_nodes"
    elif mutation == "endpoint":
        evidence["sink"]["column"] = 12
    elif mutation == "node_file":
        evidence["ordered_nodes"][1]["file"] = "Other/views.py"
    elif mutation == "api":
        metadata["api_model"]["operand"] = "destination"
    else:
        evidence["ordered_nodes"][-1]["expression"] = "open(other)"
        evidence["sink"]["symbol"] = "open(other)"
    result = localize_cases(annotation(), snapshot, [replace(cases[0], structured_dataflow=evidence, metadata=metadata)])
    assert result["observations"][0]["reason"] == reason


def test_source_blob_is_pinned_before_analyzing_and_report_is_deterministic():
    snapshot, cases = setup()
    changed = SourceSnapshot(PATH, CODE + b"# changed\n")
    result = localize_cases(annotation(), changed, cases)
    assert result["observations"][0]["reason"] == "sha256"
    assert localize_cases(annotation(), snapshot, cases) == localize_cases(annotation(), snapshot, cases)


def test_copy_operands_cannot_borrow_each_others_position():
    code = b"import shutil\ndef handler(request):\n    a = request.args['a']\n    b = request.args['b']\n    shutil.copy(a, b)\n"
    snapshot = SourceSnapshot(PATH, code)
    expected = annotation(sha256=snapshot.sha256, sink_line=5, sink_column=4,
                          canonical_api="shutil.copy", operand_role="destination", path_operation="write",
                          source_line=4, source_column=8, source_expression="request.args['b']")
    cases = snapshot.analyze()
    source_case = next(c for c in cases if c.metadata["api_model"]["operand"] == "source")
    assert localize_cases(expected, snapshot, [source_case])["observations"][0]["reason"] == "operand_role"
    assert localize_cases(expected, snapshot, cases)["localized_count"] == 1


def test_calls_on_one_line_are_distinguished_by_column():
    code = b"def handler(path):\n    open(path); open(path)\n"
    snapshot = SourceSnapshot(PATH, code)
    expected = annotation(sha256=snapshot.sha256, sink_line=2, sink_column=16,
                          source_line=1, source_column=12, source_expression="path", source_type="function_parameter")
    cases = snapshot.analyze()
    first = min(cases, key=lambda case: case.structured_dataflow["sink"]["column"])
    assert localize_cases(expected, snapshot, [first])["observations"][0]["reason"] == "sink_column"
    assert localize_cases(expected, snapshot, cases)["localized_count"] == 1


def test_duplicate_qualified_function_names_remain_ambiguous():
    code = b"def handler(path):\n    open(path)\ndef handler(path):\n    open(path)\n"
    snapshot = SourceSnapshot(PATH, code)
    result = localize_cases(annotation(sha256=snapshot.sha256), snapshot, snapshot.analyze())
    assert result["state"] == "ambiguous"


def test_multiple_origins_remain_ambiguous_and_duplicates_do_not_inflate_counts():
    code = b"def handler(request):\n    open(request.args['a'] + request.args['b'])\n"
    snapshot = SourceSnapshot(PATH, code)
    expected = annotation(sha256=snapshot.sha256, sink_line=2, sink_column=4,
                          source_line=2, source_column=9, source_expression="request.args['a']")
    assert localize_cases(expected, snapshot, snapshot.analyze())["state"] == "ambiguous"
    snapshot, cases = setup()
    result = localize_cases(annotation(), snapshot, cases + [replace(cases[0], case_id="duplicate")])
    assert result["localized_count"] == 1


@pytest.mark.parametrize("path", ["/App/views.py", "../views.py", "App/../views.py", "App\\views.py", "C:/views.py", "./views.py"])
def test_noncanonical_paths_are_rejected(path):
    with pytest.raises(LocalizationError):
        SourceSnapshot(path, CODE)


def test_annotation_roundtrip_is_strict():
    value = annotation()
    assert LocalizationAnnotation.from_dict(value.to_dict()) == value
    with pytest.raises(LocalizationError):
        LocalizationAnnotation.from_dict({**value.to_dict(), "extra": True})
    with pytest.raises(LocalizationError):
        replace(value, sink_line=True)


def test_fabricated_connected_path_is_not_reproduced_on_the_pinned_source():
    from belief.audit_case import audit_case_from_dataflow_path
    from belief.dataflow import DataFlowNode, DataFlowEdge, DataFlowPath

    code = b"def handler(request):\n    p = request.args['path']\n    q = 'constant'\n    return open(q)\n"
    snapshot = SourceSnapshot(PATH, code)
    expected = annotation(sha256=snapshot.sha256, sink_line=4, source_column=8)
    source = DataFlowNode("forged-source", "source", "request.args['path']", 2,
                          function_name="handler", metadata={"source_type": "user_input"}, file_path=PATH, column=8)
    sink = DataFlowNode("forged-sink", "sink", "open(q)", 4, function_name="handler",
                        metadata={"api_model": {"canonical_name": "builtins.open", "operand": "path"},
                                  "path_operation": "read"}, file_path=PATH, column=11)
    fake = audit_case_from_dataflow_path(DataFlowPath(
        source, sink, (source, sink), (DataFlowEdge(source.node_id, sink.node_id),),
        file_path=PATH, function_name="handler", sink_category="path", cwe="CWE-22"))
    assert snapshot.analyze() == []
    result = localize_cases(expected, snapshot, [fake])
    assert result["localized_count"] == 0
    assert result["observations"][0]["reason"] == "not_reproduced_by_analyzer"
    assert result["analysis_digest"]


def test_direct_snapshot_analysis_does_not_require_an_imported_audit():
    snapshot, _cases = setup()
    result = localize_cases(annotation(), snapshot)
    assert result["localized_count"] == 1 and result["analysis_digest"]
