"""One audit case per sink (D3, rules R1-R3); synthetic cases and sources only."""

from __future__ import annotations

import itertools
from pathlib import Path

import pytest

from belief.audit_case import AuditCase
from belief.audit_reconcile import (
    RECONCILIATION_SCHEMA_VERSION,
    OperationAnchor,
    reconcile_audit_cases,
    sink_identity,
)

_GUARD = "path.is_within_store == true"


def _case(
    case_id: str,
    status: str = "actionable",
    *,
    sink: tuple[int, int] | None = None,
    rule_id: str = "CWE-22",
    confidence: float = 0.8,
    guarded: bool = False,
    function: str = "view",
    steps: tuple[tuple[int, str], ...] = (),
    operand: str = "path",
    case_type: str = "path_traversal_possible",
    file: str = "app.py",
) -> AuditCase:
    flow: dict = {}
    metadata: dict = {}
    if sink is not None:
        nodes = [
            {"kind": "variable", "line": line, "expression": name, "variable": name}
            for line, name in steps
        ]
        nodes.append({"kind": "guarantee", "line": sink[0] - 1, "expression": _GUARD})
        nodes.append({"kind": "sink", "line": sink[0], "expression": "open(dest)"})
        flow = {
            "sink": {"file": file, "line": sink[0], "column": sink[1]},
            "function_context": function,
            "ordered_nodes": nodes,
        }
        metadata = {"api_model": {"canonical_name": "builtins.open", "operand": operand}}
    return AuditCase(
        case_id=case_id,
        case_type=case_type,
        status=status,
        review_priority="high",
        confidence=confidence,
        severity="high",
        file=file,
        line=10,
        rule_id=rule_id,
        cwe="CWE-22",
        guarantees=(_GUARD,) if guarded else (),
        missing_guarantees=() if guarded else ("store boundary proof",),
        related_finding_fingerprint="fp_" + case_id,
        structured_dataflow=flow,
        metadata=metadata,
    )


def _record(case: AuditCase) -> dict:
    return case.metadata["reconciliation"]


def test_two_producers_on_one_sink_become_one_case():
    strong = _case("case_a", sink=(20, 9), confidence=0.88)
    weak = _case("case_b", sink=(20, 9), confidence=0.78, rule_id="")
    (merged,) = reconcile_audit_cases([weak, strong])
    assert merged.case_id == "case_a"  # the identifier of the representative is kept
    record = _record(merged)
    assert record["schema_version"] == RECONCILIATION_SCHEMA_VERSION
    assert record["rule"] == "sink_identity"
    assert record["sink"] == {
        "file": "app.py", "line": 20, "column": 9, "api": "builtins.open", "operand": "path",
    }
    assert [item["case_id"] for item in record["merged_cases"]] == ["case_a", "case_b"]
    assert {item["finding_fingerprint"] for item in record["merged_cases"]} == {
        "fp_case_a", "fp_case_b",
    }
    assert "status_conflict" not in record


@pytest.mark.parametrize(
    "other",
    [
        {"sink": (20, 9), "operand": "destination"},  # two operands of one call
        {"sink": (20, 31)},  # two calls on one line
        {"sink": (21, 9)},
        {"sink": (20, 9), "case_type": "arbitrary_file_write_possible"},
        {"sink": (20, 9), "file": "other.py"},
    ],
)
def test_distinct_sinks_are_never_merged(other):
    cases = [_case("case_a", sink=(20, 9)), _case("case_b", **other)]
    reconciled = reconcile_audit_cases(cases)
    assert sorted(case.case_id for case in reconciled) == ["case_a", "case_b"]
    assert all("reconciliation" not in case.metadata for case in reconciled)


def test_an_applicable_guard_on_the_sink_holds_for_every_producer():
    guarded = _case("case_a", "protected", sink=(20, 9), guarded=True, confidence=0.78)
    unaware = _case("case_b", "actionable", sink=(20, 9), confidence=0.88)
    (merged,) = reconcile_audit_cases([unaware, guarded])
    assert merged.status == "protected" and merged.case_id == "case_a"
    assert merged.guarantees == (_GUARD,)
    assert _record(merged)["status_conflict"] == {
        "statuses": ["actionable", "protected"],
        "resolved_by": "applicable_guard",
    }


def test_disagreement_without_a_guard_resolves_to_the_most_severe_status():
    softened = _case("case_a", "needs_review", sink=(20, 9), confidence=0.9)
    actionable = _case("case_b", "actionable", sink=(20, 9), confidence=0.5)
    (merged,) = reconcile_audit_cases([softened, actionable])
    assert merged.status == "actionable" and merged.case_id == "case_b"
    assert _record(merged)["status_conflict"]["resolved_by"] == "most_severe"


def test_a_protected_status_without_a_guard_does_not_override_an_actionable_one():
    # "protected" here comes from something else than a guard on this sink.
    unexplained = _case("case_a", "protected", sink=(20, 9))
    actionable = _case("case_b", "actionable", sink=(20, 9))
    (merged,) = reconcile_audit_cases([unexplained, actionable])
    assert merged.status == "actionable"


def test_a_step_of_a_demonstrated_flow_is_absorbed_by_the_case_of_that_flow():
    flow = _case("case_flow", "protected", sink=(20, 9), guarded=True, steps=((16, "name"), (17, "dest")))
    step = _case("case_step", "actionable")
    anchors = {"case_step": OperationAnchor("view", 17, ("name",))}
    (merged,) = reconcile_audit_cases([step, flow], anchors)
    assert merged.case_id == "case_flow" and merged.status == "protected"
    record = _record(merged)
    assert record["absorbed_step_count"] == 1
    assert record["absorbed_steps"][0] | {"confidence": 0} == {
        "case_id": "case_step",
        "status": "actionable",
        "rule_id": "CWE-22",
        "confidence": 0,
        "finding_fingerprint": "fp_case_step",
        "line": 17,
        "variables": ["name"],
    }


def test_an_absorbed_step_never_softens_an_actionable_flow():
    flow = _case("case_flow", "actionable", sink=(20, 9), steps=((17, "dest"),))
    step = _case("case_step", "protected")
    anchors = {"case_step": OperationAnchor("view", 17)}
    (merged,) = reconcile_audit_cases([step, flow], anchors)
    assert merged.status == "actionable"


@pytest.mark.parametrize(
    "anchor",
    [
        None,  # the producer gave no operation
        OperationAnchor("other_view", 17, ("name",)),  # another function
        OperationAnchor("view", 12, ("name",)),  # a line the flow does not cross
        OperationAnchor("view", 17, ("unrelated",)),  # a value the flow does not carry
        OperationAnchor("view", 19, ("name",)),  # the guard line is not a flow step
        OperationAnchor("", 17, ("name",)),
        OperationAnchor("view", 0, ("name",)),
    ],
)
def test_a_flowless_case_that_no_flow_explains_keeps_its_own_verdict(anchor):
    flow = _case("case_flow", "protected", sink=(20, 9), guarded=True, steps=((16, "name"), (17, "dest")))
    step = _case("case_step", "actionable")
    anchors = {"case_step": anchor} if anchor is not None else {}
    reconciled = reconcile_audit_cases([step, flow], anchors)
    assert {case.case_id: case.status for case in reconciled} == {
        "case_flow": "protected",
        "case_step": "actionable",
    }


def test_a_step_shared_by_two_flows_is_recorded_on_both():
    read = _case("case_read", sink=(20, 9), steps=((17, "dest"),))
    write = _case("case_write", sink=(22, 9), steps=((17, "dest"),))
    step = _case("case_step")
    reconciled = reconcile_audit_cases([read, write, step], {"case_step": OperationAnchor("view", 17)})
    assert sorted(case.case_id for case in reconciled) == ["case_read", "case_write"]
    assert all(_record(case)["absorbed_step_count"] == 1 for case in reconciled)


def test_two_producers_on_one_unexplained_operation_become_one_case():
    cases = [_case("case_a", confidence=0.88), _case("case_b", confidence=0.78), _case("case_c")]
    anchors = {
        "case_a": OperationAnchor("view", 17, ("name",)),
        "case_b": OperationAnchor("view", 17, ("name",)),
        "case_c": OperationAnchor("view", 30, ("name",)),
    }
    reconciled = reconcile_audit_cases(cases, anchors)
    assert sorted(case.case_id for case in reconciled) == ["case_a", "case_c"]
    record = _record(next(case for case in reconciled if case.case_id == "case_a"))
    assert record["rule"] == "operation_identity"
    assert record["operation"] == {"file": "app.py", "function": "view", "line": 17}


def test_reconciliation_is_deterministic_idempotent_and_serializable():
    cases = [
        _case("case_a", "protected", sink=(20, 9), guarded=True, steps=((17, "dest"),)),
        _case("case_b", "actionable", sink=(20, 9), rule_id=""),
        _case("case_c", "actionable", sink=(30, 4)),
        _case("case_d"),
        _case("case_e"),
    ]
    anchors = {"case_d": OperationAnchor("view", 17), "case_e": OperationAnchor("view", 40)}
    expected = [case.to_dict() for case in reconcile_audit_cases(cases, anchors)]
    for permutation in itertools.permutations(cases):
        assert [c.to_dict() for c in reconcile_audit_cases(permutation, anchors)] == expected
    once = reconcile_audit_cases(cases, anchors)
    assert [case.to_dict() for case in reconcile_audit_cases(once, anchors)] == expected
    assert [AuditCase.from_dict(item).to_dict() for item in expected] == expected


def test_a_case_without_a_positioned_sink_has_no_sink_identity():
    assert sink_identity(_case("case_a")) is None
    assert sink_identity(_case("case_a", sink=(20, 9))) == (
        "app.py", "path_traversal_possible", 20, 9, "builtins.open", "path",
    )


_SOURCE = """import os
from flask import Flask, request

app = Flask(__name__)
BASE = "/srv/files"


@app.route("/f")
def view():
    name = request.args.get("name")
    dest = os.path.realpath(os.path.join(BASE, name))
{guard}    with open(dest, "rb") as handle:
        return handle.read()
"""
_CONTAINED = '    if os.path.commonpath([BASE, dest]) != BASE:\n        return "forbidden", 403\n'


def _scan(tmp_path: Path, guard: str):
    from belief.static_analysis_pipeline import StaticAnalysisOptions, analyze_static_target

    (tmp_path / "app.py").write_text(_SOURCE.format(guard=guard), encoding="utf-8")
    options = StaticAnalysisOptions(
        selected_categories=frozenset({"security", "taint"}),
        include_hypotheses=True,
        include_guarantees=True,
        include_dataflow=True,
        include_audit_cases=True,
        audit_mode=True,
    )
    return analyze_static_target(tmp_path, options)


@pytest.mark.parametrize(("guard", "status"), [(_CONTAINED, "protected"), ("", "actionable")])
def test_the_scan_reports_one_path_case_per_sink_with_one_verdict(tmp_path, guard, status):
    result = _scan(tmp_path, guard)
    cases = [case for case in result.audit_cases if case.case_type.startswith("path_traversal")]
    assert [case.status for case in cases] == [status]
    record = _record(cases[0])
    assert record["merged_case_count"] == 2  # both pattern producers reported the sink
    assert record["absorbed_step_count"] == 2  # and both reported the path construction
    assert {item["status"] for item in record["absorbed_steps"]} == {"actionable"}


def test_per_finding_cases_remain_available_for_diagnosis(tmp_path):
    from belief.audit_case import build_audit_cases

    result = _scan(tmp_path, _CONTAINED)
    findings = [record.finding for record in result.records]
    raw = [
        case
        for case in build_audit_cases(findings, reconcile=False)
        if case.case_type.startswith("path_traversal")
    ]
    assert sorted(case.status for case in raw) == ["actionable", "actionable", "protected", "protected"]
    reconciled = [
        case
        for case in build_audit_cases(findings)
        if case.case_type.startswith("path_traversal")
    ]
    assert [case.status for case in reconciled] == ["protected"]
