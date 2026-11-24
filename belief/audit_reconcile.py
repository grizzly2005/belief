"""One audit case per sink: reconcile what several producers say about it.

Several producers describe the same operation (two pattern detectors, the
local dataflow, native detectors). Left alone they yield one case each, with
verdicts that can contradict one another on a single sink. Three rules apply
here, after the cases are built and before any presentation-level clustering:

R1. A guard found applicable on a sink holds for every case on that sink,
    whichever producer emitted the case.
R2. A case without a demonstrated flow is not a verdict of its own when it is
    only a step of a demonstrated flow in the same function: it is absorbed by
    the case of that flow and stays visible in its record.
R3. Cases are the same when their sink is the same: file, case type, sink
    position and operand role. Source and sink texts are not identity.

Nothing here creates evidence. A case keeps its identifier; merged members and
absorbed steps are listed in ``metadata["reconciliation"]`` so that no finding
disappears without a trace.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from typing import Any

from .audit_case import (
    AUDIT_CASE_STATUSES, AuditCase, merge_credit_assumptions, sort_audit_cases,
)

RECONCILIATION_SCHEMA_VERSION = "belief.audit_reconciliation.v1"
_FLOW_STEP_KINDS = frozenset({"source", "variable", "call", "sink"})
_MAX_GROUP_RECORDS = 64


@dataclass(frozen=True)
class OperationAnchor:
    """Where a producer anchored a finding that carries no flow of its own."""

    function: str
    line: int
    variables: tuple[str, ...] = ()


def sink_identity(case: AuditCase) -> tuple[Any, ...] | None:
    """Identity of a positioned sink, or ``None`` when the case has none."""
    flow = case.structured_dataflow if isinstance(case.structured_dataflow, Mapping) else {}
    sink = flow.get("sink") if isinstance(flow.get("sink"), Mapping) else {}
    line, column = sink.get("line"), sink.get("column")
    if type(line) is not int or line <= 0 or type(column) is not int or column < 0:
        return None
    model = case.metadata.get("api_model") if isinstance(case.metadata, Mapping) else None
    if not isinstance(model, Mapping):
        model = flow.get("api_model") if isinstance(flow.get("api_model"), Mapping) else {}
    return (
        _norm_path(sink.get("file") or case.file),
        case.case_type,
        line,
        column,
        str(model.get("canonical_name", "")),
        str(model.get("operand", "")),
    )


def reconcile_audit_cases(
    cases: Iterable[AuditCase],
    anchors: Mapping[str, OperationAnchor] | None = None,
) -> list[AuditCase]:
    """Apply R1-R3. ``anchors`` maps a flow-less case id to its operation."""
    anchors = anchors or {}
    ordered = sort_audit_cases(cases)
    groups: dict[tuple[Any, ...], list[AuditCase]] = {}
    unlocated: list[AuditCase] = []
    for case in ordered:
        identity = sink_identity(case)
        if identity is None:
            unlocated.append(case)
        else:
            groups.setdefault(identity, []).append(case)

    # R2: a flow-less operation that is a step of demonstrated flows.
    absorbed: dict[tuple[Any, ...], list[AuditCase]] = {}
    step_groups: dict[tuple[Any, ...], list[AuditCase]] = {}
    remaining: list[AuditCase] = []
    for case in unlocated:
        anchor = anchors.get(case.case_id)
        if anchor is None or anchor.line <= 0 or not anchor.function:
            remaining.append(case)
            continue
        covering = [
            identity
            for identity, members in groups.items()
            if identity[0] == _norm_path(case.file)
            and identity[1] == case.case_type
            and any(_flow_passes_through(member, anchor) for member in members)
        ]
        if covering:
            for identity in covering:
                absorbed.setdefault(identity, []).append(case)
            continue
        # R3 for operations no flow explains: one case per operation.
        key = (_norm_path(case.file), case.case_type, anchor.function, anchor.line)
        step_groups.setdefault(key, []).append(case)

    result = list(remaining)
    for identity, members in groups.items():
        result.append(
            _merge(members, identity=identity, absorbed=absorbed.get(identity, ()), anchors=anchors)
        )
    for key, members in step_groups.items():
        operation = {"file": key[0], "function": key[2], "line": key[3]}
        result.append(
            _merge(members, identity=None, absorbed=(), anchors=anchors, operation=operation)
        )
    return sort_audit_cases(result)


def _merge(
    members: list[AuditCase],
    *,
    identity: tuple[Any, ...] | None,
    absorbed: Iterable[AuditCase],
    anchors: Mapping[str, OperationAnchor],
    operation: Mapping[str, Any] | None = None,
) -> AuditCase:
    members = sort_audit_cases(members)
    absorbed = sort_audit_cases(absorbed)
    if len(members) == 1 and not absorbed:
        return members[0]
    statuses = {case.status for case in members}
    guarded = [case for case in members if _has_applicable_guard(case)]
    if identity is not None and guarded:
        status = "protected"  # R1
        candidates = guarded
    else:
        status = min(statuses, key=_status_rank)
        candidates = [case for case in members if case.status == status]
    representative = sort_audit_cases(candidates)[0]
    record: dict[str, Any] = {
        "schema_version": RECONCILIATION_SCHEMA_VERSION,
        "rule": "sink_identity" if identity is not None else "operation_identity",
        "merged_cases": [_member_record(case) for case in members[:_MAX_GROUP_RECORDS]],
        "merged_case_count": len(members),
    }
    if identity is not None:
        record["sink"] = {
            "file": identity[0],
            "line": identity[2],
            "column": identity[3],
            "api": identity[4],
            "operand": identity[5],
        }
    elif operation is not None:
        record["operation"] = dict(operation)
    if len(statuses) > 1:
        # Kept visible: a disagreement between producers is a measurement.
        record["status_conflict"] = {
            "statuses": sorted(statuses, key=_status_rank),
            "resolved_by": "applicable_guard" if identity is not None and guarded else "most_severe",
        }
    if absorbed:
        record["absorbed_steps"] = [
            {
                **_member_record(case),
                "line": anchors[case.case_id].line,
                "variables": list(anchors[case.case_id].variables),
            }
            for case in absorbed[:_MAX_GROUP_RECORDS]
        ]
        record["absorbed_step_count"] = len(absorbed)
    # P2/P3: the merged case keeps every credit assumption of its members.
    representative = merge_credit_assumptions(representative, members)
    return replace(
        representative,
        metadata={**representative.metadata, "reconciliation": record},
    )


def _has_applicable_guard(case: AuditCase) -> bool:
    return (
        case.status == "protected"
        and bool(case.guarantees or case.sanitizers)
        and not case.missing_guarantees
    )


def _flow_passes_through(case: AuditCase, anchor: OperationAnchor) -> bool:
    """The anchored operation is the sink or an earlier step of this flow."""
    flow = case.structured_dataflow if isinstance(case.structured_dataflow, Mapping) else {}
    if not _same_function(flow.get("function_context"), anchor.function):
        return False
    nodes = [node for node in flow.get("ordered_nodes") or () if isinstance(node, Mapping)]
    steps = [node for node in nodes if node.get("kind") in _FLOW_STEP_KINDS]
    if not any(node.get("line") == anchor.line for node in steps):
        return False
    if not anchor.variables:
        return True
    names = {
        str(node.get(key) or "")
        for node in steps
        if node.get("kind") != "sink"
        for key in ("variable", "expression")
    }
    return any(variable in names for variable in anchor.variables)


def _member_record(case: AuditCase) -> dict[str, Any]:
    return {
        "case_id": case.case_id,
        "status": case.status,
        "rule_id": case.rule_id,
        "confidence": case.confidence,
        "finding_fingerprint": case.related_finding_fingerprint,
    }


def _status_rank(status: str) -> int:
    return AUDIT_CASE_STATUSES.index(status) if status in AUDIT_CASE_STATUSES else 99


def _function_key(name: Any) -> str:
    return str(name or "").replace("::", ".").strip(".")


def _same_function(left: Any, right: Any) -> bool:
    # Same tolerance as the dataflow attachment: a producer may name a method
    # without its class, never a different function.
    left, right = _function_key(left), _function_key(right)
    if not left or not right:
        return False
    if "." in left and "." in right:
        return left == right
    return left == right or left.endswith("." + right) or right.endswith("." + left)


def _norm_path(path: Any) -> str:
    return str(path or "").replace("\\", "/").lower()


__all__ = [
    "RECONCILIATION_SCHEMA_VERSION",
    "OperationAnchor",
    "reconcile_audit_cases",
    "sink_identity",
]
