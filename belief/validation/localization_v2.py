"""Exact, separately versioned static attribution; never an exploitation score.

The caller supplies annotations frozen before the observations. This module
does not import the historical benchmark or infer labels from scanner output.
"""

from __future__ import annotations

import ast
import hashlib
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any, Iterable, Mapping

from belief.audit_case import AuditCase, STRUCTURED_DATAFLOW_SCHEMA_VERSION
from belief.json_contracts import strict_json_dumps

LOCALIZATION_SCHEMA_VERSION = "belief.localization.v2"
LOCALIZATION_ORACLE_SCHEMA_VERSION = "belief.localization_oracle.v2"
MAX_SOURCE_BYTES = 2 * 1024 * 1024
MAX_AST_NODES = 32768


class LocalizationError(ValueError):
    """An annotation or pinned source is invalid."""


def _text(value: Any, field: str) -> str:
    if (not isinstance(value, str) or not value or value != value.strip()
            or len(value) > 2048 or any(ord(c) < 32 for c in value)):
        raise LocalizationError(f"invalid {field}")
    return value


def canonical_path(value: str) -> str:
    _text(value, "path")
    path = PurePosixPath(value)
    if (path.is_absolute() or "\\" in value or ":" in value
            or ".." in path.parts or path.as_posix() != value or value == "."):
        raise LocalizationError("path must be canonical, relative, case-sensitive POSIX")
    return value


def _position(value: Any, field: str, minimum: int) -> int:
    if type(value) is not int or value < minimum:
        raise LocalizationError(f"invalid {field}")
    return value


def _object(value: Any, fields: set[str], field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or set(value) != fields:
        raise LocalizationError(f"invalid fields in {field}")
    return value


@dataclass(frozen=True)
class SourceSnapshot:
    """One path/byte tuple used unchanged for analysis and comparison."""

    path: str
    content: bytes

    def __post_init__(self):
        canonical_path(self.path)
        if not isinstance(self.content, bytes) or len(self.content) > MAX_SOURCE_BYTES:
            raise LocalizationError("invalid or oversized source bytes")
        try:
            self.content.decode("utf-8", errors="strict")
        except UnicodeError as exc:
            raise LocalizationError("v2 source must be UTF-8") from exc

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.content).hexdigest()

    @property
    def text(self) -> str:
        return self.content.decode("utf-8")

    def analyze(self) -> list[AuditCase]:
        """Analyze these exact bytes as data; no target module is imported."""
        from belief.audit_case import audit_case_from_dataflow_path
        from belief.dataflow import analyze_source_dataflow

        return [audit_case_from_dataflow_path(path) for path in
                analyze_source_dataflow(self.text, self.path).paths]


@dataclass(frozen=True)
class LocalizationAnnotation:
    path: str
    sha256: str
    function_qualname: str
    sink_line: int
    sink_column: int
    canonical_api: str
    operand_role: str
    path_operation: str
    source_line: int
    source_column: int
    source_expression: str
    source_type: str

    def __post_init__(self):
        canonical_path(self.path)
        if not isinstance(self.sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", self.sha256):
            raise LocalizationError("sha256 must be lowercase SHA-256")
        for field in ("function_qualname", "canonical_api", "operand_role", "path_operation",
                      "source_expression", "source_type"):
            _text(getattr(self, field), field)
        for field in ("sink_line", "source_line"):
            _position(getattr(self, field), field, 1)
        for field in ("sink_column", "source_column"):
            _position(getattr(self, field), field, 0)

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> LocalizationAnnotation:
        data = _object(value, {"path", "sha256", "function_qualname", "sink", "source"}, "annotation")
        sink = _object(data["sink"], {"line", "column", "canonical_api", "operand_role", "path_operation"}, "sink")
        source = _object(data["source"], {"line", "column", "expression", "source_type"}, "source")
        return cls(data["path"], data["sha256"], data["function_qualname"],
                   sink["line"], sink["column"], sink["canonical_api"], sink["operand_role"],
                   sink["path_operation"], source["line"], source["column"],
                   source["expression"], source["source_type"])

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path, "sha256": self.sha256, "function_qualname": self.function_qualname,
            "sink": {"line": self.sink_line, "column": self.sink_column,
                     "canonical_api": self.canonical_api, "operand_role": self.operand_role,
                     "path_operation": self.path_operation},
            "source": {"line": self.source_line, "column": self.source_column,
                       "expression": self.source_expression, "source_type": self.source_type},
        }


class _SourceIndex(ast.NodeVisitor):
    def __init__(self, snapshot: SourceSnapshot):
        self.text = snapshot.text
        try:
            tree = ast.parse(self.text)
        except (SyntaxError, ValueError, RecursionError) as exc:
            raise LocalizationError("source cannot be parsed") from exc
        if sum(1 for _ in ast.walk(tree)) > MAX_AST_NODES:
            raise LocalizationError("source AST exceeds node limit")
        self.context: list[str] = []
        self.functions: Counter[str] = Counter()
        self.endpoints: list[tuple[str, ast.AST]] = []
        try:
            self.visit(tree)
        except RecursionError as exc:
            raise LocalizationError("source AST exceeds depth limit") from exc

    def visit_ClassDef(self, node):
        self.context.append(node.name)
        self.generic_visit(node)
        self.context.pop()

    def visit_FunctionDef(self, node):
        self.context.append(node.name)
        self.functions[".".join(self.context)] += 1
        self.generic_visit(node)
        self.context.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def generic_visit(self, node):
        if isinstance(node, (ast.expr, ast.arg)):
            self.endpoints.append((".".join(self.context), node))
        super().generic_visit(node)

    def matches(self, node: Mapping[str, Any], function: str, *, sink: bool) -> bool:
        matches = []
        for context, candidate in self.endpoints:
            if (context != function or getattr(candidate, "lineno", None) != node.get("line")
                    or getattr(candidate, "col_offset", None) != node.get("column")
                    or (sink and not isinstance(candidate, ast.Call))):
                continue
            segment = ast.get_source_segment(self.text, candidate)
            if segment is not None and " ".join(segment.split()) == node.get("expression"):
                matches.append(candidate)
        return len(matches) == 1


def _endpoint_matches(endpoint: Any, node: Any) -> bool:
    return isinstance(endpoint, dict) and all(
        endpoint.get(key) == node.get(node_key)
        for key, node_key in (("file", "file"), ("line", "line"),
                              ("column", "column"), ("symbol", "expression"))
    )


def _compare(annotation: LocalizationAnnotation, snapshot: SourceSnapshot,
             case: AuditCase, index: _SourceIndex) -> tuple[str, str]:
    if case.file != annotation.path:
        return "mismatch", "file"
    evidence = case.structured_dataflow
    if not isinstance(evidence, dict) or evidence.get("schema_version") != STRUCTURED_DATAFLOW_SCHEMA_VERSION:
        return "not_comparable", "structured_evidence_missing"
    if evidence.get("rejection_reason") or evidence.get("truncation_reason"):
        return "not_comparable", "analysis_incomplete"
    if evidence.get("function_context") != annotation.function_qualname:
        return "mismatch", "function"
    if index.functions[annotation.function_qualname] != 1:
        return "ambiguous", "function_not_unique"
    nodes, edges = evidence.get("ordered_nodes"), evidence.get("ordered_edges")
    if (not isinstance(nodes, list) or not 2 <= len(nodes) <= MAX_AST_NODES
            or not all(isinstance(n, dict) for n in nodes)
            or not isinstance(edges, list) or len(edges) != len(nodes) - 1):
        return "not_comparable", "path_disconnected"
    ids = [node.get("id") for node in nodes]
    if (any(not isinstance(item, str) or not item for item in ids) or len(set(ids)) != len(ids)
            or any(node.get("file") != snapshot.path
                   or node.get("function_name") != annotation.function_qualname for node in nodes)
            or any(not isinstance(edge, dict) or edge.get("source_id") != ids[i]
                   or edge.get("target_id") != ids[i + 1] for i, edge in enumerate(edges))):
        return "not_comparable", "path_disconnected"
    first, last = nodes[0], nodes[-1]
    if any(type(node.get("line")) is not int or node["line"] < 1
           or type(node.get("column")) is not int or node["column"] < 0
           for node in (first, last)):
        return "not_comparable", "positions_not_in_source"
    if (first.get("kind") != "source" or last.get("kind") != "sink"
            or not _endpoint_matches(evidence.get("source"), first)
            or not _endpoint_matches(evidence.get("sink"), last)):
        return "not_comparable", "endpoint_unbound"
    if evidence.get("source_ambiguous") or len({n["id"] for n in nodes if n.get("kind") == "source"}) != 1:
        return "ambiguous", "multiple_sources"
    if type(case.line) is not int or case.line != last.get("line"):
        return "unbound", "finding_not_on_sink"
    if not index.matches(first, annotation.function_qualname, sink=False) or not index.matches(last, annotation.function_qualname, sink=True):
        return "not_comparable", "positions_not_in_source"
    for field, expected_value in (("line", annotation.sink_line), ("column", annotation.sink_column)):
        if last.get(field) != expected_value:
            return "mismatch", "sink_" + field
    metadata = last.get("metadata")
    if not isinstance(metadata, dict):
        return "not_comparable", "api_missing"
    api = metadata.get("api_model")
    if not isinstance(api, dict) or not api:
        return "not_comparable", "api_missing"
    if not isinstance(case.metadata, dict) or case.metadata.get("api_model") != api:
        return "not_comparable", "api_conflict"
    for key, value, reason in (("canonical_name", annotation.canonical_api, "canonical_api"),
                               ("operand", annotation.operand_role, "operand_role")):
        if api.get(key) != value:
            return "mismatch", reason
    if metadata.get("path_operation") != annotation.path_operation:
        return "mismatch", "path_operation"
    first_metadata = first.get("metadata")
    if not isinstance(first_metadata, dict):
        return "not_comparable", "source_type_missing"
    if ((first.get("line"), first.get("column"), first.get("expression"), first_metadata.get("source_type"))
            != (annotation.source_line, annotation.source_column,
                annotation.source_expression, annotation.source_type)):
        return "mismatch", "source"
    return "localized_exact", "all_identity_fields_match"


def _path_signature(case: AuditCase) -> str:
    evidence = case.structured_dataflow
    fields = ("source", "sink", "function_context", "ordered_nodes", "ordered_edges",
              "source_ambiguous", "rejection_reason", "truncation_reason")
    return strict_json_dumps({key: evidence.get(key) for key in fields},
                             sort_keys=True, separators=(",", ":"))


def localize_cases(annotation: LocalizationAnnotation, snapshot: SourceSnapshot,
                   cases: Iterable[AuditCase] | None = None) -> dict[str, Any]:
    """Return a denominator-preserving observation for one pre-frozen label."""
    if not isinstance(annotation, LocalizationAnnotation) or not isinstance(snapshot, SourceSnapshot):
        raise LocalizationError("typed annotation and source snapshot required")
    observations = []
    analysis_digest = None
    if snapshot.path != annotation.path:
        observations = [{"state": "mismatch", "reason": "file"}]
    elif snapshot.sha256 != annotation.sha256:
        observations = [{"state": "mismatch", "reason": "sha256"}]
    else:
        try:
            index = _SourceIndex(snapshot)
        except LocalizationError:
            observations = [{"state": "not_comparable", "reason": "source_parse_or_limit"}]
        else:
            actual_cases = snapshot.analyze()
            actual_by_signature = {_path_signature(case): case for case in actual_cases}
            actual_signatures = set(actual_by_signature)
            analysis_digest = hashlib.sha256(strict_json_dumps(
                sorted(actual_signatures), separators=(",", ":"),
            ).encode("utf-8")).hexdigest()
            for count, case in enumerate(actual_cases if cases is None else cases):
                if count >= 4096:
                    observations = [{"state": "not_comparable", "reason": "case_limit"}]
                    break
                if not isinstance(case, AuditCase):
                    raise LocalizationError("cases must contain AuditCase values")
                state, reason = _compare(annotation, snapshot, case, index)
                actual_case = (actual_by_signature.get(_path_signature(case))
                               if isinstance(case.structured_dataflow, dict) else None)
                if state == "localized_exact" and actual_case is None:
                    state, reason = "not_comparable", "not_reproduced_by_analyzer"
                observations.append({"case_id": case.case_id, "state": state, "reason": reason,
                                     "triage_status": actual_case.status if actual_case else None,
                                     "guard_applicability": (actual_case.structured_dataflow.get("guard_applicability", {})
                                         if actual_case else {}),
                                     "axes_origin": "reanalyzed_snapshot" if actual_case else "unavailable"})
    matched = sorted({item["case_id"] for item in observations if item["state"] == "localized_exact"})
    # Different IDs with the same full mechanism are duplicates, not extra successes.
    state = "localized_exact" if matched else (
        "ambiguous" if any(item["state"] == "ambiguous" for item in observations)
        else "not_localized"
    )
    result = {"schema_version": LOCALIZATION_SCHEMA_VERSION, "annotation": annotation.to_dict(),
              "state": state, "annotation_count": 1, "localized_count": int(bool(matched)),
              "matched_case_ids": matched, "observations": observations,
              "analysis_digest": analysis_digest, "analysis_profile": "belief.local_dataflow.exact-v2",
              "exploitability_assessed": False}
    result["deterministic_digest"] = hashlib.sha256(
        strict_json_dumps(result, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return result


__all__ = ["LOCALIZATION_SCHEMA_VERSION", "LOCALIZATION_ORACLE_SCHEMA_VERSION",
           "LocalizationError", "SourceSnapshot", "LocalizationAnnotation", "localize_cases"]
