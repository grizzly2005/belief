"""Lightweight local dataflow and def-use tracing for BELIEF v4.

This module is intentionally small. It complements the existing taint engine
with explainable source -> variable -> sanitizer/guarantee -> sink paths that
can be attached to hypothesis metadata, without turning PyT/Pyre/Semgrep into
core dependencies.
"""

from __future__ import annotations

import ast
import hashlib
import re
from dataclasses import dataclass, field, replace
from typing import Any, Iterable

from .models import (
    Belief,
    EpistemicStatus,
    Finding,
    JustificationCategory,
    LogicType,
    Predicate,
    Scope,
)
from .security_taxonomy import SANITIZER_PATTERNS, sanitizer_names, source_names
from .path_guards import (
    ACCESS_UNBOUND, AccessFact, ContainmentTest, PathIdentity, access_path_key, access_path_text,
    classify_containment_test, describe_access, describe_path,
    path_value_name, qualified_name, root_identity, suite_effect,
    classify_root_trust, containment_branch_facts, shadowed_path_symbols,
    ModulePathIndex, NoReturnIndex,
)
from .python_api_models import PythonApiBindings, SelectedPath


@dataclass(frozen=True)
class DataFlowNode:
    """A stable node in a local dataflow explanation."""

    node_id: str
    kind: str
    expression: str
    line: int | None = None
    variable: str = ""
    function_name: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    file_path: str = ""
    column: int | None = None
    statement_order: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.node_id,
            "kind": self.kind,
            "expression": self.expression,
            "line": self.line,
            "variable": self.variable,
            "function_name": self.function_name,
            "file": self.file_path,
            "column": self.column,
            "statement_order": self.statement_order,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class DataFlowEdge:
    """A stable edge between two local dataflow nodes."""

    source_id: str
    target_id: str
    kind: str = "flows_to"
    line: int | None = None
    file_path: str = ""
    column: int | None = None
    function_name: str = ""
    statement_order: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "target_id": self.target_id,
            "kind": self.kind,
            "line": self.line,
            "file": self.file_path,
            "column": self.column,
            "function_name": self.function_name,
            "statement_order": self.statement_order,
        }


@dataclass(frozen=True)
class DataFlowPath:
    """A compact path from a source-like value to a security-sensitive sink."""

    source: DataFlowNode
    sink: DataFlowNode
    nodes: tuple[DataFlowNode, ...]
    edges: tuple[DataFlowEdge, ...] = ()
    file_path: str = ""
    function_name: str = ""
    intermediate_variables: tuple[str, ...] = ()
    sanitizers: tuple[DataFlowNode, ...] = ()
    guarantees: tuple[DataFlowNode, ...] = ()
    missing_sanitizers: tuple[str, ...] = ()
    confidence: float = 0.75
    review_priority: str = "medium"
    sink_category: str = ""
    cwe: str = ""
    diagnostics: tuple[dict[str, Any], ...] = ()
    rejection_reason: str = ""
    truncation_reason: str = ""
    guard_rejections: tuple[dict[str, Any], ...] = ()
    source_attribution_ambiguous: bool = False
    # Credited guards whose credit rests on a stated assumption (P2, P3).
    guard_assumptions: tuple[dict[str, Any], ...] = ()
    # Guards a branch merge removed because not every branch carried them.
    merge_dropped_guards: tuple[DataFlowNode, ...] = ()

    @property
    def sink_line(self) -> int | None:
        return self.sink.line

    @property
    def source_line(self) -> int | None:
        return self.source.line

    @property
    def counted_guarantees(self) -> tuple[DataFlowNode, ...]:
        """Guarantees that count as counter-evidence for this sink (P1)."""
        return tuple(node for node in self.guarantees if guarantee_is_counted(node))

    @property
    def counted_sanitizers(self) -> tuple[DataFlowNode, ...]:
        """Sanitizers of this sink's danger class (P4)."""
        return tuple(
            node for node in self.sanitizers if sanitizer_applies_to_sink(node, self.sink_category)
        )

    @property
    def uncounted_guards(self) -> tuple[dict[str, Any], ...]:
        """Guards seen on the flow that earn no credit, each with its reason."""
        records = [
            {
                "kind": "guarantee",
                "expression": node.expression,
                "node_id": node.node_id,
                "line": node.line,
                "column": node.column,
                "reason": "lexical_only",
            }
            for node in self.guarantees
            if not guarantee_is_counted(node)
        ]
        records.extend(
            {
                "kind": "sanitizer",
                "expression": node.expression,
                "node_id": node.node_id,
                "line": node.line,
                "column": node.column,
                "reason": "wrong_danger_class",
                "danger_class": sanitizer_danger_class(node),
                "sink_category": self.sink_category,
            }
            for node in self.sanitizers
            if not sanitizer_applies_to_sink(node, self.sink_category)
        )
        records.extend(
            {
                "kind": node.kind,
                "expression": node.expression,
                "node_id": node.node_id,
                "line": node.line,
                "column": node.column,
                "reason": "not_on_every_branch",
                **(
                    {"danger_class": sanitizer_danger_class(node)}
                    if node.kind == "sanitizer"
                    else {}
                ),
                "sink_category": self.sink_category,
            }
            for node in self.merge_dropped_guards
        )
        return tuple(records)

    @property
    def assumptions(self) -> tuple[str, ...]:
        """Assumptions a counted guarantee depends on (P2, P3)."""
        return _dedupe_strings(
            str(item)
            for node in self.counted_guarantees
            for item in node.metadata.get("assumptions", ())
        )

    @property
    def sanitized(self) -> bool:
        return bool(self.counted_sanitizers or self.counted_guarantees)

    @property
    def source_origins(self) -> tuple[DataFlowNode, ...]:
        """All observed origins; the legacy singular source is not exhaustive."""
        return _dedupe_nodes((self.source, *(node for node in self.nodes if node.kind == "source")))

    @property
    def source_ambiguous(self) -> bool:
        return self.source_attribution_ambiguous or len(self.source_origins) > 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source.expression,
            "source_origins": [node.to_dict() for node in self.source_origins],
            "source_ambiguous": self.source_ambiguous,
            "sink": self.sink.expression,
            "path": [node.expression for node in self.nodes],
            "nodes": [node.to_dict() for node in self.nodes],
            "edges": [edge.to_dict() for edge in self.edges],
            "file": self.file_path,
            "function": self.function_name,
            "source_line": self.source_line,
            "sink_line": self.sink_line,
            "source_column": self.source.column,
            "sink_column": self.sink.column,
            "sink_category": self.sink_category,
            "cwe": self.cwe,
            "intermediate_variables": list(self.intermediate_variables),
            "sanitizers": [node.expression for node in self.counted_sanitizers],
            "guarantees": [node.expression for node in self.counted_guarantees],
            "missing_sanitizers": list(self.missing_sanitizers),
            "missing_guarantees": list(self.missing_sanitizers),
            "confidence": round(float(self.confidence), 3),
            "review_priority": self.review_priority,
            "diagnostics": [dict(item) for item in self.diagnostics],
            "rejection_reason": self.rejection_reason,
            "truncation_reason": self.truncation_reason,
            "guard_rejections": [dict(item) for item in self.guard_rejections],
            **_guard_credit_payload(self),
        }


@dataclass
class DataFlowSummary:
    """Local dataflow facts extracted from one Python module."""

    file_path: str
    definitions: dict[str, list[DataFlowNode]] = field(default_factory=dict)
    uses: dict[str, list[DataFlowNode]] = field(default_factory=dict)
    edges: list[DataFlowEdge] = field(default_factory=list)
    paths: list[DataFlowPath] = field(default_factory=list)
    variable_origins: dict[str, DataFlowNode] = field(default_factory=dict)
    functions: list[str] = field(default_factory=list)
    diagnostics: list[dict[str, Any]] = field(default_factory=list)
    analysis_statistics: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.file_path,
            "definitions": {
                name: [node.to_dict() for node in nodes]
                for name, nodes in sorted(self.definitions.items())
            },
            "uses": {
                name: [node.to_dict() for node in nodes]
                for name, nodes in sorted(self.uses.items())
            },
            "edges": [edge.to_dict() for edge in self.edges],
            "paths": [path.to_dict() for path in self.paths],
            "functions": sorted(self.functions),
            "diagnostics": [dict(item) for item in self.diagnostics],
            **({"analysis_statistics": dict(self.analysis_statistics)} if self.analysis_statistics else {}),
        }


@dataclass(frozen=True)
class _SinkSpec:
    name: str
    category: str
    cwe: str
    required_guarantees: tuple[str, ...]
    severity: str = "high"
    selected_path: SelectedPath | None = None


@dataclass(frozen=True)
class _ReturnModel:
    kind: str
    expression: str
    call_name: str
    argument_index: int | None = None


@dataclass(frozen=True)
class _FunctionSignature:
    parameters: tuple[str, ...]
    positional_parameters: tuple[str, ...]
    implicit_receiver: bool = False


@dataclass
class _ExpressionState:
    source: DataFlowNode | None = None
    nodes: tuple[DataFlowNode, ...] = ()
    sanitizers: tuple[DataFlowNode, ...] = ()
    guarantees: tuple[DataFlowNode, ...] = ()
    variables: tuple[str, ...] = ()
    confidence: float = 0.75
    path_identity: PathIdentity | None = None
    binding_ambiguous: bool = False
    root_trust: str = "unknown"
    concrete_path: bool = False
    # P3: parameter data this value may read; None (the default) is unknown.
    access: AccessFact | None = None
    # Guards a branch merge removed because not every branch carried them.
    merge_dropped: tuple[DataFlowNode, ...] = ()

    @property
    def active(self) -> bool:
        return self.source is not None or bool(self.nodes or self.sanitizers or self.guarantees)


DEFAULT_SOURCE_PATTERNS = source_names()

DEFAULT_SANITIZER_PATTERNS = sanitizer_names()

DEFAULT_GUARANTEE_PATTERNS = (
    "Storage.path",
    "Storage.get_default.path",
    "safe_join",
    "secure_filename",
    "os.path.basename",
)

_PATH_GUARANTEE_BY_PATTERN = {
    "storage.path": "storage.path.enforces_store_boundary == true",
    "storage.get_default.path": "storage.path.enforces_store_boundary == true",
    "safe_join": "path.is_within_store == true",
    "secure_filename": "filename.matches_allowed_pattern == true",
    "os.path.basename": "filename.basename_only == true",
    "basename": "filename.basename_only == true",
}


def analyze_source_dataflow(
    source_code: str,
    filename: str = "",
    *,
    sources: Iterable[str] | None = None,
    sinks: Iterable[str] | None = None,
    sanitizers: Iterable[str] | None = None,
    max_depth: int = 32,
    max_nodes: int = 10_000,
    cycle_detection: bool = True,
) -> DataFlowSummary:
    """Parse and analyze one Python source string."""
    try:
        tree = ast.parse(source_code)
    except SyntaxError:
        return DataFlowSummary(file_path=filename)
    return extract_local_def_use(
        tree,
        filename,
        source_code=source_code,
        sources=sources,
        sinks=sinks,
        sanitizers=sanitizers,
        max_depth=max_depth,
        max_nodes=max_nodes,
        cycle_detection=cycle_detection,
    )


def extract_local_def_use(
    module_ast: ast.AST,
    filename: str = "",
    *,
    source_code: str = "",
    sources: Iterable[str] | None = None,
    sinks: Iterable[str] | None = None,
    sanitizers: Iterable[str] | None = None,
    max_depth: int = 32,
    max_nodes: int = 10_000,
    cycle_detection: bool = True,
) -> DataFlowSummary:
    """Extract local def-use facts and source-to-sink paths from a module AST."""
    analyzer = _LocalDataFlowAnalyzer(
        filename=filename,
        source_code=source_code,
        sources=tuple(sources or DEFAULT_SOURCE_PATTERNS),
        sinks=tuple(sinks or ()),
        sanitizers=tuple(sanitizers or DEFAULT_SANITIZER_PATTERNS),
        max_depth=max_depth,
        max_nodes=max_nodes,
        cycle_detection=cycle_detection,
    )
    return analyzer.analyze(module_ast)


def find_source_to_sink_paths(
    module_ast: ast.AST,
    sources: Iterable[str] | None = None,
    sinks: Iterable[str] | None = None,
    sanitizers: Iterable[str] | None = None,
    *,
    filename: str = "",
    source_code: str = "",
    max_depth: int = 32,
    max_nodes: int = 10_000,
    cycle_detection: bool = True,
) -> list[DataFlowPath]:
    """Return deterministic local source/sanitizer/guarantee/sink paths."""
    return extract_local_def_use(
        module_ast,
        filename,
        source_code=source_code,
        sources=sources,
        sinks=sinks,
        sanitizers=sanitizers,
        max_depth=max_depth,
        max_nodes=max_nodes,
        cycle_detection=cycle_detection,
    ).paths


def trace_variable_origin(name: str, scope: DataFlowSummary | dict[str, Any]) -> DataFlowNode | None:
    """Return the last known local origin for a variable from a summary-like scope."""
    if isinstance(scope, DataFlowSummary):
        return scope.variable_origins.get(name)
    value = scope.get(name) if isinstance(scope, dict) else None
    if isinstance(value, DataFlowNode):
        return value
    if isinstance(value, list) and value and isinstance(value[-1], DataFlowNode):
        return value[-1]
    return None


def dataflow_paths_to_beliefs(paths: Iterable[DataFlowPath]) -> list[Belief]:
    """Convert paths to optional BELIEF information-flow beliefs."""
    beliefs = []
    for path in sorted(paths, key=_path_sort_key):
        expr = (
            f"dataflow({path.source.expression}) reaches {path.sink.expression} "
            f"{'with sanitizer_or_guarantee' if path.sanitized else 'without sanitizer_or_guarantee'}"
        )
        beliefs.append(Belief(
            predicate=Predicate(
                expression=expr,
                variables=tuple(path.intermediate_variables),
                anchor_lines=tuple(
                    line for line in (path.source_line, path.sink_line) if line is not None
                ),
                natural_language=(
                    f"Local dataflow from {path.source.expression} to {path.sink.expression}."
                ),
            ),
            scope=Scope(
                file_path=path.file_path,
                function_name=path.function_name or None,
                line_start=path.source_line,
                line_end=path.sink_line,
            ),
            justification=(
                JustificationCategory.C3_EXPLICIT_RUNTIME_GUARD
                if path.sanitized
                else JustificationCategory.C6_UNSUPPORTED_ASSUMPTION
            ),
            epistemic_status=EpistemicStatus.BELIEF if path.sanitized else EpistemicStatus.HOPE,
            logic_type=LogicType.INFORMATION_FLOW,
            confidence_score=path.confidence,
            cwe=path.cwe,
            source_metadata={
                "source": "dataflow",
                "rule_id": "LOCAL_DATAFLOW_PATH",
                "severity": "info" if path.sanitized else path.review_priority,
                "dataflow": path.to_dict(),
            },
        ))
    return beliefs


def dataflow_paths_to_hypotheses(paths: Iterable[DataFlowPath]) -> list[dict[str, Any]]:
    """Serialize paths in the compact shape used by hypothesis metadata."""
    return [_path_to_hypothesis_payload(path) for path in sorted(paths, key=_path_sort_key)]


def attach_dataflow_to_findings(
    findings: Iterable[Finding],
    summaries: dict[str, DataFlowSummary] | Iterable[DataFlowSummary],
    *,
    show_dataflow: bool = False,
) -> list[Finding]:
    """Attach top-level dataflow metadata to findings in place."""
    summary_map = _summary_map(summaries)
    enriched = list(findings)
    for finding in enriched:
        payload = dataflow_for_finding(finding, summary_map, show_dataflow=show_dataflow)
        metadata = dict(finding.metadata or {})
        metadata.pop("dataflow", None)
        hypothesis = metadata.get("hypothesis")
        if isinstance(hypothesis, dict) and "dataflow" in hypothesis:
            # Its status may depend on the old path. The hypothesis stage must
            # recompute it; removing only its path would retain a stale verdict.
            metadata.pop("hypothesis")
        if payload:
            metadata["dataflow"] = payload
        finding.metadata = metadata
    return enriched


def dataflow_for_finding(
    finding: Finding,
    summaries: dict[str, DataFlowSummary] | Iterable[DataFlowSummary],
    *,
    show_dataflow: bool = False,
) -> dict[str, Any] | None:
    """Select the best local dataflow paths for a finding."""
    paths = dataflow_paths_for_finding(finding, summaries)
    if not paths:
        return None
    best = paths[0]
    payload = _path_to_hypothesis_payload(best)
    payload["path_count"] = len(paths)
    if show_dataflow:
        payload["paths"] = [_path_to_hypothesis_payload(path) for path in paths[:5]]
    return payload


def dataflow_paths_for_finding(
    finding: Finding,
    summaries: dict[str, DataFlowSummary] | Iterable[DataFlowSummary],
) -> list[DataFlowPath]:
    """Return paths bound to the finding's file and operation, never just nearby."""
    summary_map = _summary_map(summaries)
    file_key = _norm_path(finding.file)
    if not file_key:
        return []
    candidate_summaries = []
    if file_key in summary_map:
        candidate_summaries.append(summary_map[file_key])
    else:
        # A producer may use an absolute path or omit a common root. Match the
        # complete relative suffix, not an unrelated directory's basename.
        matches = [
            summary for key, summary in summary_map.items()
            if key and (key.endswith("/" + file_key) or file_key.endswith("/" + key))
        ]
        if len(matches) == 1:
            candidate_summaries = matches

    wanted = _categories_for_finding(finding)
    metadata = finding.metadata if isinstance(finding.metadata, dict) else {}
    wanted_api = metadata.get("api_model") if isinstance(metadata.get("api_model"), dict) else {}
    wanted_column = metadata.get("sink_column")
    wanted_function = _finding_function_context(finding)
    explicit_sink_line = _finding_explicit_sink_line(finding)
    extent = _finding_extent(finding)
    if explicit_sink_line and extent and not extent[0] <= explicit_sink_line <= extent[1]:
        # The producer's sink contradicts the operation it anchored on.
        return []
    line = explicit_sink_line or int(finding.line or 0)
    exact_paths: list[DataFlowPath] = []
    range_paths: list[DataFlowPath] = []
    for summary in candidate_summaries:
        for path in summary.paths:
            if _norm_path(path.file_path) != _norm_path(summary.file_path):
                continue
            if wanted and path.sink_category not in wanted and path.cwe not in wanted:
                continue
            if wanted_function and not _same_function(path.function_name, wanted_function):
                continue
            if wanted_api:
                actual_api = path.sink.metadata.get("api_model", {})
                if any(wanted_api.get(key) != actual_api.get(key) for key in ("canonical_name", "operand")):
                    continue
            if type(wanted_column) is int and path.sink.column != wanted_column:
                continue
            exact_sink = line > 0 and path.sink_line == line
            # Some producers anchor a finding on the def and give its extent.
            # Only an exact function identity can corroborate that range; a
            # known sink location must not fall back to a different operation.
            in_function_range = (
                not explicit_sink_line
                and bool(wanted_function)
                and _function_key(path.function_name) == _function_key(wanted_function)
                and isinstance(finding.line, int)
                and isinstance(finding.end_line, int)
                and isinstance(path.sink_line, int)
                and 0 < finding.line <= path.sink_line <= finding.end_line
            )
            if exact_sink:
                exact_paths.append(path)
            elif in_function_range:
                range_paths.append(path)
    # A located sink outranks the enclosing extent. Within the chosen anchor,
    # several distinct sink operations are ambiguous: proximity to a def line
    # or to a shared line is not evidence of which operation was reported.
    paths = exact_paths or range_paths
    if len({_sink_identity(path) for path in paths}) != 1:
        return []
    # Several sources reaching the same sink stay attached; the unsanitized
    # one is reported first and path_count discloses the others. Among
    # unsanitized paths, one with no transformation at all outranks one whose
    # only guards were not counted (decisions P1/P4): it is the direct witness.
    return sorted(paths, key=lambda path: (
        0 if not path.sanitized else 1,
        1 if path.sanitizers or path.guarantees else 0,
        _path_sort_key(path),
    ))


def finding_operation_anchor(finding: Finding) -> tuple[str, int]:
    """Function and operation line a producer anchored a finding on.

    The same reading of the finding as the one used to attach a flow to it, so
    that "this finding has no flow" and "this finding is a step of that flow"
    are decided from one location.
    """
    return _function_key(_finding_function_context(finding)), _finding_explicit_sink_line(finding)


def _finding_extent(finding: Finding) -> tuple[int, int] | None:
    start, end = finding.line, finding.end_line
    if type(start) is int and type(end) is int and 0 < start < end:
        return start, end
    return None


def _sink_identity(path: DataFlowPath) -> tuple[Any, ...]:
    return (path.sink.line, path.sink.column, path.sink.expression, path.sink.variable)


def _finding_function_context(finding: Finding) -> str:
    metadata = finding.metadata if isinstance(finding.metadata, dict) else {}
    explicit = str(
        metadata.get("function_qualname")
        or metadata.get("function_name")
        or ""
    ).strip()
    class_name = str(metadata.get("class_name") or "").strip()
    if class_name and explicit and "." not in explicit:
        return f"{class_name}.{explicit}"
    return explicit


def _same_function(path_function: str, finding_function: str) -> bool:
    path_name = _function_key(path_function)
    finding_name = _function_key(finding_function)
    if not path_name or not finding_name:
        return False
    if "." in path_name and "." in finding_name:
        return path_name == finding_name
    return (
        path_name == finding_name
        or path_name.endswith("." + finding_name)
        or finding_name.endswith("." + path_name)
    )


def _function_key(name: str) -> str:
    return str(name or "").replace("::", ".").strip(".")


def _finding_explicit_sink_line(finding: Finding) -> int:
    """Read the producer's location, not a previously attached path's location."""
    metadata = finding.metadata if isinstance(finding.metadata, dict) else {}
    for value in (
        metadata.get("sink_line"),
        metadata.get("line_number"),
    ):
        if isinstance(value, int) and value > 0:
            return value
        if isinstance(value, str) and value.isdigit() and int(value) > 0:
            return int(value)
    for text in (finding.evidence, finding.description, finding.title):
        match = re.search(r"\bline\s*[:#]?\s*(\d+)\b", str(text or ""), re.IGNORECASE)
        if match:
            return int(match.group(1))
    return 0


class _LocalDataFlowAnalyzer:
    def __init__(
        self,
        *,
        filename: str,
        source_code: str,
        sources: tuple[str, ...],
        sinks: tuple[str, ...],
        sanitizers: tuple[str, ...],
        max_depth: int,
        max_nodes: int,
        cycle_detection: bool,
    ) -> None:
        self.filename = filename
        self.source_code = source_code
        self.sources = tuple(pattern.lower() for pattern in sources)
        self.extra_sinks = tuple(pattern.lower() for pattern in sinks)
        self.sanitizers = tuple(pattern.lower() for pattern in sanitizers)
        self.max_depth = max(0, int(max_depth))
        self.max_nodes = max(0, int(max_nodes))
        self.cycle_detection = bool(cycle_detection)
        self.summary = DataFlowSummary(file_path=filename)
        self.return_models: dict[str, _ReturnModel] = {}
        self.return_signatures: dict[str, _FunctionSignature] = {}
        self.local_function_names: set[str] = set()
        self._visited_nodes = 0
        self._statement_order = 0
        self._current_statement_order = 0
        self._diagnostic_keys: set[tuple[Any, ...]] = set()
        self._global_path_state: dict[str, _ExpressionState] = {}
        self._environment_mutable = False
        self._path_binding_nodes = 0
        self._path_binding_budget = 4096
        self._path_bindings_incomplete = False
        self._statement_contexts: dict[int, tuple[str, ...]] = {}
        self._current_guard_context: tuple[str, ...] | None = None
        self._guard_observations: dict[str, list[dict[str, Any]]] = {}
        self._sink_guard_contexts: dict[tuple[str, str], tuple[Any, ...]] = {}
        self._guard_inspection_nodes = 0
        self._guard_comparisons = 0
        self._guard_observations_truncated = False
        self._guard_observation_count = 0
        self._module_path_shadows: set[str] = set()
        self._function_path_shadows: dict[str, set[str]] = {}
        # P3: names whose access path cannot be trusted in a function (rebound
        # outside a plain assignment, or a parameter whose data is mutated).
        self._access_unstable: dict[str, frozenset[str]] = {}
        self._noreturn: NoReturnIndex | None = None
        # One list per enclosing loop: states that leave an iteration through
        # ``continue``/``break`` and therefore reach the code after the loop.
        self._loop_exit_states: list[list[dict[str, _ExpressionState]]] = []

    def analyze(self, module_ast: ast.AST) -> DataFlowSummary:
        self._noreturn = NoReturnIndex(module_ast)
        if not self._noreturn.complete:
            self._diagnose("noreturn_index_truncated", limit=self._noreturn.max_nodes)
        self._api_bindings = PythonApiBindings(module_ast)
        if not self._api_bindings.complete:
            from .semantic.models import AnalysisGap

            gap = AnalysisGap(
                code="api_binding_index_truncated",
                reason="Python API binding index exhausted its independent budget",
                stage="python_api_index", file=self.filename,
                limit_name="max_index_nodes", limit_value=self._api_bindings.max_nodes,
                observed_value=self._api_bindings.nodes_visited,
            )
            self.summary.diagnostics.append(
                {"reason": "api_binding_index_truncated_max_nodes", "analysis_gap": gap.to_dict()}
            )
        self.return_models = self._collect_return_models(module_ast)
        module_index = ModulePathIndex(module_ast, self._source_kind, self._path_binding_budget)
        self._module_path_shadows = module_index.shadowed
        self._environment_mutable = module_index.environment_mutable
        self._path_binding_nodes = module_index.nodes_visited
        self._path_bindings_incomplete = not module_index.complete
        self._index_statement_contexts(getattr(module_ast, "body", []))
        # Module bindings are consulted only for root identity/provenance. They
        # do not become new source-to-sink flows or execute module code.
        for name, item in module_index.bindings.items():
            binding = DataFlowNode(
                item.revision, "variable", name, variable=name, function_name="<module>"
            )
            self._global_path_state[name] = _ExpressionState(
                nodes=(binding,), path_identity=item.identity, root_trust=item.trust
            )
        if not module_index.complete:
            from .semantic.models import AnalysisGap

            gap = AnalysisGap(
                code="path_binding_index_truncated",
                reason="Module path binding index exhausted its independent budget",
                stage="path_root_index",
                file=self.filename,
                limit_name="max_index_nodes",
                limit_value=self._path_binding_budget,
                observed_value=self._path_binding_nodes,
            )
            self.summary.diagnostics.append(
                {"reason": "path_binding_index_truncated_max_nodes", "analysis_gap": gap.to_dict()}
            )
        for node in getattr(module_ast, "body", []):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.summary.functions.append(node.name)
                self._analyze_function(node)
            elif isinstance(node, ast.ClassDef):
                for child in node.body:
                    if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        function_name = f"{node.name}.{child.name}"
                        self.summary.functions.append(function_name)
                        self._analyze_function(child, function_name=function_name)
        self.summary.diagnostics.extend(self._api_bindings.rejections.values())
        if not self._api_bindings.rejections_complete:
            self.summary.diagnostics.append({"reason": "sink_model_unresolved_observations_truncated", "limit": 128})
        self.summary.paths = [
            replace(
                path,
                guard_rejections=(
                    *self._guard_rejections_for_path(path),
                    *self._sanitizer_rejections_for_path(path),
                ),
                guard_assumptions=self._guard_assumptions_for_path(path),
            )
            for path in self.summary.paths
        ]
        diagnostics = tuple(dict(item) for item in self.summary.diagnostics)
        truncation_reason = next(
            (
                str(item["reason"])
                for item in diagnostics
                if str(item.get("reason", "")).startswith("analysis_truncated_")
            ),
            "",
        )
        self.summary.paths = sorted(
            (
                replace(
                    path,
                    diagnostics=diagnostics,
                    truncation_reason=truncation_reason,
                )
                for path in self._dedupe_paths(self.summary.paths)
            ),
            key=_path_sort_key,
        )
        self.summary.analysis_statistics = {
            "api_binding_nodes_visited": self._api_bindings.nodes_visited,
            "api_binding_node_budget": self._api_bindings.max_nodes,
            "api_bindings_complete": self._api_bindings.complete,
            "api_rejections_recorded": len(self._api_bindings.rejections),
            "api_rejections_complete": self._api_bindings.rejections_complete,
            "dataflow_nodes_visited": self._visited_nodes,
            "dataflow_node_budget": self.max_nodes,
            "path_binding_nodes_visited": self._path_binding_nodes,
            "path_binding_node_budget": self._path_binding_budget,
            "path_bindings_complete": not self._path_bindings_incomplete,
            "guard_nodes_inspected": self._guard_inspection_nodes,
            "guard_comparisons": self._guard_comparisons,
            "guard_observation_count": self._guard_observation_count,
            "guard_observations_complete": not self._guard_observations_truncated,
        }
        return self.summary

    def _index_statement_contexts(self, statements, context=(), depth=0) -> None:
        # Syntactic parent tags only, not another CFG or another AST parse.
        if depth > 32:
            return
        for statement in statements:
            if len(self._statement_contexts) >= 8192:
                return
            self._statement_contexts[id(statement)] = context
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._index_statement_contexts(statement.body, (), depth + 1)
                continue
            for field_name in ("body", "orelse", "finalbody"):
                children = getattr(statement, field_name, ())
                if children:
                    tag = f"{statement.lineno}:{statement.col_offset}:{field_name}"
                    self._index_statement_contexts(children, (*context, tag), depth + 1)
            for index, handler in enumerate(getattr(statement, "handlers", ())):
                tag = f"{statement.lineno}:{statement.col_offset}:handler:{index}"
                self._index_statement_contexts(handler.body, (*context, tag), depth + 1)

    def _observe_guard(
        self, statement, match, state, function, reasons=(), guarantee_id="", assumptions=()
    ) -> None:
        if self._guard_observation_count >= 1024:
            self._guard_observations_truncated = True
            return
        observations = self._guard_observations.setdefault(function, [])
        if len(observations) >= 256:
            self._guard_observations_truncated = True
            self._diagnose("guard_observability_truncated", function=function)
            return
        name = path_value_name(match.value)
        current = state.get(name, _ExpressionState())
        root_state = self._path_binding(path_value_name(match.root), state)
        from .semantic.models import FlowState, ResourceIdentity

        trust = self._root_trust(match.root, state, function)
        root_fact = FlowState(
            property="path.root_trust",
            value=trust,
            resource=ResourceIdentity(
                kind="path_root",
                symbol=path_value_name(match.root) or "<unnamed>",
                context=function,
            ),
            provenance=("local_ast_binding",),
        )
        relation: dict[str, Any] = {}
        if trust == "parameter_unknown":
            # P3: which data of the parameter the root and the value read.
            root_access = self._access_fact(match.root, state, function)
            tail = current.path_identity.tail if current.path_identity else None
            relation = {
                "root_value_relation": self._root_value_relation(match, state, function),
                "root_access": sorted(access_path_text(item) for item in root_access.paths)
                if root_access is not None
                else None,
                "value_access": sorted(access_path_text(item) for item in tail)
                if tail is not None
                else None,
            }
        self._guard_observation_count += 1
        observations.append(
            {
                "schema": "guard_rejection.v1",
                **relation,
                "guard_id": _stable_id(
                    self.filename, function, statement.lineno, statement.col_offset, "guard"
                ),
                "file": self.filename,
                "function": function,
                "guard": _source_segment(statement.test, self.source_code),
                "line": getattr(match.call, "lineno", None),
                "column": getattr(match.call, "col_offset", None),
                "value": name,
                "root": _source_segment(match.root, self.source_code),
                "root_source": root_state.source.expression if root_state.source else "",
                "root_source_kind": root_state.source.metadata.get("source_type", "")
                if root_state.source
                else "",
                "root_trust": root_fact.to_dict(),
                "check_kind": match.kind,
                "containment_mode": current.path_identity.normalization
                if current.path_identity
                else "",
                "safe_suite": f"{statement.lineno}:{statement.col_offset}:"
                + ("body" if match.contained_if_true else "orelse"),
                # A loop-relative exit also makes the statements that follow
                # the guard in its own suite unreachable from the unsafe branch.
                "unsafe_terminates": bool(
                    suite_effect(
                        statement.orelse if match.contained_if_true else statement.body,
                        self._noreturn,
                    )
                ),
                "contained_if_true": match.contained_if_true,
                "reasons": tuple(dict.fromkeys(reasons)),
                "binding_revision": _binding_revision(current),
                "guarantee_id": guarantee_id,
                "assumptions": tuple(dict(item) for item in assumptions),
                "context": self._statement_contexts.get(id(statement)),
            }
        )

    def _sanitizer_rejections_for_path(self, path: DataFlowPath) -> tuple[dict[str, Any], ...]:
        """P4: a sanitizer of another danger class leaves a traced rejection."""
        sink_name = self._sink_guard_contexts.get(
            (path.sink.node_id, path.source.node_id), ("", "", None)
        )[0]
        records = [
            {
                "schema": "guard_rejection.v1",
                "guard_id": _stable_id(
                    path.file_path, path.function_name, item["node_id"], "sanitizer",
                    path.sink.node_id,
                ),
                "file": path.file_path,
                "function": path.function_name,
                "guard": item["expression"],
                "line": item["line"],
                "column": item["column"],
                "value": sink_name,
                "check_kind": item["kind"],
                **({"danger_class": item["danger_class"]} if "danger_class" in item else {}),
                "sink_category": item["sink_category"],
                "reason": item["reason"],
                "reasons": [item["reason"]],
                "sink_line": path.sink_line,
            }
            for item in path.uncounted_guards
            if item["reason"] in {"wrong_danger_class", "not_on_every_branch"}
        ]
        if len(records) > 32:
            self._guard_observations_truncated = True
            self._diagnose("guard_observability_truncated", function=path.function_name)
        return tuple(records[:32])

    def _guard_assumptions_for_path(self, path: DataFlowPath) -> tuple[dict[str, Any], ...]:
        """Credited guards on this path whose credit rests on an assumption."""
        counted = {node.node_id for node in path.counted_guarantees}
        if not counted:
            return ()
        records = []
        for observation in self._guard_observations.get(path.function_name, ()):
            if observation.get("guarantee_id") not in counted:
                continue
            for item in observation.get("assumptions", ()):
                records.append(
                    {
                        "schema": "guard_assumption.v1",
                        **{
                            key: observation[key]
                            for key in (
                                "guard_id", "file", "function", "guard", "line", "column",
                                "value", "root", "root_source", "root_source_kind",
                                "root_trust", "check_kind", "containment_mode",
                                "guarantee_id",
                            )
                        },
                        **{
                            key: observation[key]
                            for key in ("root_value_relation", "root_access", "value_access")
                            if key in observation
                        },
                        **dict(item),
                        "sink_line": path.sink_line,
                    }
                )
        return tuple(records[:32])

    def _observe_unrecognized_guard(self, statement, name, state, function) -> None:
        if self._guard_observation_count >= 1024:
            self._guard_observations_truncated = True
            return
        observations = self._guard_observations.setdefault(function, [])
        if len(observations) >= 256:
            self._guard_observations_truncated = True
            self._diagnose("guard_observability_truncated", function=function)
            return
        self._guard_observation_count += 1
        observations.append(
            {
                "schema": "guard_rejection.v1",
                "guard_id": _stable_id(
                    self.filename,
                    function,
                    statement.lineno,
                    statement.col_offset,
                    "guard",
                    "unrecognized",
                    name,
                ),
                "file": self.filename,
                "function": function,
                "guard": _source_segment(statement.test, self.source_code),
                "line": getattr(statement.test, "lineno", statement.lineno),
                "column": getattr(statement.test, "col_offset", None),
                "value": name,
                "check_kind": "unrecognized",
                "branch_effects": {
                    "body": suite_effect(statement.body, self._noreturn),
                    "orelse": suite_effect(statement.orelse, self._noreturn),
                },
                "suite_prefix": f"{statement.lineno}:{statement.col_offset}:",
                "reasons": ("guard_unrecognized",),
                "binding_revision": _binding_revision(state[name]),
                "guarantee_id": "",
                "context": self._statement_contexts.get(id(statement)),
            }
        )

    @staticmethod
    def _unrecognized_guard_rejection(observation, path, sink_name, context):
        """Report an unmodeled condition only where it could matter to this sink.

        It must test the sink value or a value it derives from, and either
        enclose the sink or precede it with a branch that leaves the suite.
        """
        parent = observation["context"]
        line = observation["line"]
        if context is None or parent is None or context[: len(parent)] != parent:
            return None
        if observation["value"] != sink_name and observation["value"] not in set(
            path.intermediate_variables
        ):
            return None
        prefix = observation["suite_prefix"]
        if len(context) > len(parent) and context[len(parent)].startswith(prefix):
            position = "encloses_sink"
        elif (
            line is not None
            and path.sink_line is not None
            and line < path.sink_line
            and any(observation["branch_effects"].values())
        ):
            position = "precedes_sink"
        else:
            return None
        return {
            key: value
            for key, value in observation.items()
            if key not in {"reasons", "context", "guarantee_id", "suite_prefix"}
        } | {
            "reason": "guard_unrecognized",
            "reasons": ["guard_unrecognized"],
            "position": position,
            "sink_line": path.sink_line,
        }

    def _guard_rejections_for_path(self, path: DataFlowPath) -> tuple[dict[str, Any], ...]:
        if path.sink_category != "path":
            return ()
        sink_name, revision, context = self._sink_guard_contexts.get(
            (path.sink.node_id, path.source.node_id),
            ("", "", None),
        )
        applicable = {node.node_id for node in path.guarantees}
        rejections = []
        for observation in self._guard_observations.get(path.function_name, ()):
            if self._guard_comparisons >= 16384 or len(rejections) >= 32:
                self._guard_observations_truncated = True
                self._diagnose("guard_observability_truncated", function=path.function_name)
                break
            self._guard_comparisons += 1
            if observation["check_kind"] == "unrecognized":
                rejection = self._unrecognized_guard_rejection(
                    observation, path, sink_name, context
                )
                if rejection is not None:
                    rejections.append(rejection)
                continue
            reasons = list(observation["reasons"])
            is_applied = observation["guarantee_id"] in applicable
            if is_applied and not reasons:
                continue
            line = observation["line"]
            if line is not None and path.sink_line is not None and line > path.sink_line:
                if context is None or observation["context"] != context:
                    continue  # Line order in sibling/nested suites is not execution order.
                reasons.insert(0, "post_sink")
            elif not is_applied and observation["value"] != sink_name:
                reasons.insert(0, "other_value")
            elif not is_applied and observation["binding_revision"] != revision:
                reasons.insert(0, "value_reassigned")
            elif not reasons:
                reasons.append("not_dominating")
            rejection = {
                key: value
                for key, value in observation.items()
                if key
                not in {
                    "reasons",
                    "context",
                    "guarantee_id",
                    "safe_suite",
                    "unsafe_terminates",
                    "contained_if_true",
                    "assumptions",
                }
            } | {
                "reason": reasons[0],
                "reasons": list(dict.fromkeys(reasons)),
                "sink_line": path.sink_line,
            }
            root_kind = observation["root_trust"]["value"]
            same_value = (
                observation["value"] == sink_name and observation["binding_revision"] == revision
            )
            parent = observation["context"]
            in_parent = (
                context is not None and parent is not None and context[: len(parent)] == parent
            )
            in_safe_branch = in_parent and context[: len(parent) + 1] == (
                *parent,
                observation["safe_suite"],
            )
            past_rejection = in_parent and observation["unsafe_terminates"] and context == parent
            # A root that shares the value's input (P3) cannot be repaired by
            # a caller model: no conditional containment is offered for it.
            root_only = "root_tainted" not in reasons and set(reasons) <= {
                "root_parameter_unknown",
                "root_trust_unknown",
                "root_configuration_assumption",
            }
            if (
                same_value
                and root_only
                and observation["containment_mode"] == "resolved"
                and root_kind in {"parameter_unknown", "configuration", "unknown"}
                and (in_safe_branch or past_rejection)
            ):
                from .semantic.models import FlowState, GuardEffect, ResourceIdentity

                resource = ResourceIdentity(
                    kind="path_value", symbol=sink_name, context=path.function_name
                )
                effect = GuardEffect(
                    guard_id=observation["guard_id"],
                    effect="conditional_containment",
                    resource=resource,
                    state_property="path.contained_in_root",
                    state_value="true",
                    branch="true" if observation["contained_if_true"] else "false",
                    dominates_sink=True,
                    line=line,
                    file=path.file_path,
                    function=path.function_name,
                )
                required = FlowState(
                    property="path.root_trust",
                    value="required",
                    resource=ResourceIdentity(
                        kind="path_root",
                        symbol=observation["root"] or "<unnamed>",
                        context=path.function_name,
                    ),
                    provenance=("caller_or_manual_model_required",),
                )
                rejection["conditional_containment"] = {
                    "effect": effect.to_dict(),
                    "preconditions": [required.to_dict()],
                    "credited": False,
                }
            rejections.append(rejection)
        return tuple(rejections)

    def _collect_return_models(self, module_ast: ast.AST) -> dict[str, _ReturnModel]:
        functions = [
            node for node in ast.walk(module_ast)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]
        self.local_function_names = {node.name for node in functions}
        self.return_signatures = {}
        models: dict[str, _ReturnModel] = {}
        for node in functions:
            positional_parameters = [
                arg.arg
                for arg in (
                    list(node.args.posonlyargs)
                    + list(node.args.args)
                )
            ]
            parameters = [
                *positional_parameters,
                *(arg.arg for arg in node.args.kwonlyargs),
            ]
            decorators = {
                (_expr_name(decorator) or "").lower()
                for decorator in node.decorator_list
            }
            implicit_receiver = bool(
                positional_parameters
                and positional_parameters[0] in {"self", "cls"}
                and "staticmethod" not in decorators
            )
            self.return_signatures[node.name] = _FunctionSignature(
                parameters=tuple(parameters),
                positional_parameters=tuple(positional_parameters),
                implicit_receiver=implicit_receiver,
            )
            returns = _function_returns(node)
            inferred = [self._infer_return_model(item.value, parameters) for item in returns]
            if not returns:
                inferred = [_ReturnModel("constant", "None", "")]
            if inferred and all(item is not None for item in inferred):
                first = inferred[0]
                if first is not None and all(item == first for item in inferred[1:]):
                    models[node.name] = first
        return models

    def _infer_return_model(
        self,
        value: ast.AST | None,
        parameters: list[str],
    ) -> _ReturnModel | None:
        if value is None or _is_static_constant(value):
            expression = "None" if value is None else _source_segment(value, self.source_code)
            return _ReturnModel("constant", expression, "")
        if isinstance(value, ast.Name) and value.id in parameters:
            return _ReturnModel("identity", value.id, "", parameters.index(value.id))
        if not isinstance(value, ast.Call):
            return None
        call_name = _call_name(value) or ""
        argument_index = _parameter_index_for_call(value, parameters)
        if argument_index is None:
            return None
        lowered = call_name.lower()
        expression = _source_segment(value, self.source_code)
        if self._is_sanitizer_call(lowered):
            return _ReturnModel("sanitizer", expression, call_name, argument_index)
        if self._is_guarantee_call(lowered):
            return _ReturnModel(
                "guarantee",
                _guarantee_expression(call_name) or expression,
                call_name,
                argument_index,
            )
        if call_name.rsplit(".", 1)[-1] in self.local_function_names:
            return _ReturnModel("delegate", expression, call_name, argument_index)
        return None

    def _analyze_function(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef,
        *,
        function_name: str | None = None,
    ) -> None:
        state: dict[str, _ExpressionState] = {}
        function = function_name or node.name
        self._function_path_shadows[function] = shadowed_path_symbols(node.body)
        arguments = list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
        self._access_unstable[function] = _access_unstable_names(
            node, {arg.arg for arg in arguments}
        )
        is_method = function_name is not None and "." in function_name
        is_static = any(qualified_name(decorator) == "staticmethod" for decorator in node.decorator_list)
        for index, arg in enumerate(arguments):
            # A bound instance/class is not itself an external input. Explicit
            # framework sources on its attributes are still recognized below.
            if is_method and not is_static and index == 0 and arg.arg in {"self", "cls"}:
                continue
            source = self._make_node(
                "source",
                arg.arg,
                getattr(arg, "lineno", node.lineno),
                variable=arg.arg,
                function_name=function,
                metadata={"source_type": "function_parameter"},
                column=getattr(arg, "col_offset", None),
            )
            state[arg.arg] = _ExpressionState(
                source=source,
                nodes=(source,),
                variables=(arg.arg,),
                confidence=0.55,
                root_trust="parameter_unknown",
                access=None
                if {"*", arg.arg} & self._access_unstable[function]
                else AccessFact(frozenset({(source.node_id, arg.arg)}), True),
            )
            self.summary.variable_origins[arg.arg] = source

        # ``continue``/``break`` never cross a function boundary.
        enclosing_loops, self._loop_exit_states = self._loop_exit_states, []
        try:
            for stmt in node.body:
                self._process_stmt(stmt, state, function)
        finally:
            self._loop_exit_states = enclosing_loops

    def _process_stmt(
        self,
        stmt: ast.stmt,
        state: dict[str, _ExpressionState],
        function: str,
    ) -> None:
        self._statement_order += 1
        self._current_statement_order = self._statement_order
        self._current_guard_context = self._statement_contexts.get(id(stmt))
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            nested_name = f"{function}.{stmt.name}"
            self.summary.functions.append(nested_name)
            self._analyze_function(stmt, function_name=nested_name)
            return

        if isinstance(stmt, ast.Assign):
            expr_state = self._eval_expr(stmt.value, state, function)
            self._scan_expr_for_sinks(stmt.value, state, function)
            for target in stmt.targets:
                self._assign_target(target, expr_state, state, function, getattr(stmt, "lineno", None))
            return

        if isinstance(stmt, ast.AnnAssign):
            expr_state = (
                self._eval_expr(stmt.value, state, function)
                if stmt.value is not None
                else _ExpressionState()
            )
            if stmt.value is not None:
                self._scan_expr_for_sinks(stmt.value, state, function)
            self._assign_target(stmt.target, expr_state, state, function, getattr(stmt, "lineno", None))
            return

        if isinstance(stmt, ast.AugAssign):
            self._scan_expr_for_sinks(stmt.value, state, function)
            left = self._eval_expr(stmt.target, state, function)
            right = self._eval_expr(stmt.value, state, function)
            changed = _combine_states(left, right)
            self._assign_target(stmt.target, replace(changed, path_identity=None), state, function, getattr(stmt, "lineno", None))
            return

        if isinstance(stmt, ast.Expr):
            self._scan_expr_for_sinks(stmt.value, state, function)
            call = stmt.value
            if (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                    and call.func.attr in {"append", "extend", "insert", "update", "setdefault",
                                           "add", "discard", "remove", "pop", "clear", "sort", "reverse"}):
                receiver = path_value_name(call.func.value)
                if receiver and receiver in state:
                    incoming = self._eval_expr(call, state, function)
                    for name, binding in list(state.items()):
                        if name == receiver or receiver in binding.variables:
                            combined = _combine_states(binding, incoming)
                            state[name] = replace(
                                combined, binding_ambiguous=True, path_identity=None,
                                sanitizers=(), guarantees=(),
                                nodes=tuple(n for n in combined.nodes if n.kind not in {"sanitizer", "guarantee"}),
                            )
                    self._diagnose("mutation_source_attribution_incomplete", function=function, line=stmt.lineno)
            return

        if isinstance(stmt, ast.Return):
            if stmt.value is not None:
                self._scan_expr_for_sinks(stmt.value, state, function)
            return

        if isinstance(stmt, ast.With):
            for item in stmt.items:
                context_state = self._eval_expr(item.context_expr, state, function)
                self._scan_expr_for_sinks(item.context_expr, state, function)
                if item.optional_vars is not None:
                    self._assign_target(
                        item.optional_vars,
                        context_state,
                        state,
                        function,
                        getattr(item.context_expr, "lineno", getattr(stmt, "lineno", None)),
                    )
            for child in stmt.body:
                self._process_stmt(child, state, function)
            return

        if isinstance(stmt, (ast.If, ast.For, ast.AsyncFor, ast.While)):
            control_expression = (
                getattr(stmt, "test", None)
                or getattr(stmt, "iter", None)
            )
            if control_expression is not None:
                self._scan_expr_for_sinks(control_expression, state, function)
            containments = (
                self._containment_guards(stmt, state, function)
                if isinstance(stmt, ast.If)
                else ()
            )
            is_loop = not isinstance(stmt, ast.If)
            branch_states: list[dict[str, _ExpressionState]] = []
            all_branch_states: list[dict[str, _ExpressionState]] = []
            for index, branch in enumerate((list(stmt.body), list(stmt.orelse))):
                branch_state = dict(state)
                for containment in containments:
                    match, variable, guarantee = containment
                    if match.contained_if_true == (index == 0):
                        branch_state[variable] = _with_flow_node(branch_state[variable], guarantee)
                loop_body = is_loop and index == 0
                if loop_body:
                    self._loop_exit_states.append([])
                try:
                    for child in branch:
                        self._process_stmt(child, branch_state, function)
                        if suite_effect([child], self._noreturn):
                            break
                finally:
                    # Iterations left early still reach the code after the loop.
                    early_exits = self._loop_exit_states.pop() if loop_body else []
                all_branch_states.append(branch_state)
                effect = "" if is_loop else suite_effect(branch, self._noreturn)
                if effect == "loop" and self._loop_exit_states:
                    self._loop_exit_states[-1].append(branch_state)
                elif effect != "function":
                    branch_states.append(branch_state)
                branch_states.extend(early_exits)
            self._merge_control_flow_states(state, branch_states or all_branch_states)
            return

        if isinstance(stmt, ast.Try):
            # ``else`` runs after the whole body; a handler may start after any
            # body statement, so it starts from the merge of every state the
            # body can be left in, the entry state included.
            body_state = dict(state)
            reached = [dict(state)]
            for child in stmt.body:
                self._process_stmt(child, body_state, function)
                reached.append(dict(body_state))
            for child in stmt.orelse:
                self._process_stmt(child, body_state, function)
            branch_states = [body_state]
            if stmt.handlers:
                handler_entry = dict(state)
                self._merge_control_flow_states(handler_entry, reached)
                for handler in stmt.handlers:
                    handler_state = dict(handler_entry)
                    for child in handler.body:
                        self._process_stmt(child, handler_state, function)
                    branch_states.append(handler_state)
            self._merge_control_flow_states(state, branch_states)
            for child in stmt.finalbody:
                self._process_stmt(child, state, function)
            return

        for child in ast.iter_child_nodes(stmt):
            if isinstance(child, ast.expr):
                self._scan_expr_for_sinks(child, state, function)

    def _assign_target(
        self,
        target: ast.AST,
        expr_state: _ExpressionState,
        state: dict[str, _ExpressionState],
        function: str,
        line: int | None,
    ) -> None:
        target_names = _target_names(target)
        if isinstance(target, (ast.Tuple, ast.List, ast.Starred)):
            # P3: an element of an unpacked value is not the value itself, so
            # it inherits no access path (``a, b = ctx`` may bind one object).
            expr_state = replace(expr_state, access=None)
        for target_name in target_names:
            if isinstance(target, (ast.Subscript, ast.Attribute)):
                expr_state = _combine_states(state.get(target_name, _ExpressionState()), expr_state)
                expr_state = replace(
                    expr_state, binding_ambiguous=True, sanitizers=(), guarantees=(),
                    nodes=tuple(n for n in expr_state.nodes if n.kind not in {"sanitizer", "guarantee"}),
                )
            target_node = self._make_node(
                "variable",
                target_name,
                line,
                variable=target_name,
                function_name=function,
                column=getattr(target, "col_offset", None),
            )
            self.summary.definitions.setdefault(target_name, []).append(target_node)
            new_nodes = _append_node(expr_state.nodes, target_node)
            new_edges = _edges_for_nodes(new_nodes)
            self.summary.edges.extend(new_edges)
            assigned = replace(
                expr_state,
                nodes=new_nodes,
                variables=_dedupe_strings((*expr_state.variables, target_name)),
            )
            state[target_name] = assigned
            self.summary.variable_origins[target_name] = expr_state.source or target_node

    def _eval_expr(
        self,
        node: ast.AST | None,
        state: dict[str, _ExpressionState],
        function: str,
        *,
        depth: int = 0,
        call_stack: tuple[str, ...] = (),
    ) -> _ExpressionState:
        result = self._eval_expr_inner(node, state, function, depth=depth, call_stack=call_stack)
        access = self._access_fact(node, state, function)
        identity = describe_path(
            node,
            lambda name: self._path_binding(name, state).path_identity,
            lambda name: self._path_symbol_version(name, state, function),
            access=lambda part: self._access_fact(part, state, function),
        )
        # A predicate protects the checked value, not any later path assembled
        # from it. Only aliases and representation-preserving wrappers retain it.
        preserves_value = (
            isinstance(node, ast.Name)
            or (isinstance(node, ast.Attribute) and path_value_name(node) in state)
            or (
                isinstance(node, ast.Call)
                and len(node.args) == 1
                and not node.keywords
                and qualified_name(node.func) in {"str", "os.fspath", "Path", "pathlib.Path"}
            )
        )
        if not preserves_value:
            result = _without_containment(result)
        trust = self._root_trust(node, state, function) if node is not None else "unknown"
        concrete_path = node is not None and self._api_bindings.is_concrete_path(
            node, lambda name: state.get(name, _ExpressionState()).concrete_path
        )
        return replace(
            result,
            path_identity=identity,
            root_trust=trust,
            concrete_path=concrete_path,
            access=access,
        )

    def _access_fact(self, node: ast.AST | None, state, function: str) -> AccessFact | None:
        """P3: parameter data ``node`` may read, by access path."""
        if node is None:
            return None
        unstable = self._access_unstable.get(function, frozenset())

        def lookup(name: str) -> object:
            if "*" in unstable or name.split(".", 1)[0] in unstable:
                return None
            binding = state.get(name)
            if binding is None:
                return ACCESS_UNBOUND
            return None if binding.binding_ambiguous else binding.access

        return describe_access(node, lookup, self._source_kind)

    def _path_symbol_version(self, name: str, state, function: str) -> str:
        if name in self._module_path_shadows or name in self._function_path_shadows.get(
            function, ()
        ):
            return "shadowed"
        return _binding_revision(self._path_binding(name, state))

    def _root_trust(self, node: ast.AST, state, function: str) -> str:
        def lookup(name):
            binding = state.get(name, self._global_path_state.get(name))
            return (
                binding.root_trust
                if binding is not None and not binding.binding_ambiguous
                else ("unknown" if binding is not None else None)
            )

        return classify_root_trust(
            node,
            lookup,
            self._source_kind,
            lambda name: self._path_symbol_version(name, state, function),
        )

    def _path_binding(self, name: str, state: dict[str, _ExpressionState]) -> _ExpressionState:
        return state.get(name, self._global_path_state.get(name, _ExpressionState()))

    def _eval_expr_inner(
        self,
        node: ast.AST | None,
        state: dict[str, _ExpressionState],
        function: str,
        *,
        depth: int = 0,
        call_stack: tuple[str, ...] = (),
    ) -> _ExpressionState:
        if node is None:
            return _ExpressionState()
        if depth > self.max_depth:
            self._diagnose(
                "analysis_truncated_max_depth",
                function=function,
                line=getattr(node, "lineno", None),
            )
            return _ExpressionState()
        if not self._visit_node(node, function):
            return _ExpressionState()

        expr = _source_segment(node, self.source_code)
        line = getattr(node, "lineno", None)

        if isinstance(node, ast.Name):
            if node.id in state:
                self._record_use(node.id, line, function, getattr(node, "col_offset", None))
                return state[node.id]
            return _ExpressionState()

        if isinstance(node, (ast.Attribute, ast.Subscript)):
            binding = _expr_name(node)
            if binding and binding in state:
                return state[binding]

        source_kind = self._source_kind(node)
        if source_kind:
            source = self._make_node(
                "source",
                expr,
                line,
                variable=_expr_name(node) or "",
                function_name=function,
                metadata={"source_type": source_kind},
                column=getattr(node, "col_offset", None),
            )
            return _ExpressionState(
                source=source,
                nodes=(source,),
                variables=tuple(_names_in(node)),
                confidence=0.86,
            )

        if isinstance(node, ast.Call):
            call_name = _call_name(node) or ""
            lowered = call_name.lower()
            argument_nodes = [
                *node.args,
                *(kw.value for kw in node.keywords if kw.value is not None),
            ]
            argument_states = [
                self._eval_expr(
                    child,
                    state,
                    function,
                    depth=depth + 1,
                    call_stack=call_stack,
                )
                for child in argument_nodes
            ]
            arg_state = _ExpressionState()
            for child_state in argument_states:
                arg_state = _combine_states(arg_state, child_state)

            if lowered.endswith(".read") or lowered == "read":
                source = self._make_node(
                    "source",
                    expr,
                    line,
                    function_name=function,
                    metadata={"source_type": "file"},
                    column=getattr(node, "col_offset", None),
                )
                return _ExpressionState(
                    source=source,
                    nodes=(source,),
                    variables=tuple(_names_in(node)),
                    confidence=0.68,
                )

            declared_return_model = (
                self.return_models.get(call_name)
                or self.return_models.get(call_name.rsplit(".", 1)[-1])
            )
            return_model = None
            if declared_return_model is not None:
                return_model = self._resolve_return_model(
                    declared_return_model,
                    function=function,
                    line=line,
                    depth=depth,
                    call_stack=call_stack,
                )
                if return_model is None:
                    # A known same-file call whose model cannot be resolved is
                    # unknown, not an identity transform.  In particular, a
                    # depth/node/cycle cutoff must never turn into a positive
                    # source-to-sink path through the generic argument fallback.
                    return _ExpressionState()
            if return_model and return_model.kind == "constant":
                return _ExpressionState()
            if return_model and arg_state.active:
                selected_state = self._select_return_argument_state(
                    node,
                    argument_states,
                    return_model,
                )
                if not selected_state.active:
                    return _ExpressionState()
                kind = return_model.kind
                metadata = {"call_name": call_name, "source": "same_file_return_model"}
                if kind == "sanitizer":
                    # The helper's own name says nothing about its danger
                    # class; the sanitizer it returns does (P4).
                    metadata["sanitizer_call"] = return_model.call_name
                expression = return_model.expression
                if kind == "guarantee":
                    expression = return_model.expression or _guarantee_expression(call_name)
                if kind == "identity":
                    node_kind = "call"
                    expression = expr
                else:
                    node_kind = "guarantee" if kind == "guarantee" else "sanitizer"
                flow_node = self._make_node(
                    node_kind,
                    expression or expr,
                    line,
                    function_name=function,
                    metadata=metadata,
                    column=getattr(node, "col_offset", None),
                )
                return _with_flow_node(selected_state, flow_node)

            receiver_state = _ExpressionState()
            if declared_return_model is None and isinstance(node.func, ast.Attribute):
                receiver_state = self._eval_expr(
                    node.func.value,
                    state,
                    function,
                    depth=depth + 1,
                    call_stack=call_stack,
                )
            transform_state = _combine_states(receiver_state, arg_state)

            if self._is_sanitizer_call(lowered) and transform_state.active:
                sanitizer = self._make_node(
                    "sanitizer",
                    expr,
                    line,
                    function_name=function,
                    metadata={"call_name": call_name},
                    column=getattr(node, "col_offset", None),
                )
                return _with_flow_node(transform_state, sanitizer)

            if self._is_guarantee_call(lowered):
                guarantee = self._make_node(
                    "guarantee",
                    _guarantee_expression(call_name) or expr,
                    line,
                    function_name=function,
                    metadata={"call_name": call_name},
                    column=getattr(node, "col_offset", None),
                )
                if transform_state.source is not None:
                    return _with_flow_node(transform_state, guarantee)
                return _ExpressionState()

            # A receiver participates in the result of an unknown transforming
            # method (for example ``tainted_path.resolve()``), but it is not an
            # argument to a sink such as ``file.open()``.  Sink arguments are
            # evaluated independently by ``_sink_argument_states``.
            if self._sink_spec(node) is not None or (
                isinstance(node.func, ast.Attribute) and node.func.attr == "open"
            ):
                return arg_state
            return transform_state

        if isinstance(node, (ast.BinOp, ast.BoolOp, ast.Compare, ast.IfExp, ast.JoinedStr, ast.FormattedValue)):
            return self._combine_child_states(
                list(ast.iter_child_nodes(node)),
                state,
                function,
                depth=depth + 1,
                call_stack=call_stack,
            )

        if isinstance(node, (ast.Attribute, ast.Subscript)):
            return self._combine_child_states(
                list(ast.iter_child_nodes(node)),
                state,
                function,
                depth=depth + 1,
                call_stack=call_stack,
            )

        return self._combine_child_states(
            list(ast.iter_child_nodes(node)),
            state,
            function,
            depth=depth + 1,
            call_stack=call_stack,
        )

    def _scan_expr_for_sinks(
        self,
        node: ast.AST,
        state: dict[str, _ExpressionState],
        function: str,
    ) -> None:
        for child in self._walk_expression(node, function):
            if isinstance(child, ast.Call):
                self._maybe_record_sink_path(child, state, function)

    def _maybe_record_sink_path(
        self,
        call: ast.Call,
        state: dict[str, _ExpressionState],
        function: str,
    ) -> None:
        paths = self._api_bindings.select_paths(
            call, lambda name: state.get(name, _ExpressionState()).concrete_path
        )
        if paths:
            name = _call_name(call) or ""
            if self.extra_sinks and not any(pattern in name.lower() for pattern in self.extra_sinks):
                return
            for selected in paths:
                required = (
                    ("path.is_within_store",) if selected.operation == "read"
                    else ("storage.path.enforces_store_boundary", "path.is_within_store", "filename.matches_allowed_pattern")
                )
                self._record_sink_path(call, state, function, _SinkSpec(
                    name=name, category="path", cwe="CWE-22",
                    required_guarantees=required, selected_path=selected,
                ))
            return
        spec = self._sink_spec(call)
        if spec is None:
            return
        self._record_sink_path(call, state, function, spec)

    def _record_sink_path(self, call, state, function, spec: _SinkSpec) -> None:
        line = getattr(call, "lineno", None)
        call_expr = _source_segment(call, self.source_code)
        sink = self._make_node(
            "sink",
            call_expr,
            line,
            variable=spec.selected_path.role if spec.selected_path else "",
            function_name=function,
            metadata={"sink_name": spec.name, "category": spec.category, "cwe": spec.cwe,
                      **({"path_operation": spec.selected_path.operation,
                          "api_model": spec.selected_path.metadata()}
                         if spec.selected_path else {})},
            column=getattr(call, "col_offset", None),
        )

        states = self._sink_argument_states(call, spec, state, function)
        call_guarantees = self._call_guarantees(call, function)
        for expr_state in states:
            # Guards constrain a demonstrated flow; they are never a source of
            # taint by themselves.  A constant lookup with an owner/tenant
            # predicate must therefore remain path-free.
            if expr_state.source is None:
                continue
            guarantees = _dedupe_nodes((*expr_state.guarantees, *call_guarantees))
            source = expr_state.source
            value = call.args[0] if call.args else next(
                (keyword.value for keyword in call.keywords if keyword.arg in {"file", "filename", "path"}),
                call.func.value if isinstance(call.func, ast.Attribute) else None,
            )
            if spec.selected_path is not None:
                value = spec.selected_path.expression
            self._sink_guard_contexts[(sink.node_id, source.node_id)] = (
                path_value_name(value) if value is not None else "",
                _binding_revision(expr_state), self._current_guard_context,
            )
            nodes = _dedupe_nodes((*expr_state.nodes, *call_guarantees, sink))
            edges = _edges_for_nodes(nodes)
            # Only guards that count for this sink weigh on its verdict: a
            # lexical containment check (P1) and a sanitizer of another danger
            # class (P4) are kept as facts, never as counter-evidence.
            counted_guarantees = tuple(node for node in guarantees if guarantee_is_counted(node))
            counted_sanitizers = tuple(
                node
                for node in _dedupe_nodes(expr_state.sanitizers)
                if sanitizer_applies_to_sink(node, spec.category)
            )
            missing = _missing_for_sink(spec, counted_sanitizers, counted_guarantees)
            if (
                missing
                and spec.category == "path"
                and len(counted_guarantees) < len(guarantees)
            ):
                missing = _dedupe_strings((*missing, SYMLINK_RESOLUTION_MISSING))
            confidence = _path_confidence(spec, counted_sanitizers, counted_guarantees)
            self.summary.paths.append(DataFlowPath(
                source=source,
                sink=sink,
                nodes=nodes,
                edges=edges,
                file_path=self.filename,
                function_name=function,
                intermediate_variables=_dedupe_strings(expr_state.variables),
                sanitizers=_dedupe_nodes(expr_state.sanitizers),
                guarantees=guarantees,
                missing_sanitizers=missing,
                confidence=confidence,
                review_priority=_review_priority(
                    spec, missing, counted_guarantees, counted_sanitizers
                ),
                sink_category=spec.category,
                cwe=spec.cwe,
                source_attribution_ambiguous=expr_state.binding_ambiguous,
                merge_dropped_guards=tuple(
                    node
                    for node in _dedupe_nodes(expr_state.merge_dropped)
                    if node.node_id
                    not in {kept.node_id for kept in (*expr_state.sanitizers, *guarantees)}
                ),
                diagnostics=tuple(dict(item) for item in self.summary.diagnostics),
                truncation_reason=next(
                    (
                        str(item["reason"])
                        for item in self.summary.diagnostics
                        if str(item.get("reason", "")).startswith("analysis_truncated_")
                    ),
                    "",
                ),
            ))

    def _sink_argument_states(
        self,
        call: ast.Call,
        spec: _SinkSpec,
        state: dict[str, _ExpressionState],
        function: str,
    ) -> list[_ExpressionState]:
        if spec.selected_path is not None:
            return [self._eval_expr(spec.selected_path.expression, state, function)]
        if spec.category == "query":
            return [
                self._eval_expr(kw.value, state, function)
                for kw in call.keywords
                if kw.arg in {"filename", "path", "slug", "uuid", "id", "object_id"}
            ]
        if spec.category == "command":
            return [self._eval_expr(call.args[0], state, function)] if call.args else []
        if spec.category in {"path", "network", "template", "deserialization"}:
            if call.args:
                return [self._eval_expr(call.args[0], state, function)]
            return [
                self._eval_expr(kw.value, state, function)
                for kw in call.keywords
                if kw.arg in {"file", "filename", "path", "url", "data", "value"}
            ]
        return [self._combine_child_states([*call.args, *(kw.value for kw in call.keywords)], state, function)]

    def _sink_spec(self, call: ast.Call) -> _SinkSpec | None:
        name = _call_name(call) or ""
        lowered = name.lower()
        if self.extra_sinks and not any(pattern in lowered for pattern in self.extra_sinks):
            return None
        if lowered.endswith("filter_by"):
            return _SinkSpec(
                name=name,
                category="query",
                cwe="CWE-639",
                required_guarantees=("query.scoped_to_current_source", "query.scoped_to_current_user"),
                severity="high",
            )
        if lowered in {"os.system", "os.popen"}:
            return _SinkSpec(name=name, category="command", cwe="CWE-78", required_guarantees=("command.shell_safe",), severity="critical")
        if lowered in {"subprocess.run", "subprocess.call", "subprocess.popen"} and _kw_is_true(call, "shell"):
            return _SinkSpec(name=name, category="command", cwe="CWE-78", required_guarantees=("command.shell_safe",), severity="critical")
        if lowered in {"requests.get", "requests.post", "requests.put", "httpx.get", "httpx.post", "urlopen", "urllib.request.urlopen"}:
            return _SinkSpec(name=name, category="network", cwe="CWE-918", required_guarantees=("url.is_allowlisted",), severity="high")
        if lowered.endswith("markup") or lowered == "markup":
            return _SinkSpec(
                name=name,
                category="template",
                cwe="CWE-79",
                required_guarantees=("html_output.user_values_escaped", "markup.has_unescaped_user_input == false"),
                severity="high",
            )
        if lowered in {"pickle.loads", "pickle.load", "yaml.load", "yaml.unsafe_load", "marshal.loads"}:
            return _SinkSpec(name=name, category="deserialization", cwe="CWE-502", required_guarantees=("deserialization.input_trusted",), severity="critical")
        return None

    def _call_guarantees(self, call: ast.Call, function: str) -> tuple[DataFlowNode, ...]:
        name = (_call_name(call) or "").lower()
        guarantees: list[DataFlowNode] = []
        if name.endswith("filter_by"):
            for kw in call.keywords:
                if kw.arg in {"source_id", "source_uuid"} and _looks_current_principal(kw.value):
                    guarantees.append(self._make_node(
                        "guarantee",
                        "query.scoped_to_current_source == true",
                        getattr(call, "lineno", None),
                        function_name=function,
                        metadata={"call_name": _call_name(call), "keyword": kw.arg},
                    ))
                if kw.arg in {"user_id", "owner_id"} and _looks_current_principal(kw.value):
                    guarantees.append(self._make_node(
                        "guarantee",
                        "query.scoped_to_current_user == true",
                        getattr(call, "lineno", None),
                        function_name=function,
                        metadata={"call_name": _call_name(call), "keyword": kw.arg},
                    ))
        return tuple(guarantees)

    def _containment_guards(
        self,
        statement: ast.If,
        state: dict[str, _ExpressionState],
        function: str,
    ) -> tuple[tuple[ContainmentTest, str, DataFlowNode], ...]:
        matches = containment_branch_facts(
            statement.test, lambda name: self._path_symbol_version(name, state, function)
        )
        if not matches:
            pending = [statement.test]
            seen_calls = set()
            tested_values: list[str] = []
            while pending and self._guard_inspection_nodes < 8192:
                node = pending.pop()
                self._guard_inspection_nodes += 1
                candidate = classify_containment_test(node)
                if candidate is not None and id(candidate.call) not in seen_calls:
                    seen_calls.add(id(candidate.call))
                    reasons = [
                        "bool_composition"
                        if isinstance(statement.test, (ast.BoolOp, ast.UnaryOp))
                        else "unsupported_condition"
                    ]
                    reasons.extend(self._guard_refusal_reasons(candidate, state, function))
                    self._observe_guard(statement, candidate, state, function, reasons)
                if isinstance(node, (ast.Name, ast.Attribute)):
                    name = qualified_name(node)
                    tracked = state.get(name) if name else None
                    if tracked is not None and tracked.source is not None:
                        if name not in tested_values and len(tested_values) < 4:
                            tested_values.append(name)
                pending.extend(reversed(list(ast.iter_child_nodes(node))))
            if pending:
                self._guard_observations_truncated = True
                self._diagnose("guard_observability_truncated", function=function)
            elif not seen_calls and not _presence_test(statement.test):
                # A condition on a tracked value that no containment model
                # recognizes: it earns no credit, and it must leave a trace so
                # "nothing seen" and "seen but not modeled" stay distinguishable.
                for name in tested_values:
                    self._observe_unrecognized_guard(statement, name, state, function)
            return ()
        return tuple(
            result
            for match in matches
            if (result := self._resolved_containment_guard(statement, match, state, function))
            is not None
        )

    def _resolved_containment_guard(self, statement, match, state, function):
        assumptions: list[dict[str, str]] = []
        reasons = self._guard_refusal_reasons(match, state, function, assumptions)
        if reasons:
            self._observe_guard(statement, match, state, function, reasons)
            return None
        variable = path_value_name(match.value)
        current = state[variable]
        root = root_identity(
            match.root, lambda name: _binding_revision(self._path_binding(name, state))
        )
        mode = current.path_identity.normalization
        guarantee = self._make_node(
            "guarantee",
            "path.is_within_store == true",
            getattr(match.call, "lineno", None),
            variable=variable,
            function_name=function,
            metadata={
                "call_name": _call_name(match.call),
                "guard_condition": _source_segment(statement.test, self.source_code),
                "result_used": True,
                "containment_mode": mode,
                "root": _source_segment(match.root, self.source_code),
                "root_identity": root,
                "check_kind": match.kind,
                "contained_if_true": match.contained_if_true,
                "residual_risks": ["path.symlink_resolution_not_proven"]
                if mode == "lexical"
                else [],
                # P2, P3: the credit holds only under these stated assumptions.
                **(
                    {"assumptions": [item["assumption"] for item in assumptions]}
                    if assumptions
                    else {}
                ),
            },
            column=getattr(match.call, "col_offset", None),
        )
        self._observe_guard(
            statement,
            match,
            state,
            function,
            ("lexical_only",) if mode == "lexical" else (),
            guarantee.node_id,
            assumptions,
        )
        return match, variable, guarantee

    def _root_value_relation(self, match: ContainmentTest, state, function: str) -> str:
        """P3 fact: how the root's input relates to the guarded value's input.

        ``same_input``: the root reads data the joined part also reads.
        ``distinct_attribute``: both read distinct, non-nested attributes or
        constant keys of one parameter. Anything else, including a whole
        object read on either side, is ``unknown``.
        """
        current = state.get(path_value_name(match.value))
        identity = current.path_identity if current is not None else None
        tail = identity.tail if identity is not None else None
        root = self._access_fact(match.root, state, function)
        if tail is None or root is None or not tail or not root.paths:
            return "unknown"
        value_paths = {access_path_key(path) for path in tail}
        root_paths = {access_path_key(path) for path in root.paths}
        if value_paths & root_paths:
            return "same_input"
        if len({path[0] for path in (*value_paths, *root_paths)}) != 1:
            return "unknown"
        for value_path in value_paths:
            for root_path in root_paths:
                shorter = min(len(value_path), len(root_path))
                if value_path[:shorter] == root_path[:shorter]:
                    return "unknown"  # one reads the other, e.g. ``ctx`` or ``ctx.env``
        return "distinct_attribute"

    def _guard_refusal_reasons(
        self,
        match: ContainmentTest,
        state,
        function,
        assumptions: list[dict[str, str]] | None = None,
    ) -> list[str]:
        """Reasons to refuse the guard; credit assumptions go to ``assumptions``.

        A root that is credited only under an assumption (configuration root,
        P2; distinct attribute of the value's source object, P3) adds no
        reason: it adds an assumption the case must carry.
        """
        current = state.get(path_value_name(match.value))
        root_name = path_value_name(match.root)
        root_state = self._path_binding(root_name, state)
        root = root_identity(
            match.root, lambda name: _binding_revision(self._path_binding(name, state))
        )
        reasons = []
        if match.kind == "undelimited_prefix":
            # Decision P1 (2026-11-14): never credited, whatever the normalization.
            reasons.append("prefix_without_separator")
        if (
            match.kind == "commonpath"
            and self._path_symbol_version(
                qualified_name(match.call.func).split(".", 1)[0], state, function
            )
            != "unbound"
        ):
            reasons.append("path_namespace_shadowed")
        if current is None or current.source is None:
            reasons.append("value_not_tracked")
        if current is not None and current.binding_ambiguous:
            reasons.append("value_ambiguous")
        identity = current.path_identity if current is not None else None
        if identity is None or not identity.normalization:
            reasons.append("not_normalized")
        if not root:
            reasons.append("root_unbound")
        elif identity is not None and identity.root != root:
            same_symbol = bool(
                root_name and identity.root and identity.root.startswith(root_name + "@")
            )
            reasons.append("root_reassigned" if same_symbol else "other_root")
        trust = self._root_trust(match.root, state, function)
        credit: list[dict[str, str]] = []
        if trust == "parameter_unknown":
            relation = self._root_value_relation(match, state, function)
            if relation == "same_input":
                # P3: the root is read from the very input the value comes
                # from, so whoever controls the value controls the root.
                reasons.insert(0, "root_tainted")
            elif relation == "distinct_attribute":
                credit.append(
                    {"reason": "root_same_object", "assumption": ROOT_ATTRIBUTE_INDEPENDENT}
                )
            else:
                reasons.append("root_parameter_unknown")
        elif trust == "configuration" and self._environment_mutable:
            # The module writes the process environment: an environment read
            # is no longer configuration the deployment fixed (P2).
            reasons.append("root_configuration_mutable")
        elif trust == "configuration":
            credit.append(
                {
                    "reason": "root_configuration_assumption",
                    "assumption": ROOT_CONFIGURATION_TRUSTED,
                }
            )
        elif trust == "unknown":
            reasons.append("root_trust_unknown")
        elif trust == "remote_demonstrated" and "root_tainted" not in reasons:
            # A demonstrated attacker-controlled root is the primary refusal
            # even when combining it with another input also makes the value
            # ambiguous. Retain every secondary diagnostic below it.
            reasons.insert(0, "root_tainted")
        if root_state.binding_ambiguous:
            reasons.append("root_ambiguous")
        if self._path_bindings_incomplete and root_name and root_name not in state:
            reasons.append("root_index_incomplete")
        if assumptions is not None and not reasons:
            assumptions.extend(credit)
        return reasons

    def _select_return_argument_state(
        self,
        call: ast.Call,
        states: list[_ExpressionState],
        model: _ReturnModel,
    ) -> _ExpressionState:
        if model.argument_index is None:
            selected = _ExpressionState()
            for item in states:
                selected = _combine_states(selected, item)
            return selected

        function_name = (_call_name(call) or "").rsplit(".", 1)[-1]
        signature = self.return_signatures.get(function_name)
        if signature is None or model.argument_index >= len(signature.parameters):
            if model.argument_index < len(states):
                return states[model.argument_index]
            return _ExpressionState()

        parameter_name = signature.parameters[model.argument_index]
        positional_parameters = list(signature.positional_parameters)
        if (
            signature.implicit_receiver
            and isinstance(call.func, ast.Attribute)
            and positional_parameters
        ):
            positional_parameters = positional_parameters[1:]

        if parameter_name in positional_parameters:
            position = positional_parameters.index(parameter_name)
            if position < len(call.args):
                return states[position]

        keyword_offset = len(call.args)
        for index, keyword in enumerate(call.keywords):
            if keyword.arg == parameter_name:
                return states[keyword_offset + index]
        return _ExpressionState()

    def _combine_child_states(
        self,
        nodes: Iterable[ast.AST],
        state: dict[str, _ExpressionState],
        function: str,
        *,
        depth: int = 0,
        call_stack: tuple[str, ...] = (),
    ) -> _ExpressionState:
        combined = _ExpressionState()
        for node in nodes:
            child_state = self._eval_expr(
                node,
                state,
                function,
                depth=depth,
                call_stack=call_stack,
            )
            combined = _combine_states(combined, child_state)
        return combined

    def _resolve_return_model(
        self,
        model: _ReturnModel,
        *,
        function: str,
        line: int | None,
        depth: int,
        call_stack: tuple[str, ...],
    ) -> _ReturnModel | None:
        if self._visited_nodes >= self.max_nodes:
            self._diagnose(
                "analysis_truncated_max_nodes",
                function=function,
                line=line,
                call=model.call_name or None,
            )
            return None
        self._visited_nodes += 1
        if model.kind != "delegate":
            return model
        delegate = model.call_name.rsplit(".", 1)[-1]
        if depth + 1 > self.max_depth:
            self._diagnose(
                "analysis_truncated_max_depth",
                function=function,
                line=line,
            )
            return None
        if self.cycle_detection and delegate in call_stack:
            self._diagnose("cycle_detected", function=function, line=line, call=delegate)
            return None
        delegated = self.return_models.get(delegate)
        if delegated is None:
            return None
        resolved = self._resolve_return_model(
            delegated,
            function=function,
            line=line,
            depth=depth + 1,
            call_stack=(*call_stack, delegate),
        )
        if resolved is None:
            return None
        return replace(resolved, argument_index=model.argument_index)

    @staticmethod
    def _merge_control_flow_states(
        state: dict[str, _ExpressionState],
        branches: list[dict[str, _ExpressionState]],
    ) -> None:
        names = set(state)
        for branch in branches:
            names.update(branch)
        for name in names:
            candidates = [branch[name] for branch in branches if name in branch]
            active = [candidate for candidate in candidates if candidate.active]
            if not active:
                state.pop(name, None)
                continue
            unsanitized = [
                candidate
                for candidate in active
                if not candidate.sanitizers and not candidate.guarantees
            ]
            selected = (unsanitized or active)[0]
            origins = _dedupe_nodes(
                node for candidate in active for node in candidate.nodes if node.kind == "source"
            )
            if len(origins) > 1:
                selected = replace(
                    selected,
                    nodes=_dedupe_nodes((*origins, *(node for node in selected.nodes
                        if node.kind not in {"source", "sanitizer", "guarantee"}))),
                    sanitizers=(), guarantees=(),
                )
            versions = {_binding_revision(candidate) for candidate in candidates}
            ambiguous = len(candidates) != len(branches) or len(versions) != 1 or any(candidate.binding_ambiguous for candidate in candidates)
            common_guards = set.intersection(*(set(node.node_id for node in candidate.guarantees) for candidate in candidates))
            if any(node.metadata.get("check_kind") and node.node_id not in common_guards for node in selected.guarantees):
                selected = _without_containment(selected)
            if len(active) > 1:
                # P1/P4: the sink category is not known at a merge, so a branch
                # whose guards might not count must not borrow its neighbour's
                # credit. A guard survives only when every branch carrying data
                # has it: the same guarantee property, or a sanitizer of the same
                # danger class, whatever the branch order.
                shared_properties = set.intersection(*(
                    {_guarantee_key(node) for node in candidate.guarantees}
                    for candidate in active
                ))
                shared_classes = set.intersection(*(
                    {sanitizer_danger_class(node) for node in candidate.sanitizers}
                    for candidate in active
                ))

                def shared(node: DataFlowNode) -> bool:
                    if node.kind == "sanitizer":
                        return sanitizer_danger_class(node) in shared_classes
                    return _guarantee_key(node) in shared_properties

                removed = {
                    node.node_id
                    for node in (*selected.sanitizers, *selected.guarantees)
                    if not shared(node)
                }
                dropped = _dedupe_nodes(
                    node
                    for candidate in active
                    for node in (*candidate.sanitizers, *candidate.guarantees)
                    if not shared(node)
                )
                if removed or dropped:
                    selected = replace(
                        selected,
                        sanitizers=tuple(n for n in selected.sanitizers if n.node_id not in removed),
                        guarantees=tuple(n for n in selected.guarantees if n.node_id not in removed),
                        nodes=tuple(n for n in selected.nodes if n.node_id not in removed),
                        merge_dropped=_dedupe_nodes((*selected.merge_dropped, *dropped)),
                    )
            identities = {candidate.path_identity for candidate in candidates}
            accesses = {candidate.access for candidate in candidates}
            state[name] = replace(
                selected, binding_ambiguous=ambiguous,
                path_identity=selected.path_identity if not ambiguous and len(identities) == 1 else None,
                concrete_path=len(candidates) == len(branches) and all(candidate.concrete_path for candidate in candidates),
                access=selected.access if not ambiguous and len(accesses) == 1 else None,
            )

    def _walk_expression(self, node: ast.AST, function: str) -> Iterable[ast.AST]:
        stack: list[tuple[ast.AST, int]] = [(node, 0)]
        while stack:
            current, depth = stack.pop()
            if depth > self.max_depth:
                self._diagnose(
                    "analysis_truncated_max_depth",
                    function=function,
                    line=getattr(current, "lineno", None),
                )
                continue
            if not self._visit_node(current, function):
                return
            yield current
            children = list(ast.iter_child_nodes(current))
            stack.extend((child, depth + 1) for child in reversed(children))

    def _visit_node(self, node: ast.AST, function: str) -> bool:
        if self._visited_nodes >= self.max_nodes:
            self._diagnose(
                "analysis_truncated_max_nodes",
                function=function,
                line=getattr(node, "lineno", None),
            )
            return False
        self._visited_nodes += 1
        return True

    def _diagnose(self, reason: str, **context: Any) -> None:
        payload = {"reason": reason, **{key: value for key, value in context.items() if value is not None}}
        key = (reason, tuple(sorted(payload.items())))
        if key in self._diagnostic_keys:
            return
        self._diagnostic_keys.add(key)
        self.summary.diagnostics.append(payload)

    def _source_kind(self, node: ast.AST) -> str:
        name = (_call_name(node) if isinstance(node, ast.Call) else _expr_name(node)) or ""
        lowered = name.lower()
        if isinstance(node, ast.Call) and name.rsplit(".", 1)[-1] in self.local_function_names:
            return ""
        if any(pattern == lowered or lowered.startswith(pattern + ".") for pattern in self.sources):
            if "environ" in lowered or "getenv" in lowered:
                return "environment"
            return "user_input"
        if isinstance(node, ast.Subscript):
            base = (_expr_name(node.value) or "").lower()
            if any(base == pattern or base.startswith(pattern + ".") for pattern in self.sources):
                return "environment" if "environ" in base else "user_input"
        return ""

    def _is_sanitizer_call(self, lowered_call_name: str) -> bool:
        return any(
            lowered_call_name == pattern
            or lowered_call_name.endswith("." + pattern)
            for pattern in self.sanitizers
        )

    def _is_guarantee_call(self, lowered_call_name: str) -> bool:
        return any(pattern in lowered_call_name for pattern in _PATH_GUARANTEE_BY_PATTERN)

    def _record_use(
        self,
        name: str,
        line: int | None,
        function: str,
        column: int | None = None,
    ) -> None:
        node = self._make_node(
            "use",
            name,
            line,
            variable=name,
            function_name=function,
            column=column,
        )
        self.summary.uses.setdefault(name, []).append(node)

    def _make_node(
        self,
        kind: str,
        expression: str,
        line: int | None,
        *,
        variable: str = "",
        function_name: str = "",
        metadata: dict[str, Any] | None = None,
        column: int | None = None,
    ) -> DataFlowNode:
        expression = _clean_expr(expression)
        node_metadata = dict(metadata or {})
        node_metadata.setdefault("file", self.filename)
        node_metadata.setdefault("line", line)
        node_metadata.setdefault("column", column)
        node_metadata.setdefault("function", function_name)
        node_metadata.setdefault("statement_order", self._current_statement_order)
        return DataFlowNode(
            node_id=_stable_id(
                self.filename,
                function_name,
                line,
                column,
                self._current_statement_order,
                kind,
                expression,
                variable,
            ),
            kind=kind,
            expression=expression,
            line=line,
            variable=variable,
            function_name=function_name,
            metadata=node_metadata,
            file_path=self.filename,
            column=column,
            statement_order=self._current_statement_order,
        )

    @staticmethod
    def _dedupe_paths(paths: Iterable[DataFlowPath]) -> list[DataFlowPath]:
        seen = set()
        result = []
        for path in paths:
            key = (
                path.file_path,
                path.function_name,
                path.source.expression,
                path.sink.expression,
                path.sink.variable,
                path.sink_line,
                path.sink.column,
                path.source_line,
                path.source.column,
                tuple(node.expression for node in path.nodes),
            )
            if key in seen:
                continue
            seen.add(key)
            result.append(path)
        return result


def _path_to_hypothesis_payload(path: DataFlowPath) -> dict[str, Any]:
    return {
        "source": path.source.expression,
        "source_origins": [node.to_dict() for node in path.source_origins],
        "source_ambiguous": path.source_ambiguous,
        "sink": path.sink.expression,
        "path": [node.expression for node in path.nodes],
        "nodes": [node.to_dict() for node in path.nodes],
        "edges": [edge.to_dict() for edge in path.edges],
        "intermediate_variables": list(path.intermediate_variables),
        # Only guards that count for this sink (P1, P4); the others stay in
        # ``nodes`` and are listed with their reason in ``uncounted_guards``.
        "sanitizers": [node.expression for node in path.counted_sanitizers],
        "guarantees": [node.expression for node in path.counted_guarantees],
        "missing_sanitizers": list(path.missing_sanitizers),
        "missing_guarantees": list(path.missing_sanitizers),
        "confidence": round(float(path.confidence), 3),
        "review_priority": path.review_priority,
        "file": path.file_path,
        "function": path.function_name,
        "source_line": path.source_line,
        "sink_line": path.sink_line,
        "source_column": path.source.column,
        "sink_column": path.sink.column,
        "sink_category": path.sink_category,
        **({"api_model": dict(path.sink.metadata["api_model"])} if "api_model" in path.sink.metadata else {}),
        **({"path_operation": path.sink.metadata["path_operation"]} if "path_operation" in path.sink.metadata else {}),
        "cwe": path.cwe,
        "diagnostics": [dict(item) for item in path.diagnostics],
        "rejection_reason": path.rejection_reason,
        "truncation_reason": path.truncation_reason,
        "reason": path.rejection_reason or path.truncation_reason,
        "guard_rejections": [dict(item) for item in path.guard_rejections],
        **_guard_credit_payload(path),
    }


def _guard_credit_payload(path: DataFlowPath) -> dict[str, Any]:
    """Uncounted guards and credit assumptions, present only when non-empty."""
    uncounted = [dict(item) for item in path.uncounted_guards]
    assumptions = list(path.assumptions)
    return {
        **({"uncounted_guards": uncounted} if uncounted else {}),
        **({"assumptions": assumptions} if assumptions else {}),
        **(
            {"guard_assumptions": [dict(item) for item in path.guard_assumptions]}
            if path.guard_assumptions
            else {}
        ),
    }


def _summary_map(
    summaries: dict[str, DataFlowSummary] | Iterable[DataFlowSummary],
) -> dict[str, DataFlowSummary]:
    if isinstance(summaries, dict):
        # A caller's lookup alias is not evidence of the analyzed file identity.
        summaries = summaries.values()
    return {_norm_path(summary.file_path): summary for summary in summaries}


def _categories_for_finding(finding: Finding) -> set[str]:
    cwe = str(finding.cwe or "").upper()
    text = " ".join([
        str(finding.rule_id or ""),
        str(finding.title or ""),
        str(finding.description or ""),
        str(finding.evidence or ""),
    ]).lower()
    if cwe in {"CWE-22", "CWE-73"} or "path traversal" in text:
        return {"path", "CWE-22", "CWE-73"}
    if cwe == "CWE-502" or "pickle" in text or "deserial" in text:
        return {"deserialization", "CWE-502"}
    if cwe == "CWE-79" or "xss" in text or "markup" in text or "html" in text:
        return {"template", "CWE-79"}
    if cwe in {"CWE-639", "CWE-862", "CWE-863"} or any(token in text for token in ["idor", "access control", "filter_by", "source_id", "user_id"]):
        return {"query", "CWE-639", "CWE-862", "CWE-863"}
    if cwe == "CWE-78" or "command" in text or "shell" in text:
        return {"command", "CWE-78"}
    if cwe == "CWE-918" or "ssrf" in text:
        return {"network", "CWE-918"}
    return set()


# Decision P1 (2026-11-14): the missing guarantee a lexical-only containment
# check leaves open, mirroring its residual risk.
SYMLINK_RESOLUTION_MISSING = "path.symlink_resolution_proven"

# Decisions P2 and P3 (2026-11-14): a guard credited under an assumption keeps
# it visible on the guarantee node, on the path and on the audit case.
ROOT_CONFIGURATION_TRUSTED = "root.configuration_trusted"
ROOT_ATTRIBUTE_INDEPENDENT = "root.attribute_not_controlled_by_value_input"

# Decision P4 (2026-11-14): a sanitizer acts only on its own danger class. The
# sink categories each taxonomy class protects. A taxonomy class absent from
# this table (``schema_validation``, ``dependency_validation``) protects no
# sink. Only a name outside the taxonomy, which a caller declared itself, keeps
# applying to every sink: its class is unknown, not another one.
_SANITIZER_SINK_CATEGORIES = {
    "path": frozenset({"path"}),
    "xss": frozenset({"template"}),
}


_MUTATING_METHODS = frozenset({
    "update", "setdefault", "pop", "popitem", "clear", "append", "extend", "insert",
    "remove", "add", "discard", "sort", "reverse", "__setitem__", "__delitem__",
    "__setattr__", "__delattr__",
})


def _access_root_name(expr: ast.AST) -> str:
    """Name an attribute/subscript/call chain starts from, '' otherwise."""
    for _ in range(64):
        if isinstance(expr, (ast.Attribute, ast.Subscript, ast.Starred)):
            expr = expr.value
        elif isinstance(expr, ast.Call):
            expr = expr.func
        else:
            break
    return expr.id if isinstance(expr, ast.Name) else ""


def _mutation_roots(expr: ast.AST) -> set[str]:
    """Names whose data a write through ``expr`` may change.

    The chain's root name, plus every name passed to a call met on the way:
    ``vars(ctx)["env"] = …`` and ``getattr(ctx, "env")["file"] = …`` write
    ``ctx``.
    """
    roots: set[str] = set()
    for _ in range(64):
        if isinstance(expr, (ast.Attribute, ast.Subscript, ast.Starred)):
            expr = expr.value
        elif isinstance(expr, ast.Call):
            for argument in (*expr.args, *(keyword.value for keyword in expr.keywords)):
                roots |= {item.id for item in ast.walk(argument) if isinstance(item, ast.Name)}
            expr = expr.func
        elif isinstance(expr, ast.NamedExpr):
            roots.add(expr.target.id)  # ``(c := ctx).env = …`` writes ``ctx``
            expr = expr.value
        else:
            break
    if isinstance(expr, ast.Name):
        roots.add(expr.id)
    return roots


def _access_unstable_names(function: ast.AST, parameters: set[str]) -> frozenset[str]:
    """P3: names whose access path a local reading cannot vouch for.

    The dataflow assigns plain assignments only. A name also bound by a loop,
    ``with``, ``except``, walrus, import, ``global``/``nonlocal``, ``del``,
    a nested definition or a ``match`` pattern is unstable, and so is a
    parameter whose data is written in place, directly or through a local
    alias (``env = ctx.env; env["file"] = …``). ``"*"`` means every name.
    """
    nodes: list[ast.AST] = []
    pending = list(getattr(function, "body", ()))
    while pending:
        if len(nodes) >= 8192:
            return frozenset({"*"})
        node = pending.pop()
        nodes.append(node)
        pending.extend(ast.iter_child_nodes(node))

    def names(target: ast.AST | None) -> set[str]:
        if target is None:
            return set()
        return {item.id for item in ast.walk(target) if isinstance(item, ast.Name)}

    unstable: set[str] = set()
    links: dict[str, set[str]] = {}
    mutated: set[str] = set()
    match_names = tuple(
        getattr(ast, kind) for kind in ("MatchAs", "MatchStar") if hasattr(ast, kind)
    )
    def link(target: ast.AST | None, value: ast.AST | None) -> None:
        for name in names(target):
            links.setdefault(name, set()).update(names(value))

    for node in nodes:
        if isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            # The analysis walks a loop body once: a name stored anywhere in a
            # loop may hold, at the guard, a value from a later iteration.
            unstable |= {
                item.id
                for item in ast.walk(node)
                if isinstance(item, ast.Name) and isinstance(item.ctx, (ast.Store, ast.Del))
            }
            if not isinstance(node, ast.While):
                link(node.target, node.iter)
        elif isinstance(node, ast.comprehension):
            unstable |= names(node.target)
            link(node.target, node.iter)
        elif isinstance(node, ast.NamedExpr):
            unstable |= names(node.target)
            link(node.target, node.value)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            unstable.add(node.name)
        elif isinstance(node, ast.withitem):
            unstable |= names(node.optional_vars)
            link(node.optional_vars, node.context_expr)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            unstable |= {(alias.asname or alias.name).split(".", 1)[0] for alias in node.names}
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            unstable |= set(node.names)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            unstable.add(node.name)
        elif isinstance(node, ast.Delete):
            unstable |= {item.id for item in node.targets if isinstance(item, ast.Name)}
        elif match_names and isinstance(node, match_names) and getattr(node, "name", None):
            unstable.add(node.name)
        elif hasattr(ast, "MatchMapping") and isinstance(node, ast.MatchMapping) and node.rest:
            unstable.add(node.rest)
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            read = names(node.value)
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, (ast.Name, ast.Tuple, ast.List, ast.Starred)):
                    for name in names(target):
                        links.setdefault(name, set()).update(read)
                if isinstance(target, (ast.Tuple, ast.List, ast.Starred)):
                    # Unpacked elements carry no access path (``_assign_target``).
                    unstable |= names(target)
        if isinstance(node, (ast.Attribute, ast.Subscript)) and isinstance(node.ctx, (ast.Store, ast.Del)):
            mutated |= _mutation_roots(node)
        elif isinstance(node, ast.AugAssign):
            mutated |= _mutation_roots(node.target)
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr in _MUTATING_METHODS:
                # ``env.update(...)`` writes ``env``; ``dict.update(ctx.env, …)``
                # and ``object.__setattr__(ctx, …)`` write their first argument.
                mutated |= _mutation_roots(node.func.value)
                if node.args:
                    mutated |= _mutation_roots(node.args[0])
            elif (
                isinstance(node.func, ast.Name)
                and node.func.id in {"setattr", "delattr"}
                and node.args
            ):
                mutated |= _mutation_roots(node.args[0])

    def aliased_parameters(name: str) -> set[str]:
        seen, todo, found = set(), [name], set()
        while todo and len(seen) < 4096:
            current = todo.pop()
            if current in seen:
                continue
            seen.add(current)
            if current in parameters:
                found.add(current)
            todo.extend(links.get(current, ()))
        return found

    for root in mutated:
        if root:
            unstable |= aliased_parameters(root)
    return frozenset(unstable)


def guarantee_is_counted(node: DataFlowNode) -> bool:
    """Decision P1: a lexical containment check is a recorded fact, never proof."""
    return node.metadata.get("containment_mode") != "lexical"


def sanitizer_danger_class(node: DataFlowNode) -> str:
    """Danger class of a sanitizer node from the taxonomy, '' when unknown.

    The most specific matching pattern wins (``html.escape`` before
    ``escape``), with the same name matching rule as sanitizer detection.
    """
    metadata = node.metadata if isinstance(node.metadata, dict) else {}
    name = str(metadata.get("sanitizer_call") or metadata.get("call_name") or "")
    if not name:
        name = node.expression.split("(", 1)[0]
    lowered = name.strip().lower()
    best, category = "", ""
    for pattern in SANITIZER_PATTERNS:
        candidate = pattern.name.lower()
        if (lowered == candidate or lowered.endswith("." + candidate)) and len(candidate) > len(best):
            best, category = candidate, pattern.category
    return category


def sanitizer_applies_to_sink(node: DataFlowNode, sink_category: str) -> bool:
    danger_class = sanitizer_danger_class(node)
    if not danger_class:
        return True  # caller-declared name outside the taxonomy
    return sink_category in _SANITIZER_SINK_CATEGORIES.get(danger_class, frozenset())


def _missing_for_sink(
    spec: _SinkSpec,
    sanitizers: tuple[DataFlowNode, ...],
    guarantees: tuple[DataFlowNode, ...],
) -> tuple[str, ...]:
    guarantee_text = " ".join(node.expression.lower() for node in guarantees if node.metadata.get("containment_mode") != "lexical")
    sanitizer_text = " ".join(node.expression.lower() for node in sanitizers)
    if spec.category == "template" and ("escape" in sanitizer_text or "html_output.user_values_escaped" in guarantee_text):
        return ()
    if spec.category == "path" and any(token in guarantee_text for token in [
        "storage.path.enforces_store_boundary",
        "path.is_within_store",
        "filename.matches_allowed_pattern",
        "filename.basename_only",
    ]):
        return ()
    if spec.category == "query" and any(token in guarantee_text for token in [
        "query.scoped_to_current_source",
        "query.scoped_to_current_user",
    ]):
        return ()
    if spec.category == "command" and sanitizers:
        return ()
    return spec.required_guarantees


def _path_confidence(
    spec: _SinkSpec,
    sanitizers: tuple[DataFlowNode, ...],
    guarantees: tuple[DataFlowNode, ...],
) -> float:
    base = 0.9 if spec.severity == "critical" else 0.82
    if guarantees or sanitizers:
        return min(base, 0.68)
    return base


def _review_priority(
    spec: _SinkSpec,
    missing: tuple[str, ...],
    guarantees: tuple[DataFlowNode, ...],
    sanitizers: tuple[DataFlowNode, ...],
) -> str:
    if any(node.metadata.get("containment_mode") != "lexical" for node in guarantees) or sanitizers:
        return "low"
    if spec.severity == "critical" and missing:
        return "high"
    return "medium" if missing else "low"


def _with_flow_node(state: _ExpressionState, node: DataFlowNode) -> _ExpressionState:
    return replace(state,
        source=state.source or node,
        nodes=_append_node(state.nodes, node),
        sanitizers=_dedupe_nodes((*state.sanitizers, node)) if node.kind == "sanitizer" else state.sanitizers,
        guarantees=_dedupe_nodes((*state.guarantees, node)) if node.kind == "guarantee" else state.guarantees,
        variables=state.variables,
        confidence=state.confidence,
    )


def _presence_test(test: ast.AST, depth: int = 0) -> bool:
    """True for tests that only ask whether a value is present or of a type.

    ``if not name``, ``if name is None``, ``if name == ""`` and
    ``isinstance(name, str)`` say nothing about where a path points; reporting
    them as unrecognized guards would drown the conditions that do.
    """
    if depth > 16:
        return False
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _presence_test(test.operand, depth + 1)
    if isinstance(test, ast.BoolOp):
        return all(_presence_test(value, depth + 1) for value in test.values)
    if isinstance(test, (ast.Name, ast.Attribute)):
        return True
    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        other = test.comparators[0]
        if isinstance(test.ops[0], (ast.Is, ast.IsNot)):
            return True
        if isinstance(test.ops[0], (ast.Eq, ast.NotEq)):
            return any(
                isinstance(side, ast.Constant) and side.value in (None, "", b"")
                for side in (test.left, other)
            )
    if isinstance(test, ast.Call) and qualified_name(test.func) == "isinstance":
        return True
    return False


def _binding_revision(state: _ExpressionState) -> str:
    if state.binding_ambiguous:
        return "ambiguous"
    return next((node.node_id for node in reversed(state.nodes) if node.kind in {"variable", "source"}), "unbound")


def _guarantee_key(node: DataFlowNode) -> tuple[str, str]:
    """What two branches must share for a guarantee to survive their merge.

    A containment check is tied to its own node (it constrains one value
    version); a call guarantee (``default_storage.path``) states a property.
    """
    if node.metadata.get("check_kind"):
        return ("check", node.node_id)
    return ("property", node.expression)


def _without_containment(state: _ExpressionState) -> _ExpressionState:
    removed = {node.node_id for node in state.guarantees if node.metadata.get("check_kind")}
    if not removed:
        return state
    return replace(state, guarantees=tuple(node for node in state.guarantees if node.node_id not in removed), nodes=tuple(node for node in state.nodes if node.node_id not in removed))


def _combine_states(left: _ExpressionState, right: _ExpressionState) -> _ExpressionState:
    source = left.source or right.source
    nodes = _dedupe_nodes((*left.nodes, *right.nodes))
    origins = {node.node_id for node in nodes if node.kind == "source"}
    multiple_sources = len(origins) > 1
    if multiple_sources:
        nodes = tuple(node for node in nodes if node.kind not in {"sanitizer", "guarantee"})
    return _ExpressionState(
        source=source,
        nodes=nodes,
        sanitizers=() if multiple_sources else _dedupe_nodes((*left.sanitizers, *right.sanitizers)),
        guarantees=() if multiple_sources else _dedupe_nodes((*left.guarantees, *right.guarantees)),
        variables=_dedupe_strings((*left.variables, *right.variables)),
        confidence=max(left.confidence, right.confidence),
        binding_ambiguous=left.binding_ambiguous or right.binding_ambiguous or multiple_sources,
        merge_dropped=_dedupe_nodes((*left.merge_dropped, *right.merge_dropped)),
    )


def _edges_for_nodes(nodes: tuple[DataFlowNode, ...]) -> tuple[DataFlowEdge, ...]:
    return tuple(
        DataFlowEdge(
            source_id=source.node_id,
            target_id=target.node_id,
            line=target.line if target.line is not None else source.line,
            file_path=target.file_path or source.file_path,
            column=target.column if target.column is not None else source.column,
            function_name=target.function_name or source.function_name,
            statement_order=(
                target.statement_order
                if target.statement_order is not None
                else source.statement_order
            ),
        )
        for source, target in zip(nodes, nodes[1:])
    )


def _append_node(nodes: tuple[DataFlowNode, ...], node: DataFlowNode) -> tuple[DataFlowNode, ...]:
    if nodes and nodes[-1].node_id == node.node_id:
        return nodes
    return (*nodes, node)


def _dedupe_nodes(nodes: Iterable[DataFlowNode]) -> tuple[DataFlowNode, ...]:
    seen = set()
    result = []
    for node in nodes:
        if node.node_id in seen:
            continue
        seen.add(node.node_id)
        result.append(node)
    return tuple(result)


def _dedupe_strings(values: Iterable[str]) -> tuple[str, ...]:
    seen = set()
    result = []
    for value in values:
        if not value or value in seen:
            continue
        seen.add(value)
        result.append(value)
    return tuple(result)


def _path_sort_key(path: DataFlowPath) -> tuple[Any, ...]:
    return (
        path.file_path,
        path.function_name,
        path.sink_line or 0,
        path.sink.column if path.sink.column is not None else -1,
        path.source_line or 0,
        path.source.column if path.source.column is not None else -1,
        path.sink.expression,
        path.source.expression,
        tuple(node.expression for node in path.nodes),
    )


def _target_names(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, (ast.Tuple, ast.List)):
        return [name for item in node.elts for name in _target_names(item)]
    if isinstance(node, ast.Starred):
        return _target_names(node.value)
    if isinstance(node, ast.Attribute):
        name = _expr_name(node)
        return [name] if name else []
    if isinstance(node, ast.Subscript):
        name = _expr_name(node)
        return [name] if name else []
    return []


def _function_returns(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> list[ast.Return]:
    returns: list[ast.Return] = []

    class _ReturnVisitor(ast.NodeVisitor):
        def visit_FunctionDef(self, child: ast.FunctionDef) -> None:  # noqa: N802
            if child is node:
                self.generic_visit(child)

        def visit_AsyncFunctionDef(self, child: ast.AsyncFunctionDef) -> None:  # noqa: N802
            if child is node:
                self.generic_visit(child)

        def visit_Lambda(self, child: ast.Lambda) -> None:  # noqa: N802
            return

        def visit_Return(self, child: ast.Return) -> None:  # noqa: N802
            returns.append(child)

    _ReturnVisitor().visit(node)
    return returns


def _is_static_constant(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return all(_is_static_constant(item) for item in node.elts)
    if isinstance(node, ast.Dict):
        return all(
            (key is None or _is_static_constant(key)) and _is_static_constant(value)
            for key, value in zip(node.keys, node.values)
        )
    if isinstance(node, ast.UnaryOp):
        return _is_static_constant(node.operand)
    if isinstance(node, ast.BinOp):
        return _is_static_constant(node.left) and _is_static_constant(node.right)
    return False


def _parameter_index_for_call(call: ast.Call, parameters: list[str]) -> int | None:
    for argument in [*call.args, *(kw.value for kw in call.keywords)]:
        if isinstance(argument, ast.Name) and argument.id in parameters:
            return parameters.index(argument.id)
    return None


def _names_in(node: ast.AST) -> list[str]:
    return sorted({
        child.id for child in ast.walk(node)
        if isinstance(child, ast.Name)
    })


def _expr_name(node: ast.AST | None) -> str | None:
    if node is None:
        return None
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _expr_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return _expr_name(node.func)
    if isinstance(node, ast.Subscript):
        return _expr_name(node.value)
    return None


def _call_name(node: ast.Call | ast.AST) -> str | None:
    if isinstance(node, ast.Call):
        return _expr_name(node.func)
    return None


def _source_segment(node: ast.AST, source_code: str) -> str:
    segment = ast.get_source_segment(source_code, node) if source_code else None
    if segment:
        return _clean_expr(segment)
    try:
        return _clean_expr(ast.unparse(node))
    except Exception:
        return node.__class__.__name__


def _clean_expr(value: str) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip()


def _guarantee_expression(call_name: str) -> str:
    lowered = call_name.lower()
    for pattern, expression in _PATH_GUARANTEE_BY_PATTERN.items():
        if pattern in lowered:
            return expression
    return ""


def _kw_is_true(call: ast.Call, keyword: str) -> bool:
    for kw in call.keywords:
        if kw.arg == keyword and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            return True
    return False


def _looks_current_principal(node: ast.AST) -> bool:
    text = _clean_expr(ast.dump(node)).lower()
    return any(token in text for token in [
        "logged_in_source",
        "current_source",
        "current_user",
        "g.user",
        "session",
        "request.user",
    ])


def _norm_path(path: str) -> str:
    return str(path or "").replace("\\", "/").lower()


def _stable_id(*parts: object) -> str:
    raw = "\x1f".join(str(part or "") for part in parts)
    return "df_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


__all__ = [
    "DataFlowNode",
    "DataFlowEdge",
    "DataFlowPath",
    "DataFlowSummary",
    "analyze_source_dataflow",
    "extract_local_def_use",
    "trace_variable_origin",
    "find_source_to_sink_paths",
    "dataflow_paths_to_beliefs",
    "dataflow_paths_to_hypotheses",
    "attach_dataflow_to_findings",
    "dataflow_for_finding",
    "dataflow_paths_for_finding",
]
