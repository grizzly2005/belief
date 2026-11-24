"""
path_traversal_bridge.py — native CWE-22 detector (AST-based).

Fills the gap left by Bandit + DLint, which don't target path traversal.
No external dependencies. Detects these common anti-patterns:

  1. open(os.path.join(FIXED, user_var))  — when user_var reaches a function
     parameter without passing through a basename-style sanitizer or an
     ordered same-root rejection guard.

  2. open(x) where x is a string formed by f"{base}/{user_var}" or
     base + user_var or base % user_var.

  3. Path(base) / user_var  without prior sanitization.

  4. shutil.copy/move, Path.open, codecs.open with the same patterns.

  5. a helper returning a path built from an externally controlled component;
     the return boundary is reported unless a prior fail-closed containment
     check covers that exact value.

Rationale: equivalent to Semgrep rules python.lang.security.audit.path-traversal-*
but runs inline and doesn't need semgrep installed.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Set

from .belief_adapter import BridgeResult
from ..path_guards import (
    describe_path, path_value_name, root_identity,
    suite_effect, suite_terminates,
    classify_root_trust, containment_branch_facts, shadowed_path_symbols, qualified_name,
    ModulePathIndex, NoReturnIndex,
)
from ..security_taxonomy import source_names
from ..python_api_models import PythonApiBindings, SelectedPath

# Sanitizers: if user data passes through any of these before the sink, clear.
SANITIZERS: Set[str] = {
    "basename",
    "secure_filename",          # werkzeug
    "safe_join",                # flask / werkzeug
    "sanitize_filename",
}

PATH_JOIN_FUNCS = {"join"}      # os.path.join, posixpath.join
# Plus operator on strings and f-strings are path construction too.


@dataclass
class Finding:
    file: str
    line: int
    col: int
    rule_id: str
    message: str
    severity: str = "high"
    cwe: str = "CWE-22"
    confidence: float = 0.9
    source_line: int | None = None
    sink: str = ""
    variables: tuple[str, ...] = ()
    api_metadata: dict = field(default_factory=dict)

    def to_dict(self):
        description = self.message
        return {
            "file": self.file, "line": self.line, "col": self.col,
            "rule_id": self.rule_id, "message": self.message,
            "title": "Potentially external path component reaches a trusted boundary",
            "description": description,
            "evidence": description,
            "severity": self.severity, "confidence": self.confidence,
            "cwe": self.cwe,
            "source_line": self.source_line,
            "sink": self.sink,
            "variables": list(self.variables),
            **self.api_metadata,
            **({"metadata": {
                **self.api_metadata,
                "canonical_key": f"api_operand:{self.file}:{self.line}:{self.col}:" + str(self.api_metadata["api_model"]["canonical_name"]) + ":" + str(self.api_metadata["api_model"]["operand"]),
                "sink_column": self.col,
            }} if self.api_metadata else {}),
        }


class _PathTraversalVisitor(ast.NodeVisitor):
    """Collects findings for a single file. Context: knows which variables are
    function parameters (potentially user-controlled) and which are sanitized."""

    def __init__(self, filename: str):
        self.filename = filename
        self.findings: List[Finding] = []
        # Stack of {param_name: {"sanitized": bool}} per enclosing function scope
        self._scopes: List[dict] = []
        self._contexts: List[str] = []
        self._module_scope: dict = {}
        self._module_path_shadows: set[str] = set()
        self._local_path_shadows: list[set[str]] = []
        self._module_path_index = None
        self._root_source_patterns = tuple(pattern.lower() for pattern in source_names())
        self._noreturn = None
        # One list per enclosing loop: scopes that leave an iteration through
        # ``continue``/``break`` and therefore reach the code after the loop.
        self._loop_exits: list[list[dict]] = []

    def visit_Module(self, node):
        self._noreturn = NoReturnIndex(node)
        self._api_bindings = PythonApiBindings(node)
        self._module_path_index = ModulePathIndex(node, self._root_source_kind)
        self._module_path_shadows = self._module_path_index.shadowed
        self.generic_visit(node)

    # ---- scope management -------------------------------------------------

    def visit_FunctionDef(self, node: ast.FunctionDef):
        self._visit_func(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        self._visit_func(node)

    def visit_ClassDef(self, node: ast.ClassDef):
        self._contexts.append("class")
        try:
            self.generic_visit(node)
        finally:
            self._contexts.pop()

    def _visit_func(self, node):
        scope = {}
        # All positional / keyword-only args count as untrusted inputs
        args = node.args
        positional = list(args.posonlyargs) + list(args.args)
        is_static_method = any(
            _qualified_name(decorator) == "staticmethod"
            for decorator in node.decorator_list
        )
        receiver = (
            positional[0]
            if positional
            and self._contexts[-1:] == ["class"]
            and not is_static_method
            and positional[0].arg in {"self", "cls"}
            else None
        )
        for a in positional + list(args.kwonlyargs):
            is_receiver = a is receiver
            scope[a.arg] = {
                "sanitized": is_receiver,
                "tainted": not is_receiver,
                "origin_line": None if is_receiver else a.lineno,
                "parameter": True,
                "binding_revision": f"parameter:{a.lineno}:{a.col_offset}",
                "root_trust": "parameter_unknown",
            }
        if args.vararg:
            scope[args.vararg.arg] = {
                "sanitized": False,
                "tainted": True,
                "origin_line": args.vararg.lineno,
                "root_trust": "parameter_unknown",
            }
        if args.kwarg:
            scope[args.kwarg.arg] = {
                "sanitized": False,
                "tainted": True,
                "origin_line": args.kwarg.lineno,
                "root_trust": "parameter_unknown",
            }
        self._scopes.append(scope)
        self._local_path_shadows.append(shadowed_path_symbols(node.body))
        self._contexts.append("function")
        # ``continue``/``break`` never cross a function boundary.
        enclosing_loops, self._loop_exits = self._loop_exits, []
        try:
            self.generic_visit(node)
        finally:
            self._loop_exits = enclosing_loops
            self._contexts.pop()
            self._scopes.pop()
            self._local_path_shadows.pop()

    def _current_scope(self) -> dict:
        return self._scopes[-1] if self._scopes else self._module_scope

    def _path_binding(self, name: str) -> dict:
        if self._scopes and name in self._current_scope():
            return self._current_scope()[name]
        if self._module_path_index is not None:
            binding = self._module_path_index.bindings.get(name)
            if binding is not None:
                return {"path_identity": binding.identity, "root_trust": binding.trust if self._module_path_index.complete else "unknown", "binding_revision": binding.revision}
            return {}
        return self._module_scope.get(name, {})

    def _describe_path(self, expression: ast.AST):
        return describe_path(expression, lambda name: self._path_binding(name).get("path_identity"), self._path_symbol_version)

    def _path_symbol_version(self, name: str) -> str:
        if name in self._module_path_shadows or (self._local_path_shadows and name in self._local_path_shadows[-1]):
            return "shadowed"
        return self._path_binding(name).get("binding_revision", "unbound")

    def _root_source_kind(self, node):
        name = qualified_name(node.func if isinstance(node, ast.Call) else node.value if isinstance(node, ast.Subscript) else node).lower()
        if any(name == pattern or name.startswith(pattern + ".") for pattern in self._root_source_patterns):
            return "environment" if "environ" in name or "getenv" in name else "user_input"
        return ""

    def _root_trust(self, expression):
        return classify_root_trust(expression, lambda name: self._path_binding(name).get("root_trust"), self._root_source_kind, self._path_symbol_version)

    # ---- sanitization & taint tracking ------------------------------------

    def visit_Assign(self, node: ast.Assign):
        """Taint propagation through assignments:
          - x = sanitizer(y)  -> x sanitized (clean)
          - x = <expr with tainted var>  -> x tainted
          - x = os.path.join(LITERAL, y) or LITERAL+y  -> x flagged from_join
        """
        scope = self._current_scope()
        concrete_path = self._api_bindings.is_concrete_path(
            node.value, lambda name: bool(scope.get(name, {}).get("concrete_path"))
        )
        identity = self._describe_path(node.value)
        root_trust = self._root_trust(node.value)
        preserves_value = isinstance(node.value, ast.Name)
        alias_info = dict(scope.get(node.value.id, {})) if preserves_value else {}
        changes_contained_value = not preserves_value and any(
            isinstance(child, ast.Name) and scope.get(child.id, {}).get("contained")
            for child in ast.walk(node.value)
        )
        if len(node.targets) == 1 and isinstance(node.targets[0], (ast.Tuple, ast.List)):
            rhs_tainted = self._expr_references_tainted(node.value)
            origin_line = self._tainted_origin_line(node.value)
            for target in node.targets[0].elts:
                if isinstance(target, ast.Name):
                    scope[target.id] = {
                        "sanitized": False,
                        "tainted": rhs_tainted,
                        "from_join": False,
                        "origin_line": origin_line,
                    }
        elif len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            tgt = node.targets[0].id
            root_name = self._path_root_name(node.value)
            if self._is_sanitizer_call(node.value):
                scope[tgt] = {
                    "sanitized": True,
                    "tainted": False,
                    "from_join": False,
                    "origin_line": None,
                    "root_name": None,
                }
            else:
                rhs_join = self._is_path_expression(node.value)
                rhs_tainted = bool(
                    self._find_tainted_path_components(node.value)
                    if rhs_join
                    else self._find_tainted(node.value)
                ) or changes_contained_value
                if rhs_tainted:
                    scope[tgt] = {
                        "sanitized": False,
                        "tainted": True,
                        "from_join": bool(rhs_join),
                        "resolved": self._is_resolved_path(node.value),
                        "origin_line": self._tainted_origin_line(node.value),
                        "root_name": root_name,
                    }
                else:
                    scope[tgt] = {
                        "sanitized": False,
                        "tainted": False,
                        "from_join": False,
                        "origin_line": None,
                        "root_name": root_name,
                    }
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id in scope:
                scope[target.id].update({
                    "path_identity": identity,
                    "binding_revision": f"assignment:{node.lineno}:{node.col_offset}",
                    "parameter": False,
                    "root_trust": root_trust,
                    "concrete_path": concrete_path,
                })
                if alias_info.get("contained"):
                    scope[target.id].update({"sanitized": True, "tainted": False, "contained": True, "from_join": alias_info.get("from_join", False), "origin_line": alias_info.get("origin_line")})
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign):
        if node.value is not None:
            assignment = ast.copy_location(ast.Assign(targets=[node.target], value=node.value), node)
            self.visit_Assign(assignment)

    def visit_AugAssign(self, node: ast.AugAssign):
        name = path_value_name(node.target)
        info = self._current_scope().get(name)
        if info is not None:
            info.update({"sanitized": False, "tainted": bool(info.get("tainted") or info.get("contained")), "contained": False, "resolved": False, "path_identity": None, "binding_revision": f"augmented:{node.lineno}:{node.col_offset}"})
        self.visit(node.value)

    def visit_If(self, node: ast.If):
        """Credit containment only inside its safe branch and continuations."""

        # Module-level conditionals have no function-local taint scope.  They
        # may still contain function definitions, so descend normally without
        # attempting the branch-state merge used inside functions.
        if not self._scopes:
            self.generic_visit(node)
            return

        containments = self._containment_guards(node)
        self.visit(node.test)
        before = self._clone_scope(self._current_scope())

        continuing, branches = [], []
        for index, branch in enumerate((node.body, node.orelse)):
            self._scopes[-1] = self._clone_scope(before)
            for containment in containments:
                match, name = containment
                if match.contained_if_true == (index == 0):
                    self._current_scope()[name].update({"sanitized": True, "tainted": False, "contained": True})
            for statement in branch:
                self.visit(statement)
                if suite_effect([statement], self._noreturn):
                    break
            branches.append(self._clone_scope(self._current_scope()))
            effect = suite_effect(branch, self._noreturn)
            if effect == "loop" and self._loop_exits:
                # Leaves the iteration only: unreachable for the rest of the
                # body, still reaching the code after the loop.
                self._loop_exits[-1].append(branches[-1])
            elif effect != "function":
                continuing.append(branches[-1])
        self._scopes[-1] = self._merge_scopes(*(continuing or branches))

    def _visit_suite(self, statements):
        for statement in statements:
            self.visit(statement)
            if suite_effect([statement], self._noreturn):
                break

    def visit_Try(self, node: ast.Try):
        if not self._scopes:
            self.generic_visit(node)
            return
        before = self._clone_scope(self._current_scope())
        self._visit_suite(node.body)
        body = self._clone_scope(self._current_scope())
        self._visit_suite(node.orelse)
        normal = self._clone_scope(self._current_scope())
        branches = (
            []
            if suite_terminates(node.body, self._noreturn)
            or suite_terminates(node.orelse, self._noreturn)
            else [normal]
        )
        all_states = [before, body, normal]
        for handler in node.handlers:
            # An exception can leave the body before a guard. Do not let a
            # swallowed rejection carry its successful-branch state forward.
            self._scopes[-1] = self._merge_scopes(before, body)
            self._visit_suite(handler.body)
            handled = self._clone_scope(self._current_scope())
            all_states.append(handled)
            if not suite_terminates(handler.body, self._noreturn):
                branches.append(handled)
        self._scopes[-1] = self._merge_scopes(*(all_states if node.finalbody else branches or all_states))
        self._visit_suite(node.finalbody)

    def _visit_loop(self, node):
        if not self._scopes:
            self.generic_visit(node)
            return
        before = self._clone_scope(self._current_scope())
        self.visit(node.test if isinstance(node, ast.While) else node.iter)
        self._loop_exits.append([])
        try:
            self._visit_suite(node.body)
        finally:
            early_exits = self._loop_exits.pop()
        # The body may run zero times; a guard in it cannot protect a later sink.
        # Iterations left by ``continue``/``break`` reach the code after the loop.
        self._scopes[-1] = self._merge_scopes(before, self._current_scope(), *early_exits)
        self._visit_suite(node.orelse)

    visit_For = _visit_loop
    visit_AsyncFor = _visit_loop
    visit_While = _visit_loop

    @staticmethod
    def _clone_scope(scope: dict) -> dict:
        return {name: dict(info) for name, info in scope.items()}

    @staticmethod
    def _merge_scopes(*scopes: dict) -> dict:
        merged: dict = {}
        names = set().union(*(scope.keys() for scope in scopes))
        for name in names:
            infos = [scope.get(name) for scope in scopes]
            present = [info for info in infos if info is not None]
            if not present:
                continue
            tainted = any(bool(info.get("tainted")) for info in present)
            sanitized = len(present) == len(scopes) and all(
                bool(info.get("sanitized")) for info in present
            )
            origin_lines = [
                int(info["origin_line"])
                for info in present
                if info.get("origin_line") is not None
            ]
            merged[name] = {
                "sanitized": sanitized,
                "tainted": tainted and not sanitized,
                "from_join": any(bool(info.get("from_join")) for info in present),
                "resolved": len(present) == len(scopes) and all(
                    bool(info.get("resolved")) for info in present
                ),
                "origin_line": min(origin_lines, default=None),
                "root_name": (
                    present[0].get("root_name")
                    if len(present) == len(scopes)
                    and all(
                        info.get("root_name") == present[0].get("root_name")
                        for info in present
                    )
                    else None
                ),
                "path_identity": present[0].get("path_identity") if len(present) == len(scopes) and all(info.get("path_identity") == present[0].get("path_identity") for info in present) else None,
                "binding_revision": present[0].get("binding_revision") if len(present) == len(scopes) and all(info.get("binding_revision") == present[0].get("binding_revision") for info in present) else "ambiguous",
                "parameter": all(info.get("parameter") for info in present),
                "contained": sanitized and all(info.get("contained") for info in present),
                "root_trust": present[0].get("root_trust", "unknown") if len(present) == len(scopes) and all(info.get("root_trust") == present[0].get("root_trust") for info in present) else "unknown",
                "concrete_path": len(present) == len(scopes) and all(info.get("concrete_path") for info in present),
            }
        return merged

    def visit_Return(self, node: ast.Return):
        if (
            node.value is not None
            and self._has_sandbox_illusion(node.value)
            and not self._is_relative_path_label(node.value)
        ):
            self._record_path_risk(node.value, node, boundary="helper return")
        self.generic_visit(node)

    @staticmethod
    def _is_relative_path_label(expression: ast.AST) -> bool:
        """A relative label rendering alone does not establish a filesystem sink.

        Do not mark its underlying value sanitized: the same expression at an
        actual file sink still needs containment analysis.
        """
        if not (
            isinstance(expression, ast.BinOp)
            and isinstance(expression.op, ast.Add)
            and isinstance(expression.left, ast.Constant)
            and isinstance(expression.left.value, str)
            and not expression.left.value.startswith(("/", "\\"))
            and ":" not in expression.left.value
        ):
            return False
        rendered = expression.right
        if not (
            isinstance(rendered, ast.Call)
            and not rendered.args and not rendered.keywords
            and isinstance(rendered.func, ast.Attribute)
            and rendered.func.attr == "as_posix"
        ):
            return False
        relative = rendered.func.value
        return (
            isinstance(relative, ast.Call)
            and isinstance(relative.func, ast.Attribute)
            and relative.func.attr == "relative_to"
            and len(relative.args) == 1
            and not relative.keywords
        )

    def _is_resolved_path(self, expression: ast.AST) -> bool:
        if isinstance(expression, ast.Name):
            return bool(self._current_scope().get(expression.id, {}).get("resolved"))
        if not isinstance(expression, ast.Call):
            return False
        return (
            _qualified_name(expression.func) == "os.path.realpath"
            or (
                isinstance(expression.func, ast.Attribute)
                and expression.func.attr == "resolve"
                and not expression.args
            )
        )

    def _expr_references_tainted(self, expr) -> bool:
        """True if expr reads a currently-tainted name (parameters or
        variables previously assigned from a tainted expression)."""
        scope = self._current_scope()
        for sub in ast.walk(expr):
            if isinstance(sub, ast.Name):
                info = scope.get(sub.id)
                if info and info.get("tainted") and not info.get("sanitized"):
                    return True
        return False

    def _is_sanitizer_call(self, expr) -> bool:
        """True if expr is a call to a sanitizer function we recognize."""
        if not isinstance(expr, ast.Call):
            return False
        f = expr.func
        if isinstance(f, ast.Name) and f.id in SANITIZERS:
            return True
        if isinstance(f, ast.Attribute) and f.attr in SANITIZERS:
            return True
        return False

    # ---- sinks ------------------------------------------------------------

    def visit_Call(self, node: ast.Call):
        for selected in self._selected_paths(node):
            if selected.model.receiver or self._has_sandbox_illusion(selected.expression):
                self._record_path_risk(selected.expression, node, boundary="file sink", selected=selected)
        self.generic_visit(node)

    def _record_path_risk(
        self,
        expression: ast.AST,
        anchor: ast.AST,
        *,
        boundary: str,
        selected: SelectedPath | None = None,
    ) -> bool:
        tainted_names = self._find_tainted_path_components(expression)
        if not tainted_names:
            return False
        msg = (
            f"Potentially external value {sorted(tainted_names)} is joined to a base "
            f"path and reaches a {boundary} at line {anchor.lineno} without "
            "basename-style sanitization or an ordered same-root rejection guard."
        )
        if selected is not None:
            msg += f" Operand: {selected.role} of {selected.model.name}."
        self.findings.append(Finding(
            file=self.filename,
            line=anchor.lineno,
            col=anchor.col_offset,
            rule_id="path_traversal_user_input_to_boundary",
            message=msg,
            # Parameters are conservatively modeled as potentially external,
            # but this local AST pass has no caller or framework-boundary
            # evidence. Keep impact high while expressing that uncertainty in
            # the independent confidence field.
            confidence=0.75 if boundary == "file sink" else 0.65,
            source_line=min(
                (
                    int(self._current_scope().get(name, {}).get("origin_line"))
                    for name in tainted_names
                    if self._current_scope().get(name, {}).get("origin_line") is not None
                ),
                default=None,
            ),
            sink=boundary,
            variables=tuple(sorted(tainted_names)),
            api_metadata={"api_model": selected.metadata(), "path_operation": selected.operation,
                          "function_name": self._api_bindings.function_context(anchor)}
            if selected is not None else {},
        ))
        return True

    def _containment_guards(self, node: ast.If):
        return tuple((match, name) for match in containment_branch_facts(node.test, self._path_symbol_version) if (name := self._contained_name(match)) is not None)

    def _contained_name(self, match):
        name = path_value_name(match.value)
        info = self._current_scope().get(name, {})
        identity = info.get("path_identity")
        root = root_identity(match.root, lambda key: self._path_binding(key).get("binding_revision", "unbound"))
        root_info = self._path_binding(path_value_name(match.root))
        if (
            match.kind == "undelimited_prefix"
            or not identity or identity.normalization != "resolved" or not identity.root
            or not root or identity.root != root
            or info.get("binding_revision") == "ambiguous"
            or root_info.get("binding_revision") == "ambiguous"
            or self._root_trust(match.root) != "code_constant"
            or (match.kind == "commonpath" and self._path_symbol_version(qualified_name(match.call.func).split(".", 1)[0]) != "unbound")
        ):
            return None
        return name

    def _path_root_name(self, expression: ast.AST) -> str | None:
        if isinstance(expression, ast.Name):
            info = self._current_scope().get(expression.id, {})
            return info.get("root_name")
        if isinstance(expression, ast.Call):
            qualified = _qualified_name(expression.func)
            if isinstance(expression.func, ast.Attribute) and expression.func.attr == "resolve":
                return self._path_root_name(expression.func.value)
            if qualified in {
                "os.path.abspath",
                "os.path.normpath",
                "os.path.realpath",
            } and expression.args:
                return self._path_root_name(expression.args[0])
            if (
                qualified in {"ntpath.join", "os.path.join", "posixpath.join"}
                and expression.args
            ):
                return self._guard_root_name(expression.args[0])
            if (
                isinstance(expression.func, ast.Name)
                and expression.func.id == "Path"
                and expression.args
            ):
                return self._guard_root_name(expression.args[0])
        if isinstance(expression, ast.BinOp) and isinstance(expression.op, ast.Div):
            return self._guard_root_name(expression.left)
        return None

    @staticmethod
    def _guard_root_name(expression: ast.AST) -> str | None:
        if isinstance(expression, ast.Name):
            return expression.id
        if (
            isinstance(expression, ast.Call)
            and len(expression.args) == 1
            and isinstance(expression.args[0], ast.Name)
            and (
                isinstance(expression.func, ast.Name)
                and expression.func.id in {"Path", "str"}
            )
        ):
            return expression.args[0].id
        return None

    def _has_sandbox_illusion(self, expr) -> bool:
        """True if expr (or any variable it references) was built by
        concatenating a fixed base path with other values.

        Patterns caught:
          - os.path.join(anything, X)  with 2+ args
          - BASE + user_var  (where at least one side is tainted and the
            other is either a str literal or a non-tainted Name)
          - f"{BASE}/{user_var}"  with any literal containing '/'
          - Path(BASE) / user_var
          - Variable x that was previously assigned from any of the above.
        """
        return self._is_path_expression(expr)

    def _is_path_expression(self, expression: ast.AST) -> bool:
        """Return whether *the expression's value* is a constructed path.

        Deliberately do not walk arbitrary nested calls: the result of
        ``open(os.path.join(...))`` is a handle, and the result of
        ``exists(os.path.join(...))`` is a boolean, not a path.
        """
        identity = self._describe_path(expression)
        if identity is not None and identity.root:
            return True

        if isinstance(expression, ast.Name):
            info = self._current_scope().get(expression.id)
            return bool(info and info.get("from_join"))
        if self._is_join_with_literal(expression):
            return True
        if isinstance(expression, ast.Call):
            qualified = _qualified_name(expression.func)
            if qualified in {
                "os.path.abspath",
                "os.path.normpath",
                "os.path.realpath",
            } and expression.args:
                return self._is_path_expression(expression.args[0])
            if (
                isinstance(expression.func, ast.Attribute)
                and expression.func.attr == "resolve"
            ):
                return self._is_path_expression(expression.func.value)
        return False

    @staticmethod
    def _is_join_with_literal(node) -> bool:
        """True if node is a path construction where a 'base' component is
        joined with other components. For os.path.join, we consider any call
        with 2+ args — the sandbox-illusion pattern is 'join(base, user_var)'.
        For +/% operators and f-strings, we require a string literal base so
        we don't flag pure-variable concatenation in non-path contexts.
        """
        if isinstance(node, ast.Call):
            f = node.func
            if (
                isinstance(f, ast.Attribute)
                and _qualified_name(f)
                in {"ntpath.join", "os.path.join", "posixpath.join"}
            ):
                # os.path.join(a, b, ...) with 2+ args — classic sandbox pattern
                if len(node.args) >= 2:
                    return True
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            # The division operator only constructs a path when its left-most
            # operand is explicitly Path-like.  Treating every numeric divide
            # with one parameter operand as a path caused pervasive FPs.
            left = node.left
            while isinstance(left, ast.BinOp) and isinstance(left.op, ast.Div):
                left = left.left
            if isinstance(left, ast.Call) and _qualified_name(left.func) in {
                "Path",
                "pathlib.Path",
            }:
                return True
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            # A literal prefix must actually look like a directory boundary;
            # ordinary string assembly is not a filesystem operation.
            if isinstance(node.left, ast.Constant) and isinstance(
                node.left.value, str
            ):
                return _looks_like_path_literal(node.left.value)
        if isinstance(node, ast.JoinedStr):
            # f"{base}/{var}" — a path-looking f-string (contains '/' or ends with var)
            for v in node.values:
                if (
                    isinstance(v, ast.Constant)
                    and isinstance(v.value, str)
                    and _looks_like_path_literal(v.value)
                ):
                    return True
        return False

    # ---- helpers ----------------------------------------------------------

    def _selected_paths(self, call: ast.Call) -> tuple[SelectedPath, ...]:
        return self._api_bindings.select_paths(
            call, lambda name: bool(self._current_scope().get(name, {}).get("concrete_path"))
        )

    def _find_tainted(self, expr) -> Set[str]:
        """Walk expr. Return set of names it reads that are currently tainted
        and not sanitized in the current scope."""
        tainted: Set[str] = set()
        scope = self._current_scope()
        # Exception: if the whole expr IS a sanitizer call, clear taint.
        if isinstance(expr, ast.Call) and self._is_sanitizer_call(expr):
            return set()
        for sub in ast.walk(expr):
            if isinstance(sub, ast.Name):
                info = scope.get(sub.id)
                if info and info.get("tainted") and not info.get("sanitized"):
                    tainted.add(sub.id)
        return tainted

    def _tainted_origin_line(self, expr: ast.AST) -> int | None:
        scope = self._current_scope()
        lines = [
            int(scope[name]["origin_line"])
            for name in self._find_tainted(expr)
            if scope.get(name, {}).get("origin_line") is not None
        ]
        return min(lines, default=None)

    def _find_tainted_path_components(self, expr: ast.AST) -> Set[str]:
        """Return tainted leaf components, excluding a join's trusted base.

        A base/root argument may itself be a function parameter.  Treating it
        as the controlled filename would flag every safe
        ``join(root, basename(value))`` helper.  For path constructions we
        therefore inspect only the components appended to that base.
        """

        if isinstance(expr, ast.Call):
            function = expr.func
            if (
                isinstance(function, ast.Attribute)
                and function.attr in PATH_JOIN_FUNCS
                and len(expr.args) >= 2
            ):
                result: Set[str] = set()
                for component in expr.args[1:]:
                    result.update(self._find_tainted(component))
                return result
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Div)):
            return self._find_tainted(expr.right)
        return self._find_tainted(expr)


def _scan_file(path: Path, diagnostics: list[dict] | None = None) -> List[Finding]:
    try:
        source = path.read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeError):
        return []
    return [Finding(**item) for item in scan_source(source, str(path), _raw=True, diagnostics=diagnostics)]


def scan_source(
    source: str,
    filename: str,
    *,
    _raw: bool = False,
    diagnostics: list[dict] | None = None,
) -> List[Dict[str, Any]]:
    """Analyze captured Python source without filesystem or network access."""

    try:
        tree = ast.parse(source, filename=filename)
    except (SyntaxError, TypeError, ValueError):
        return []
    visitor = _PathTraversalVisitor(filename or "<unknown>")
    visitor.visit(tree)
    if diagnostics is not None:
        diagnostics.extend(visitor._api_bindings.rejections.values())
        if not visitor._api_bindings.complete:
            diagnostics.append({"reason": "api_binding_index_truncated_max_nodes"})
        if not visitor._api_bindings.rejections_complete:
            diagnostics.append({"reason": "sink_model_unresolved_observations_truncated", "limit": 128})
    ordered = sorted(
        visitor.findings,
        key=lambda item: (item.line, item.col, item.rule_id, item.message),
    )
    if _raw:
        return [
            {
                "file": item.file,
                "line": item.line,
                "col": item.col,
                "rule_id": item.rule_id,
                "message": item.message,
                "severity": item.severity,
                "cwe": item.cwe,
                "confidence": item.confidence,
                "source_line": item.source_line,
                "sink": item.sink,
                "variables": item.variables,
                "api_metadata": dict(item.api_metadata),
            }
            for item in ordered
        ]
    return [item.to_dict() for item in ordered]


def run(project_path: str, **kwargs) -> BridgeResult:
    """Scan all *.py files in project_path for path traversal patterns."""
    import time
    t0 = time.time()
    root = Path(project_path)
    if not root.exists():
        return BridgeResult(
            source="path_traversal",
            findings=[],
            errors=[f"Path does not exist: {project_path}"],
            elapsed_s=time.time() - t0,
        )

    files: List[Path] = []
    if root.is_file() and root.suffix == ".py":
        files = [root]
    else:
        files = list(root.rglob("*.py"))

    # Skip common vendored/bundled trees
    SKIP_PARTS = {
        "tools_bundled", "security_rules", "node_modules",
        ".venv", "venv", "__pycache__", ".git",
    }
    files = [
        f for f in files
        if not any(part in SKIP_PARTS for part in f.parts)
    ]

    all_findings: List[Finding] = []
    errors: List[str] = []
    api_diagnostics: list[dict] = []
    api_diagnostic_count = 0
    for f in files:
        try:
            captured: list[dict] = []
            all_findings.extend(_scan_file(f, captured))
            api_diagnostic_count += len(captured)
            api_diagnostics.extend({**item, "file": str(f)} for item in captured[:max(0, 256 - len(api_diagnostics))])
        except Exception as e:
            errors.append(f"{f}: {type(e).__name__}: {e}")

    return BridgeResult(
        source="path_traversal",
        findings=[f.to_dict() for f in all_findings],
        errors=errors,
        elapsed_s=time.time() - t0,
        metadata={"python_api_models": {
            "diagnostics": api_diagnostics,
            "recorded_diagnostic_count": api_diagnostic_count,
            "sample_complete": api_diagnostic_count <= 256,
            "per_file_rejection_limit": 128,
        }},
    )


def to_belief(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Convert a path_traversal finding dict to the belief-adapter shape.

    The belief_adapter looks up `to_belief` via importlib on each bridge
    module; if absent, it passes the finding through as-is. The raw finding
    dict here only has {file, line, col, rule_id, message, severity, cwe}
    and lacks the `assumption` key the adapter historically required, so
    path_traversal findings were silently dropped before this was added.
    """
    return {
        "assumption": f"path_traversal {finding.get('rule_id','')}: "
                      f"{finding.get('message', '')}",
        "anchor_file": finding.get("file", ""),
        "anchor_line": finding.get("line", 0),
        "anchor_line_end": finding.get("line", 0),
        "function": (finding.get("metadata") or {}).get("function_name", ""),
        "rule_id": finding.get("rule_id", ""),
        "severity": finding.get("severity", ""),
        "justification_type": "C2_STATICALLY_VERIFIED_PROPERTY",
        "contextual_constraint": f"severity={finding.get('severity','high')}",
        "trust_domain": Path(finding.get("file", "")).stem if finding.get("file") else "",
        "logic_type": "info_flow",
        "source": "path_traversal",
        "cwe": finding.get("cwe", "CWE-22"),
        "raw": finding,
    }


def register(registry) -> None:
    """Called by bridges.__init__ auto-register."""
    registry.register("path_traversal", run)


__all__ = ["Finding", "scan_source", "run", "to_belief"]


def _qualified_name(expression: ast.AST) -> str:
    parts: list[str] = []
    current = expression
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
    return ".".join(reversed(parts))


def _looks_like_path_literal(value: str) -> bool:
    """Recognize a filesystem-looking separator without treating URLs as paths."""

    return "://" not in value and any(separator in value for separator in ("/", "\\"))
