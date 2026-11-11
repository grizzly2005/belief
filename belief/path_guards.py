"""Bounded, state-independent AST vocabulary for path containment guards.

Callers own taint, binding versions and control-flow state. A lexical check is
not a filesystem-resolution proof, and recognizing a predicate alone never
establishes that its result controls the sink.
"""

from __future__ import annotations

import ast
from collections.abc import Callable, Sequence
from dataclasses import dataclass


@dataclass(frozen=True)
class PathIdentity:
    normalization: str | None = None
    root: str | None = None


@dataclass(frozen=True)
class ContainmentTest:
    value: ast.AST
    root: ast.AST
    contained_if_true: bool
    kind: str
    call: ast.Call


@dataclass(frozen=True)
class ModulePathBinding:
    identity: PathIdentity | None
    trust: str
    revision: str


class ModulePathIndex:
    """A bounded index of declarations, never an evaluation of module code."""

    def __init__(
        self, module: ast.AST, source_kind: Callable[[ast.AST], str], max_nodes: int = 4096
    ):
        self.bindings: dict[str, ModulePathBinding] = {}
        self.max_nodes = max_nodes
        self.nodes_visited = 0
        self.complete = True
        self.shadowed = shadowed_path_symbols(getattr(module, "body", ()))
        self._source_kind = source_kind
        self._index(getattr(module, "body", ()))

    def version(self, name: str) -> str:
        if name in self.shadowed:
            return "shadowed"
        binding = self.bindings.get(name)
        return binding.revision if binding else "unbound"

    def _index(self, statements, conditional=False, depth=0):
        if depth > 32:
            self.complete = False
            return
        for statement in statements:
            if (
                not self.complete
                or self.nodes_visited >= self.max_nodes
                or len(self.bindings) >= 1024
            ):
                self.complete = False
                return
            self.nodes_visited += 1
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(statement, (ast.Assign, ast.AnnAssign)) and statement.value is not None:
                pending = [statement.value]
                while pending and self.nodes_visited < self.max_nodes:
                    self.nodes_visited += 1
                    pending.extend(ast.iter_child_nodes(pending.pop()))
                if pending:
                    self.complete = False
                    return
                value = statement.value
                identity = describe_path(
                    value,
                    lambda name: (
                        self.bindings.get(name).identity if name in self.bindings else None
                    ),
                    self.version,
                )
                trust = classify_root_trust(
                    value,
                    lambda name: self.bindings.get(name).trust if name in self.bindings else None,
                    self._source_kind,
                    self.version,
                )
                targets = (
                    statement.targets if isinstance(statement, ast.Assign) else [statement.target]
                )
                for target in targets:
                    if isinstance(target, ast.Name):
                        self.bindings[target.id] = ModulePathBinding(
                            None if conditional else identity,
                            "unknown" if conditional else trust,
                            f"module:{statement.lineno}:{statement.col_offset}:{target.id}",
                        )
            elif isinstance(statement, (ast.AugAssign, ast.Delete)):
                targets = (
                    [statement.target]
                    if isinstance(statement, ast.AugAssign)
                    else statement.targets
                )
                for target in targets:
                    name = path_value_name(target)
                    if name:
                        self.bindings[name] = ModulePathBinding(
                            None, "unknown", f"module:{statement.lineno}:{name}:changed"
                        )
            else:
                # Conditional assignments cannot establish an unconditional root.
                for field in ("body", "orelse", "finalbody"):
                    self._index(getattr(statement, field, ()), True, depth + 1)
                for handler in getattr(statement, "handlers", ()):
                    self._index(handler.body, True, depth + 1)


def qualified_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = qualified_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else ""
    return ""


def unwrap_path_value(node: ast.AST) -> ast.AST:
    while (
        isinstance(node, ast.Call)
        and len(node.args) == 1
        and not node.keywords
        and qualified_name(node.func) in {"str", "os.fspath", "Path", "pathlib.Path"}
    ):
        node = node.args[0]
    return node


def path_value_name(node: ast.AST) -> str:
    node = unwrap_path_value(node)
    return qualified_name(node) if isinstance(node, (ast.Name, ast.Attribute)) else ""


def root_identity(node: ast.AST, version: Callable[[str], str]) -> str:
    node = unwrap_path_value(node)
    name = path_value_name(node)
    if name:
        return f"{name}@{version(name)}"
    # Only literals have a context-independent identity. Calls, subscripts and
    # other computed roots require a named binding before receiving credit.
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return ast.dump(node)
    return ""


def describe_path(
    node: ast.AST | None,
    lookup: Callable[[str], PathIdentity | None],
    version: Callable[[str], str],
    *,
    depth: int = 0,
) -> PathIdentity | None:
    if node is None or depth > 32:
        return None
    name = qualified_name(node)
    if isinstance(node, (ast.Name, ast.Attribute)):
        return lookup(name)

    def child(expr: ast.AST) -> PathIdentity | None:
        return describe_path(expr, lookup, version, depth=depth + 1)

    if isinstance(node, ast.Call):
        call = qualified_name(node.func)
        if (
            call.split(".", 1)[0] in PATH_NAMESPACE_NAMES
            and version(call.split(".", 1)[0]) != "unbound"
        ):
            return None
        if call in {"str", "os.fspath"} and len(node.args) == 1 and not node.keywords:
            return child(node.args[0])
        if call in {"Path", "pathlib.Path"} and node.args and not node.keywords:
            if len(node.args) == 1:
                return child(node.args[0]) or PathIdentity()
            return PathIdentity(root=root_identity(node.args[0], version) or None)
        if (
            call in {"os.path.join", "posixpath.join", "ntpath.join"}
            and len(node.args) >= 2
            and not node.keywords
        ):
            return PathIdentity(root=root_identity(node.args[0], version) or None)
        if (
            call
            in {
                "os.path.realpath",
                "posixpath.realpath",
                "ntpath.realpath",
                "os.path.normpath",
                "posixpath.normpath",
                "ntpath.normpath",
                "os.path.abspath",
                "posixpath.abspath",
                "ntpath.abspath",
            }
            and len(node.args) == 1
            and not node.keywords
        ):
            prior = child(node.args[0]) or PathIdentity()
            return PathIdentity("resolved" if call.endswith("realpath") else "lexical", prior.root)
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "resolve"
            and not node.args
            and not node.keywords
        ):
            prior = child(node.func.value)
            return PathIdentity("resolved", prior.root) if prior else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        left = child(node.left)
        if left is not None:
            return PathIdentity(root=left.root or root_identity(node.left, version) or None)
    return None


def _classify_atomic_containment_test(test: ast.AST) -> ContainmentTest | None:
    inverted = isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not)
    if inverted:
        test = test.operand
    match: ContainmentTest | None = None
    if (
        isinstance(test, ast.Compare)
        and len(test.ops) == len(test.comparators) == 1
        and isinstance(test.ops[0], (ast.Eq, ast.NotEq))
    ):
        left, right = test.left, test.comparators[0]
        for call, root in ((left, right), (right, left)):
            if not isinstance(call, ast.Call) or qualified_name(call.func) not in {
                "os.path.commonpath",
                "posixpath.commonpath",
                "ntpath.commonpath",
            }:
                continue
            if (
                len(call.args) != 1
                or call.keywords
                or not isinstance(call.args[0], (ast.List, ast.Tuple))
                or len(call.args[0].elts) != 2
            ):
                continue
            items = call.args[0].elts
            root_dump = ast.dump(unwrap_path_value(root))
            for index, item in enumerate(items):
                if ast.dump(unwrap_path_value(item)) == root_dump:
                    match = ContainmentTest(
                        items[1 - index], root, isinstance(test.ops[0], ast.Eq), "commonpath", call
                    )
                    break
    elif (
        isinstance(test, ast.Call)
        and isinstance(test.func, ast.Attribute)
        and len(test.args) == 1
        and not test.keywords
    ):
        if test.func.attr == "is_relative_to":
            match = ContainmentTest(test.func.value, test.args[0], True, "is_relative_to", test)
        elif test.func.attr == "startswith":
            prefix = test.args[0]
            if (
                isinstance(prefix, ast.BinOp)
                and isinstance(prefix.op, ast.Add)
                and qualified_name(prefix.right) in {"os.sep", "posixpath.sep", "ntpath.sep"}
            ):
                match = ContainmentTest(
                    test.func.value, prefix.left, True, "delimited_prefix", test
                )
    if match is not None and inverted:
        return ContainmentTest(
            match.value, match.root, not match.contained_if_true, match.kind, match.call
        )
    return match


PATH_NAMESPACE_NAMES = frozenset(
    {"os", "pathlib", "posixpath", "ntpath", "Path", "str", "len", "isinstance"}
)
_PURE_PATH_CALLS = frozenset(
    {
        "Path",
        "pathlib.Path",
        "str",
        "os.fspath",
        "len",
        "isinstance",
        *(
            f"{module}.{operation}"
            for module in ("os.path", "posixpath", "ntpath")
            for operation in (
                "realpath",
                "abspath",
                "normpath",
                "dirname",
                "join",
                "isabs",
                "commonpath",
            )
        ),
    }
)


def shadowed_path_symbols(statements: Sequence[ast.stmt]) -> set[str]:
    """Reject noncanonical imports/definitions in one lexical scope."""
    blocked: set[str] = set()
    pending = list(statements)
    visited = 0
    while pending and visited < 8192:
        node = pending.pop()
        visited += 1
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name in PATH_NAMESPACE_NAMES:
                blocked.add(node.name)
            continue
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".")[0]
                canonical = alias.name == bound or (bound == "os" and alias.name == "os.path")
                if bound in PATH_NAMESPACE_NAMES and not canonical:
                    blocked.add(bound)
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                bound = alias.asname or alias.name
                if bound in PATH_NAMESPACE_NAMES and not (
                    node.level == 0
                    and alias.name == bound
                    and (
                        (node.module == "pathlib" and bound == "Path")
                        or (node.module == "builtins" and bound in {"str", "len", "isinstance"})
                    )
                ):
                    blocked.add(bound)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            blocked.update(PATH_NAMESPACE_NAMES.intersection(node.names))
        pending.extend(ast.iter_child_nodes(node))
    if pending:
        blocked.update(PATH_NAMESPACE_NAMES)
    return blocked


def classify_root_trust(
    node: ast.AST,
    lookup: Callable[[str], str | None],
    source_kind: Callable[[ast.AST], str],
    version: Callable[[str], str],
    depth: int = 0,
) -> str:
    """Absence of taint never establishes configuration or code provenance."""
    if depth > 32:
        return "unknown"
    if isinstance(node, ast.Name):
        bound = lookup(node.id)
        if bound is not None:
            return bound
    source = source_kind(node)
    if source:
        return "configuration" if source == "environment" else "remote_demonstrated"
    if isinstance(node, ast.Constant):
        return "code_constant"
    name = qualified_name(node)
    if isinstance(node, (ast.Name, ast.Attribute)):
        bound = lookup(name)
        if bound is not None:
            return bound
        if isinstance(node, ast.Name):
            return "code_constant" if node.id == "__file__" else "unknown"
        base = classify_root_trust(node.value, lookup, source_kind, version, depth + 1)
        return (
            base
            if base in {"remote_demonstrated", "parameter_unknown", "configuration"}
            else "unknown"
        )
    if isinstance(node, ast.Subscript):
        base = classify_root_trust(node.value, lookup, source_kind, version, depth + 1)
        return base if base != "code_constant" else "unknown"
    if isinstance(node, ast.Call):
        call = qualified_name(node.func)
        head = call.split(".", 1)[0]
        if head in PATH_NAMESPACE_NAMES and version(head) != "unbound":
            return "unknown"
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "resolve"
            and not node.args
            and not node.keywords
        ):
            return classify_root_trust(node.func.value, lookup, source_kind, version, depth + 1)
        if call not in _PURE_PATH_CALLS or not node.args or node.keywords:
            return "unknown"
        children = node.args
    elif isinstance(node, (ast.BinOp, ast.UnaryOp, ast.Tuple, ast.List, ast.Dict, ast.Set)):
        children = [child for child in ast.iter_child_nodes(node) if isinstance(child, ast.expr)]
    else:
        return "unknown"
    trusts = [
        classify_root_trust(child, lookup, source_kind, version, depth + 1) for child in children
    ]
    for kind in ("remote_demonstrated", "parameter_unknown", "configuration", "unknown"):
        if kind in trusts:
            return kind
    return "code_constant" if trusts else "unknown"


def _pure_boolean_test(test: ast.AST, version: Callable[[str], str]) -> bool:
    pending = [test]
    visited = 0
    while pending and visited < 256:
        node = pending.pop()
        visited += 1
        if isinstance(node, (ast.NamedExpr, ast.Await, ast.Yield, ast.YieldFrom)):
            return False
        if isinstance(node, ast.Call):
            call = qualified_name(node.func)
            head = call.split(".", 1)[0]
            if head in PATH_NAMESPACE_NAMES and version(head) != "unbound":
                return False
            predicate = isinstance(node.func, ast.Attribute) and node.func.attr in {
                "startswith",
                "is_relative_to",
            }
            if call not in _PURE_PATH_CALLS and not predicate:
                return False
        pending.extend(ast.iter_child_nodes(node))
    return not pending


def containment_branch_facts(
    test: ast.AST, version: Callable[[str], str] = lambda _name: "unbound", depth: int = 0
) -> tuple[ContainmentTest, ...]:
    if depth > 16:
        return ()
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return tuple(
            ContainmentTest(f.value, f.root, not f.contained_if_true, f.kind, f.call)
            for f in containment_branch_facts(test.operand, version, depth + 1)
        )
    if isinstance(test, ast.BoolOp):
        if len(test.values) > 32 or not _pure_boolean_test(test, version):
            return ()
        safe_when_true = isinstance(test.op, ast.And)
        return tuple(
            fact
            for operand in test.values
            for fact in containment_branch_facts(operand, version, depth + 1)
            if fact.contained_if_true == safe_when_true
        )[:32]
    fact = _classify_atomic_containment_test(test)
    return (fact,) if fact is not None else ()


def classify_containment_test(test: ast.AST) -> ContainmentTest | None:
    """Compatibility accessor; adapters use all branch facts."""
    return next(iter(containment_branch_facts(test)), None)


def suite_terminates(statements: Sequence[ast.stmt]) -> bool:
    """A local suite terminates only if every syntactic continuation terminates."""
    for statement in statements:
        if isinstance(statement, (ast.Raise, ast.Return)):
            return True
        if (
            isinstance(statement, ast.If)
            and statement.orelse
            and suite_terminates(statement.body)
            and suite_terminates(statement.orelse)
        ):
            return True
    return False


def path_operation(call: ast.Call) -> str:
    """Describe an already modeled sink; unknown/dynamic modes stay unknown."""
    name = qualified_name(call.func).lower()
    if name in {"os.remove", "os.unlink", "shutil.rmtree"}:
        return "delete"
    if name in {"open", "builtins.open", "io.open", "codecs.open"}:
        mode = next((keyword.value for keyword in call.keywords if keyword.arg == "mode"), None)
        if mode is None and len(call.args) > 1:
            mode = call.args[1]
        if mode is None:
            return "read"
        if isinstance(mode, ast.Constant) and isinstance(mode.value, str):
            if any(token in mode.value for token in "wax+"):
                return "write"
            if mode.value in {"r", "rb", "rt", "br", "tr"}:
                return "read"
    return "unknown"
