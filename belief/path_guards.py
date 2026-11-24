"""Bounded, state-independent AST vocabulary for path containment guards.

Callers own taint, binding versions and control-flow state. A lexical check is
not a filesystem-resolution proof, and recognizing a predicate alone never
establishes that its result controls the sink.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass


@dataclass(frozen=True)
class PathIdentity:
    normalization: str | None = None
    root: str | None = None
    # Access paths of the parts joined onto ``root`` (P3), None when unknown.
    # Only the dataflow computes it; other consumers leave it None.
    tail: frozenset[tuple[str, ...]] | None = None


# An access path names the parameter data a value reads: the parameter's
# source node id, its name, then attributes and constant keys, e.g.
# ("df_…", "ctx", ".env", "['file']").
@dataclass(frozen=True)
class AccessFact:
    paths: frozenset[tuple[str, ...]] = frozenset()
    # True when the value IS the object at its single path (an alias or a
    # projection); a derived value only depends on its paths.
    exact: bool = False


ACCESS_UNBOUND = object()
_MAX_ACCESS_PATHS = 8
_MAX_ACCESS_PARTS = 6


def _access_union(*facts: AccessFact | None) -> AccessFact | None:
    paths: set[tuple[str, ...]] = set()
    for fact in facts:
        if fact is None:
            return None
        paths.update(fact.paths)
    if len(paths) > _MAX_ACCESS_PATHS:
        return None  # never truncate: a dropped input could fake a distinction
    return AccessFact(frozenset(paths), False)


def _access_refine(base: AccessFact | None, part: str) -> AccessFact | None:
    if base is None:
        return None
    if not base.exact or len(base.paths) != 1:
        return AccessFact(base.paths, False)
    (path,) = base.paths
    if len(path) - 2 >= _MAX_ACCESS_PARTS:
        return AccessFact(base.paths, False)  # a prefix over-approximates
    return AccessFact(frozenset({(*path, part)}), True)


def describe_access(
    node: ast.AST | None,
    lookup: Callable[[str], object],
    source_kind: Callable[[ast.AST], str],
    depth: int = 0,
) -> AccessFact | None:
    """Parameter data a value may read, by access path; None when unknown.

    ``lookup`` returns the stored fact of a bound name (None when unknown) or
    ``ACCESS_UNBOUND``. An unbound name is not parameter data. Unknown always
    wins over a union, so a value is never credited for an input it hides.
    """
    if node is None or depth > 32:
        return None
    if isinstance(node, (ast.Name, ast.Attribute)):
        name = qualified_name(node)
        if name:
            bound = lookup(name)
            if bound is not ACCESS_UNBOUND:
                return bound if isinstance(bound, AccessFact) else None
    if source_kind(node):
        return None  # explicit framework data, not a parameter's
    if isinstance(node, ast.Constant):
        return AccessFact()
    if isinstance(node, ast.Name):
        return AccessFact()

    def child(expr: ast.AST) -> AccessFact | None:
        return describe_access(expr, lookup, source_kind, depth + 1)

    if isinstance(node, ast.Attribute):
        if node.attr.startswith("__"):
            return None  # ``ctx.__dict__`` reaches every attribute of ``ctx``
        return _access_refine(child(node.value), "." + node.attr)
    if isinstance(node, ast.Subscript):
        key = node.slice
        if (
            isinstance(key, ast.Constant)
            and isinstance(key.value, (str, int))
            and not isinstance(key.value, bool)
            and len(repr(key.value)) <= 64
        ):
            return _access_refine(child(node.value), f"[{key.value!r}]")
        return _access_union(child(node.value), child(key))
    if isinstance(node, ast.Call):
        parts = [*node.args, *(keyword.value for keyword in node.keywords)]
        if isinstance(node.func, ast.Attribute):
            parts.append(node.func.value)  # the receiver is read too
        elif not isinstance(node.func, ast.Name):
            parts.append(node.func)
        return _access_union(*(child(part) for part in parts))
    if isinstance(
        node,
        (
            ast.BinOp, ast.BoolOp, ast.Compare, ast.IfExp, ast.JoinedStr, ast.FormattedValue,
            ast.UnaryOp, ast.Tuple, ast.List, ast.Set, ast.Dict, ast.Starred, ast.Slice,
        ),
    ):
        return _access_union(
            *(child(item) for item in ast.iter_child_nodes(node) if isinstance(item, ast.expr))
        )
    return None


def access_path_text(path: tuple[str, ...]) -> str:
    return "".join(path[1:])


def access_path_key(path: tuple[str, ...]) -> tuple[str, ...]:
    """Comparison form of an access path: ``.x`` and ``['x']`` are one member.

    An object may serve the same data as an attribute and as an item (a
    mapping with attribute access), and an integer key and its string form
    may collide; treating them as one member can only refuse a credit.
    """
    parts = []
    for part in path[2:]:
        if part.startswith("."):
            parts.append(part[1:])
        elif part.startswith("[") and part.endswith("]"):
            text = part[1:-1]
            if len(text) >= 2 and text[0] == text[-1] and text[0] in "'\"":
                text = text[1:-1]
            parts.append(text)
        else:
            parts.append(part)
    return (path[0], *parts)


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


# Nodes walked, function bodies included, to find root rebinding. Exhausting it
# forgets every module root rather than trusting an unscanned remainder.
_REBINDING_SCAN_BUDGET = 262144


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
        # True when some code writes the process environment: no environment
        # read is then a trusted configuration root (decision P2).
        self.environment_mutable = False
        self._index(getattr(module, "body", ()))
        self._invalidate_rebound_bindings(module)

    def _invalidate_rebound_bindings(self, module: ast.AST) -> None:
        """Forget module roots that code elsewhere may rebind or rewrite.

        A function that declares ``global NAME`` (or writes ``globals()``) can
        replace a root with request data; a write to ``os.environ`` or a call to
        ``os.putenv`` can do the same to an environment read. Neither is visible
        in the module statements indexed above.
        """
        environ_names = {"os.environ", "environ"}
        for statement in getattr(module, "body", ()):
            if isinstance(statement, ast.Assign) and qualified_name(statement.value) in environ_names:
                environ_names.update(
                    target.id for target in statement.targets if isinstance(target, ast.Name)
                )
        rebound: set[str] = set()
        every_global = False
        pending = list(getattr(module, "body", ()))
        visited = 0
        while pending:
            visited += 1
            if visited > _REBINDING_SCAN_BUDGET:
                self.complete = False
                every_global = True
                self.environment_mutable = True
                break
            node = pending.pop()
            pending.extend(ast.iter_child_nodes(node))
            if isinstance(node, ast.Global):
                rebound.update(node.names)
            elif isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del)):
                if qualified_name(node.value) in environ_names:
                    self.environment_mutable = True
                elif _is_globals_call(node.value):
                    key = node.slice
                    if isinstance(key, ast.Constant) and isinstance(key.value, str):
                        rebound.add(key.value)
                    else:
                        every_global = True
            elif isinstance(node, ast.Call):
                call = qualified_name(node.func)
                if call in {"os.putenv", "os.unsetenv", "putenv", "unsetenv"}:
                    self.environment_mutable = True
                elif isinstance(node.func, ast.Attribute) and node.func.attr in {
                    "update", "setdefault", "pop", "popitem", "clear", "__setitem__", "__delitem__",
                }:
                    if qualified_name(node.func.value) in environ_names:
                        self.environment_mutable = True
                    elif _is_globals_call(node.func.value):
                        every_global = True
        for name, binding in list(self.bindings.items()):
            if every_global or name in rebound:
                self.bindings[name] = ModulePathBinding(None, "unknown", f"module:rebound:{name}")
            elif self.environment_mutable and binding.trust == "configuration":
                self.bindings[name] = ModulePathBinding(
                    binding.identity, "unknown", binding.revision
                )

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
    access: Callable[[ast.AST], AccessFact | None] | None = None,
) -> PathIdentity | None:
    """Root and normalization of a path value.

    With ``access`` (P3), ``tail`` also gives the access paths of the parts
    joined onto the root; without it, ``tail`` stays None.
    """
    if node is None or depth > 32:
        return None
    name = qualified_name(node)
    if isinstance(node, (ast.Name, ast.Attribute)):
        return lookup(name)

    def child(expr: ast.AST) -> PathIdentity | None:
        return describe_path(expr, lookup, version, depth=depth + 1, access=access)

    def tail_of(parts: Sequence[ast.AST]) -> frozenset[tuple[str, ...]] | None:
        if access is None:
            return None
        fact = _access_union(*(access(part) for part in parts))
        return fact.paths if fact is not None else None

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
            return PathIdentity(
                root=root_identity(node.args[0], version) or None, tail=tail_of(node.args[1:])
            )
        if (
            call in {"os.path.join", "posixpath.join", "ntpath.join"}
            and len(node.args) >= 2
            and not node.keywords
        ):
            return PathIdentity(
                root=root_identity(node.args[0], version) or None, tail=tail_of(node.args[1:])
            )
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
            return PathIdentity(
                "resolved" if call.endswith("realpath") else "lexical", prior.root, prior.tail
            )
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "resolve"
            and not node.args
            and not node.keywords
        ):
            prior = child(node.func.value)
            return PathIdentity("resolved", prior.root, prior.tail) if prior else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        left = child(node.left)
        if left is not None:
            tail = None
            if access is not None:
                right = tail_of([node.right])
                if left.root:
                    joined = (
                        _access_union(AccessFact(left.tail), AccessFact(right))
                        if left.tail is not None and right is not None
                        else None
                    )
                    tail = joined.paths if joined is not None else None
                else:
                    tail = right
            return PathIdentity(
                root=left.root or root_identity(node.left, version) or None, tail=tail
            )
    return None


def _undelimited_root_prefix(prefix: ast.AST) -> bool:
    """A ``startswith`` argument that names a root without a trailing separator.

    A string literal counts only when it is an absolute path: ``".."`` or
    ``"."`` test a component, not a root, and stay unmodeled.
    """
    if isinstance(prefix, ast.Constant):
        value = prefix.value
        return (
            isinstance(value, str)
            and bool(re.match(r"^(/|[A-Za-z]:[\\/]|\\\\)", value))
            and not value.endswith(("/", "\\"))
        )
    return isinstance(prefix, (ast.Name, ast.Attribute, ast.Call, ast.Subscript))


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
            elif _undelimited_root_prefix(prefix):
                # ``value.startswith(root)`` without a separator also admits the
                # sibling ``root + "_evil"``. It is recognized so that it can be
                # rejected by name; no consumer may credit this kind.
                match = ContainmentTest(
                    test.func.value, prefix, True, "undelimited_prefix", test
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
        if source != "environment":
            return "remote_demonstrated"
        # An environment lookup is configuration only when its key and default
        # are code constants: ``os.environ[request.args["k"]]`` lets the caller
        # pick which variable becomes the root.
        parts = _environment_lookup_parts(node)
        trusts = [
            classify_root_trust(part, lookup, source_kind, version, depth + 1) for part in parts
        ]
        if "remote_demonstrated" in trusts:
            return "remote_demonstrated"
        if any(trust != "code_constant" for trust in trusts):
            return "unknown"
        return "configuration"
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
        if base == "code_constant":
            return "unknown"
        # The key is read too: a configuration mapping indexed by a request
        # value is not a configuration root.
        key = classify_root_trust(node.slice, lookup, source_kind, version, depth + 1)
        return combine_root_trusts([base, key])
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
    return combine_root_trusts(trusts)


def combine_root_trusts(trusts: list[str]) -> str:
    """Trust of a root built from several parts: the weakest part decides.

    Since decisions P2/P3 credit ``configuration`` and ``parameter_unknown``
    roots under an assumption, an ``unknown`` part must outrank them: a root
    joined from configuration and an unmodeled value is not configuration. A
    root that mixes both creditable kinds would rest on two assumptions at
    once; it is not credited.
    """
    if not trusts:
        return "unknown"
    if "remote_demonstrated" in trusts:
        return "remote_demonstrated"
    if any(
        trust not in {"code_constant", "configuration", "parameter_unknown"} for trust in trusts
    ):
        return "unknown"
    creditable = {trust for trust in trusts if trust != "code_constant"}
    if len(creditable) > 1:
        return "unknown"
    return creditable.pop() if creditable else "code_constant"


def _is_globals_call(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in {"globals", "vars"}
        and not node.args
    )


def _environment_lookup_parts(node: ast.AST) -> list[ast.AST]:
    """Key and default expressions of an environment lookup."""
    if isinstance(node, ast.Subscript):
        return [node.slice]
    if isinstance(node, ast.Call):
        return [*node.args, *(keyword.value for keyword in node.keywords)]
    return []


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


# Callables that never return normally: each one always raises or ends the
# process. This is declared data (typeshed ``NoReturn`` for the standard
# library, the documented contract for web frameworks), never a name heuristic:
# a call is credited only when its name resolves to one of these through an
# unshadowed import, see ``NoReturnIndex``.
NORETURN_CALLS = frozenset(
    {
        "sys.exit",
        "os._exit",
        "os.abort",
        "builtins.exit",
        "builtins.quit",
        "flask.abort",
        "werkzeug.exceptions.abort",
        "quart.abort",
        "bottle.abort",
    }
)
_NORETURN_BUILTINS = ("exit", "quit")


class NoReturnIndex:
    """Bounded index of names that resolve to a non-returning callable.

    Resolution uses import declarations only. A name bound more than once
    anywhere in the module (import, assignment, definition, parameter, loop or
    ``except`` target, ``global``) is never credited, and one star import
    disables every credit: absence of rebinding is required, not assumed.
    Module-level helpers whose every path raises are credited too.
    """

    def __init__(self, module: ast.AST, max_nodes: int = 32768):
        self.max_nodes = max_nodes
        self.nodes_visited = 0
        self.complete = True
        self._aliases: dict[str, str] = {}
        self._helpers: set[str] = set()
        bound: dict[str, int] = {}
        imports: dict[str, str] = {}
        helpers: dict[str, ast.FunctionDef] = {}
        star_import = False

        def bind(name: str) -> None:
            bound[name] = bound.get(name, 0) + 1

        top_level = {id(node) for node in getattr(module, "body", ())}
        pending = [module]
        while pending:
            if self.nodes_visited >= max_nodes:
                self.complete = False
                break
            node = pending.pop()
            self.nodes_visited += 1
            if isinstance(node, ast.Import):
                for alias in node.names:
                    name = alias.asname or alias.name.split(".")[0]
                    bind(name)
                    imports[name] = alias.name if alias.asname else name
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if alias.name == "*":
                        star_import = True
                        continue
                    name = alias.asname or alias.name
                    bind(name)
                    if node.level == 0 and node.module:
                        imports[name] = f"{node.module}.{alias.name}"
                    else:
                        imports.pop(name, None)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                bind(node.name)
                if (
                    isinstance(node, ast.FunctionDef)
                    and id(node) in top_level
                    and not node.decorator_list
                ):
                    helpers[node.name] = node
            elif isinstance(node, ast.arg):
                bind(node.arg)
            elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                bind(node.id)
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                for name in node.names:
                    bind(name)
            elif isinstance(node, ast.ExceptHandler) and node.name:
                bind(node.name)
            elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
                bind(node.name)
            elif isinstance(node, ast.MatchMapping) and node.rest:
                bind(node.rest)
            pending.extend(ast.iter_child_nodes(node))
        if not self.complete or star_import:
            return
        for name, canonical in imports.items():
            if bound.get(name) == 1:
                self._aliases[name] = canonical
        for name in _NORETURN_BUILTINS:
            if name not in bound:
                self._aliases[name] = f"builtins.{name}"
        candidates = {
            name: node
            for name, node in helpers.items()
            if bound.get(name) == 1 and not _may_return_or_yield(node)
        }
        for _round in range(8):  # a helper may delegate to another helper
            added = {
                name
                for name, node in candidates.items()
                if name not in self._helpers and self._always_raises(node.body)
            }
            if not added:
                break
            self._helpers.update(added)

    def is_noreturn_call(self, call: ast.AST) -> bool:
        if not isinstance(call, ast.Call):
            return False
        name = qualified_name(call.func)
        if not name:
            return False
        head, _, rest = name.partition(".")
        if not rest and head in self._helpers:
            return True
        canonical = self._aliases.get(head)
        if canonical is None:
            return False
        return (f"{canonical}.{rest}" if rest else canonical) in NORETURN_CALLS

    def _always_raises(self, statements: Sequence[ast.stmt]) -> bool:
        # Only top-level statements count: a ``raise`` nested in ``try`` or
        # ``with`` can be swallowed, so those constructs are not descended.
        for statement in statements:
            if isinstance(statement, ast.Raise):
                return True
            if isinstance(statement, ast.Expr) and self.is_noreturn_call(statement.value):
                return True
            if (
                isinstance(statement, ast.If)
                and statement.orelse
                and self._always_raises(statement.body)
                and self._always_raises(statement.orelse)
            ):
                return True
        return False


def _may_return_or_yield(function: ast.FunctionDef) -> bool:
    pending = list(function.body)
    visited = 0
    while pending and visited < 4096:
        node = pending.pop()
        visited += 1
        if isinstance(node, (ast.Return, ast.Yield, ast.YieldFrom, ast.Await)):
            return True
        pending.extend(ast.iter_child_nodes(node))
    return bool(pending)


def suite_effect(statements: Sequence[ast.stmt], noreturn: NoReturnIndex | None = None) -> str:
    """How a local suite ends on every syntactic continuation.

    ``"function"``: every continuation leaves the function (``raise``,
    ``return`` or a declared non-returning call). ``"loop"``: every
    continuation leaves the suite and at least one only leaves the current
    iteration of the enclosing loop (``continue``, ``break``); the statements
    after the suite are unreachable from it, the code after the loop is not.
    ``""``: the suite can fall through.
    """
    for statement in statements:
        if isinstance(statement, (ast.Raise, ast.Return)):
            return "function"
        if isinstance(statement, (ast.Continue, ast.Break)):
            return "loop"
        if (
            noreturn is not None
            and isinstance(statement, ast.Expr)
            and noreturn.is_noreturn_call(statement.value)
        ):
            return "function"
        if isinstance(statement, ast.If) and statement.orelse:
            body = suite_effect(statement.body, noreturn)
            orelse = suite_effect(statement.orelse, noreturn) if body else ""
            if body and orelse:
                return "loop" if "loop" in (body, orelse) else "function"
    return ""


def suite_terminates(
    statements: Sequence[ast.stmt], noreturn: NoReturnIndex | None = None
) -> bool:
    """A local suite terminates only if every syntactic continuation leaves the function."""
    return suite_effect(statements, noreturn) == "function"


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
