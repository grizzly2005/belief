"""Reviewed Python filesystem API models; pure AST, never imports target code.

These are manual specifications, not inferred runtime types or security proofs.
Canonical names without imports remain supported for standalone snippets, with
that assumption explicit in the match. Aliases require a unique unconditional
import. Rebinding, unknown receivers and unpacked arguments fail closed.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Callable


@dataclass(frozen=True)
class PathOperand:
    role: str
    position: int | None
    keyword: str = ""
    operation: str = "unknown"


@dataclass(frozen=True)
class FilesystemModel:
    name: str
    operands: tuple[PathOperand, ...]
    documentation: str
    receiver: bool = False
    mode_position: int | None = None
    origin: str = "manual"


@dataclass(frozen=True)
class SelectedPath:
    model: FilesystemModel
    expression: ast.expr
    role: str
    operation: str
    resolution: str
    uncredited_options: tuple[str, ...] = ()

    def metadata(self) -> dict[str, object]:
        return {
            "schema_version": "belief.python_api_model.v1",
            "origin": self.model.origin,
            "canonical_name": self.model.name,
            "operand": self.role,
            "resolution": self.resolution,
            "documentation": self.model.documentation,
            "uncredited_options": list(self.uncredited_options),
        }


_DOC = "https://docs.python.org/3.12/library/"
_models = [
    FilesystemModel(name, (PathOperand("path", 0, keyword),), _DOC + doc,
                    mode_position=1)
    for name, keyword, doc in (
        ("builtins.open", "file", "functions.html#open"),
        ("io.open", "file", "io.html#io.open"),
        ("codecs.open", "filename", "codecs.html#codecs.open"),
    )
]
_models += [
    FilesystemModel("tokenize.open", (PathOperand("path", 0, "filename", "read"),),
                    _DOC + "tokenize.html#tokenize.open"),
    FilesystemModel("os.open", (PathOperand("path", 0, "path"),),
                    _DOC + "os.html#os.open"),
]
_models += [
    FilesystemModel("os." + name, (PathOperand("path", 0, "name" if name == "makedirs" else "path", operation),),
                    _DOC + "os.html#os." + name)
    for name, operation in (("remove", "delete"), ("unlink", "delete"),
                            ("rmdir", "delete"), ("mkdir", "write"),
                            ("makedirs", "write"))
]
_models += [
    FilesystemModel("shutil." + name,
                    (PathOperand("source", 0, "src", source_operation),
                     PathOperand("destination", 1, "dst", "write")),
                    _DOC + "shutil.html#shutil." + name)
    for name, source_operation in (("copy", "read"), ("copy2", "read"),
                                   ("copyfile", "read"), ("copytree", "read"),
                                   ("move", "delete"))
]
_models += [
    FilesystemModel("os." + name,
                    (PathOperand("source", 0, "src", "delete"),
                     PathOperand("destination", 1, "dst", "write")),
                    _DOC + "os.html#os." + name)
    for name in ("rename", "replace")
]
_models += [
    FilesystemModel("shutil.rmtree", (PathOperand("path", 0, "path", "delete"),),
                    _DOC + "shutil.html#shutil.rmtree"),
    FilesystemModel("pathlib.Path.open", (PathOperand("path", None),),
                    _DOC + "pathlib.html#pathlib.Path.open", receiver=True,
                    mode_position=0),
]
_models += [
    FilesystemModel("pathlib.Path." + name,
                    (PathOperand("path", None, operation=operation),),
                    _DOC + "pathlib.html#pathlib.Path." + name, receiver=True)
    for name, operation in (("read_text", "read"), ("read_bytes", "read"),
                            ("write_text", "write"), ("write_bytes", "write"),
                            ("touch", "write"), ("mkdir", "write"),
                            ("unlink", "delete"), ("rmdir", "delete"))
]
_models += [
    FilesystemModel("pathlib.Path." + name,
                    (PathOperand("source", None, operation="delete"),
                     PathOperand("destination", 0, "target", "write")),
                    _DOC + "pathlib.html#pathlib.Path." + name, receiver=True)
    for name in ("rename", "replace")
]
FILESYSTEM_MODELS = {model.name: model for model in _models}
del _models


@dataclass
class _Scope:
    parent: _Scope | None = None
    kind: str = "module"
    qualname: str = ""
    bindings: dict[str, list[tuple[str, int]]] = field(default_factory=dict)
    wildcard: bool = False
    unsupported_receivers: set[str] = field(default_factory=set)


class PythonApiBindings(ast.NodeVisitor):
    """Bounded lexical import index; receiver kinds come from the flow state.

    Whole-scope rebinding rejection deliberately sacrifices recall. This index
    neither trusts annotations nor guesses the type from a method's spelling.
    """

    def __init__(self, tree: ast.AST, max_nodes: int = 16384):
        self.scope = _Scope()
        self.scopes: dict[int, _Scope] = {}
        self.conditional = 0
        self.nodes_visited = 0
        self.max_nodes = max(0, max_nodes)
        self.complete = True
        self.rejections: dict[int, dict] = {}
        self.rejections_complete = True
        self._candidate_aliases: set[str] = set()
        self.visit(tree)

    def visit(self, node):
        if self.nodes_visited >= self.max_nodes:
            self.complete = False
            return None
        self.nodes_visited += 1
        self.scopes[id(node)] = self.scope
        return super().visit(node)

    def _bind(self, name: str, qualified: str = "", line: int = 0):
        self.scope.bindings.setdefault(name, []).append((qualified, line))

    def visit_Name(self, node):
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self._bind(node.id)

    def visit_Attribute(self, node):
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            root = node.value
            while isinstance(root, ast.Attribute):
                root = root.value
            if isinstance(root, ast.Name):
                self._bind(root.id)
        self.generic_visit(node)

    def visit_Import(self, node):
        for alias in node.names:
            name = alias.asname or alias.name.split(".")[0]
            target = alias.name if alias.asname else alias.name.split(".")[0]
            self._bind(name, "" if self.conditional else target, node.lineno)

    def visit_ImportFrom(self, node):
        for alias in node.names:
            if alias.name == "*":
                self.scope.wildcard = True
            else:
                target = f"{node.module}.{alias.name}"
                if target in FILESYSTEM_MODELS:
                    self._candidate_aliases.add(alias.asname or alias.name)
                self._bind(alias.asname or alias.name,
                           target if not node.level and not self.conditional else "",
                           node.lineno)

    def _visit_scope(self, node, kind):
        self._bind(node.name) if hasattr(node, "name") else None
        parent, conditional = self.scope, self.conditional
        lexical_parent = parent.parent if kind == "function" and parent.kind == "class" else parent
        name = getattr(node, "name", "<lambda>")
        qualname = f"{parent.qualname}.{name}" if parent.qualname else name
        self.scope, self.conditional = _Scope(lexical_parent, kind, qualname), 0
        args = getattr(node, "args", None)
        if args is not None:
            for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs,
                        *((args.vararg,) if args.vararg else ()),
                        *((args.kwarg,) if args.kwarg else ())):
                self._bind(arg.arg)
        for child in node.body if isinstance(node.body, list) else (node.body,):
            self.visit(child)
        self.scope, self.conditional = parent, conditional

    def visit_FunctionDef(self, node):
        self._visit_scope(node, "function")

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Lambda(self, node):
        self._visit_scope(node, "function")

    def visit_ClassDef(self, node):
        self._visit_scope(node, "class")

    def visit_Global(self, node):
        for name in node.names:
            self._bind(name)

    visit_Nonlocal = visit_Global

    def visit_ExceptHandler(self, node):
        if node.name:
            self._bind(node.name)
            self.scope.unsupported_receivers.add(node.name)
        self.generic_visit(node)

    def visit_MatchAs(self, node):
        if node.name:
            self._bind(node.name)
            self.scope.unsupported_receivers.add(node.name)
        self.generic_visit(node)

    visit_MatchStar = visit_MatchAs

    def visit_MatchMapping(self, node):
        if node.rest:
            self._bind(node.rest)
            self.scope.unsupported_receivers.add(node.rest)
        self.generic_visit(node)

    def _unsupported_target(self, node):
        target = node.target
        self.scope.unsupported_receivers.update(
            child.id for child in ast.walk(target) if isinstance(child, ast.Name)
        )
        self.generic_visit(node)

    visit_For = _unsupported_target
    visit_AsyncFor = _unsupported_target
    visit_NamedExpr = _unsupported_target
    visit_AugAssign = _unsupported_target

    def _comprehension(self, node):
        parent = self.scope
        self.scope = _Scope(parent, "comprehension")
        self.generic_visit(node)
        self.scope = parent

    visit_ListComp = _comprehension
    visit_SetComp = _comprehension
    visit_DictComp = _comprehension
    visit_GeneratorExp = _comprehension

    def generic_visit(self, node):
        conditional = isinstance(node, (ast.If, ast.For, ast.AsyncFor, ast.While,
                                        ast.Try, ast.TryStar, ast.With, ast.AsyncWith,
                                        ast.Match, ast.IfExp))
        self.conditional += conditional
        super().generic_visit(node)
        self.conditional -= conditional

    def resolve(self, expression: ast.AST) -> tuple[str, str]:
        if not self.complete:
            return "", "index_truncated"
        parts = []
        root = expression
        while isinstance(root, ast.Attribute):
            parts.append(root.attr)
            root = root.value
        if not isinstance(root, ast.Name):
            return "", "unresolved"
        scope = self.scopes.get(id(expression))
        while scope is not None:
            if scope.wildcard:
                return "", "wildcard_import"
            if root.id in scope.bindings:
                bindings = scope.bindings[root.id]
                if len(bindings) != 1 or not bindings[0][0]:
                    return "", "ambiguous_or_shadowed_binding"
                name, line = bindings[0]
                if line > getattr(expression, "lineno", 0):
                    return "", "unresolved"
                return ".".join((name, *reversed(parts))), "import"
            scope = scope.parent
        conventional = {"open": "builtins.open", "Path": "pathlib.Path",
                        "builtins": "builtins", "io": "io", "os": "os",
                        "codecs": "codecs", "tokenize": "tokenize",
                        "shutil": "shutil", "pathlib": "pathlib"}
        name = conventional.get(root.id, "")
        return (".".join((name, *reversed(parts))), "conventional_name") if name else ("", "unresolved")

    def function_context(self, node: ast.AST) -> str:
        scope = self.scopes.get(id(node))
        while scope is not None:
            if scope.kind == "function":
                return scope.qualname
            scope = scope.parent
        return ""

    def is_concrete_path(self, expression: ast.AST, lookup: Callable[[str], bool],
                         depth: int = 0) -> bool:
        if not self.complete or depth > 32:
            return False
        if isinstance(expression, ast.Name):
            scope = self.scopes.get(id(expression))
            while scope is not None:
                if expression.id in scope.unsupported_receivers:
                    return False
                scope = scope.parent
            return lookup(expression.id)
        if isinstance(expression, ast.BinOp) and isinstance(expression.op, ast.Div):
            return self.is_concrete_path(expression.left, lookup, depth + 1)
        if isinstance(expression, ast.Attribute) and expression.attr == "parent":
            return self.is_concrete_path(expression.value, lookup, depth + 1)
        if isinstance(expression, ast.Call):
            name, _ = self.resolve(expression.func)
            if name in {"pathlib.Path", "pathlib.PosixPath", "pathlib.WindowsPath"}:
                return True
            if isinstance(expression.func, ast.Attribute) and expression.func.attr in {
                "resolve", "absolute", "expanduser", "joinpath", "with_name", "with_suffix",
            }:
                return self.is_concrete_path(expression.func.value, lookup, depth + 1)
        return False

    def _reject(self, call: ast.Call, reason: str):
        if len(self.rejections) >= 128 and id(call) not in self.rejections:
            self.rejections_complete = False
            return
        self.rejections[id(call)] = {
            "reason": "sink_model_unresolved", "detail": reason,
            "line": getattr(call, "lineno", None),
            "column": getattr(call, "col_offset", None), "origin": "manual",
        }

    def _open_flags_operation(self, call: ast.Call) -> str:
        flags = [keyword.value for keyword in call.keywords if keyword.arg == "flags"]
        if len(call.args) > 1:
            flags.append(call.args[1])
        if len(flags) != 1:
            return "unknown"
        pending, names = [(flags[0], 0)], set()
        known = {"os.O_RDONLY", "os.O_WRONLY", "os.O_RDWR", "os.O_CREAT", "os.O_TRUNC", "os.O_APPEND", "os.O_EXCL"}
        while pending:
            node, depth = pending.pop()
            if depth > 16:
                return "unknown"
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
                pending.extend(((node.left, depth + 1), (node.right, depth + 1)))
                continue
            name, _ = self.resolve(node)
            if name not in known:
                return "unknown"
            names.add(name)
        if names == {"os.O_RDONLY"}:
            return "read"
        if names.intersection({"os.O_WRONLY", "os.O_RDWR", "os.O_CREAT", "os.O_TRUNC", "os.O_APPEND"}):
            return "write"
        return "unknown"

    def select_paths(self, call: ast.Call, lookup: Callable[[str], bool]) -> tuple[SelectedPath, ...]:
        name, resolution = self.resolve(call.func)
        leaf = call.func.attr if isinstance(call.func, ast.Attribute) else (
            call.func.id if isinstance(call.func, ast.Name) else ""
        )
        candidate = (name in FILESYSTEM_MODELS or leaf in self._candidate_aliases
                     or leaf in {key.rsplit(".", 1)[-1] for key in FILESYSTEM_MODELS}
                     or leaf in {"extract", "extractall", "unpack_archive", "symlink_to", "hardlink_to"}
                     or name in {"os.link", "os.symlink"})
        if not self.complete:
            if candidate:
                self._reject(call, "index_truncated")
            return ()
        if any(isinstance(arg, ast.Starred) for arg in call.args) or any(
            keyword.arg is None for keyword in call.keywords
        ):
            if candidate:
                self._reject(call, "unpacked_arguments")
            return ()
        model = FILESYSTEM_MODELS.get(name)
        if model is not None and model.receiver:
            # Unbound Path.method(instance) is not a modeled receiver call.
            self._reject(call, "unbound_path_method")
            return ()
        if model is None and isinstance(call.func, ast.Attribute) and self.is_concrete_path(
            call.func.value, lookup
        ):
            model = FILESYSTEM_MODELS.get("pathlib.Path." + call.func.attr)
            resolution = "concrete_path_receiver"
        if model is None:
            if candidate:
                deferred = leaf in {"extract", "extractall", "unpack_archive", "symlink_to", "hardlink_to"} or name in {"os.link", "os.symlink"}
                self._reject(call, "deferred_archive_or_link_model" if deferred else (
                    resolution if resolution not in {"import", "conventional_name"} else "receiver_or_api_not_modeled"
                ))
            return ()
        if any(operand.position is not None and len(call.args) > operand.position and any(
            keyword.arg == operand.keyword for keyword in call.keywords
        ) for operand in model.operands):
            self._reject(call, "duplicate_path_argument")
            return ()
        selected = []
        for operand in model.operands:
            if operand.position is None:
                expression = call.func.value
            else:
                values = [keyword.value for keyword in call.keywords if keyword.arg == operand.keyword]
                if len(call.args) > operand.position:
                    values.append(call.args[operand.position])
                if len(values) != 1:
                    self._reject(call, "missing_path_argument")
                    continue
                expression = values[0]
            # Builtin open accepts descriptors, which are not path traversal.
            if isinstance(expression, ast.Constant) and isinstance(expression.value, int):
                continue
            operation = operand.operation
            if model.name == "os.open":
                operation = self._open_flags_operation(call)
            if model.mode_position is not None:
                modes = [keyword.value for keyword in call.keywords if keyword.arg == "mode"]
                if len(call.args) > model.mode_position:
                    modes.append(call.args[model.mode_position])
                operation = "read" if not modes else "unknown"
                if len(modes) == 1 and isinstance(modes[0], ast.Constant) and isinstance(modes[0].value, str):
                    value = modes[0].value
                    valid = (sum(value.count(char) for char in "rwax") == 1
                             and all(char in "rwaxbt+" and value.count(char) == 1 for char in value)
                             and not ("b" in value and "t" in value))
                    if valid:
                        operation = "write" if any(char in value for char in "wax+") else "read"
            options = tuple(sorted(keyword.arg for keyword in call.keywords if keyword.arg in {
                "dir_fd", "src_dir_fd", "dst_dir_fd", "opener", "follow_symlinks",
            }))
            selected.append(SelectedPath(model, expression, operand.role, operation, resolution, options))
        return tuple(selected)
