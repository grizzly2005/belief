"""First-party synthetic API binding and operand counterexamples."""

import ast

import pytest

from belief.python_api_models import PythonApiBindings


def _selected(source, lookup=lambda name: False):
    tree = ast.parse(source)
    bindings = PythonApiBindings(tree)
    call = max((node for node in ast.walk(tree) if isinstance(node, ast.Call)),
               key=lambda node: (node.lineno, -node.col_offset))
    return bindings.select_paths(call, lookup)


@pytest.mark.parametrize("prefix, call, canonical, role", [
    ("import shutil as files", "files.copyfile('/trusted', dst=user)", "shutil.copyfile", "destination"),
    ("from shutil import move as relocate", "relocate(src=user, dst='/trusted')", "shutil.move", "source"),
    ("from io import open as reader", "reader(file=user)", "io.open", "path"),
    ("import os as fs", "fs.makedirs(name=user)", "os.makedirs", "path"),
    ("", "codecs.open(filename=user)", "codecs.open", "path"),
    ("", "tokenize.open(filename=user)", "tokenize.open", "path"),
])
def test_imported_api_arguments_select_only_the_actual_paths(prefix, call, canonical, role):
    selected = _selected(f"{prefix}\ndef f(user):\n    {call}\n")
    operand = next(item for item in selected if isinstance(item.expression, ast.Name))
    assert operand.role == role
    assert operand.model.name == canonical
    assert operand.metadata()["origin"] == "manual"


@pytest.mark.parametrize("source", [
    "def f(open, user):\n    open(user)",
    "def open(user): pass\ndef f(user):\n    open(user)",
    "from somewhere import open\ndef f(user):\n    open(user)",
    "import io as files\ndef f(files, user):\n    files.open(user)",
    "import io\nio.open = replacement\ndef f(user):\n    io.open(user)",
    "if flag:\n    from io import open as reader\ndef f(user):\n    reader(user)",
    "from io import *\ndef f(user):\n    open(user)",
    "def f(user):\n    client.open(user)",
    "def f(user):\n    PurePath(user).read_text()",
    "from pathlib import PurePath as Path\ndef f(user):\n    Path(user).read_text()",
    "def f(user):\n    open(*user)",
    "def f(user):\n    open(**user)",
    "def f(user):\n    open(3)",
])
def test_ambiguous_or_nonfilesystem_bindings_do_not_manufacture_sinks(source):
    assert _selected(source) == ()


@pytest.mark.parametrize("mode, operation", [
    ("'r'", "read"), ("'rb'", "read"), ("'r+'", "write"),
    ("'w'", "write"), ("user", "unknown"), ("'banana'", "unknown"),
    ("'rw'", "unknown"), ("'rr'", "unknown"), ("''", "unknown"),
])
def test_dynamic_or_invalid_modes_are_not_assumed_read_only(mode, operation):
    assert _selected(f"open(user, mode={mode})")[0].operation == operation


def test_model_preserves_both_copy_operands_but_not_options():
    selected = _selected("shutil.copyfile(src=source, dst=destination, follow_symlinks=option)")
    assert [(item.role, item.expression.id, item.operation) for item in selected] == [
        ("source", "source", "read"), ("destination", "destination", "write")]


def test_path_receiver_is_selected_instead_of_write_content():
    selected = _selected("path.write_text(user)", lambda name: name == "path")
    assert len(selected) == 1
    assert selected[0].expression.id == "path"
    assert selected[0].operation == "write"


def test_truncated_index_refuses_conventional_name_fallback():
    tree = ast.parse("open(user)")
    bindings = PythonApiBindings(tree, max_nodes=2)
    assert not bindings.complete
    assert bindings.nodes_visited == 2
    assert bindings.select_paths(tree.body[0].value, lambda name: False) == ()


def test_unimported_snippet_assumption_is_explicit():
    assert _selected("open(user)")[0].resolution == "conventional_name"
    assert _selected("from builtins import open\nopen(user)")[0].resolution == "import"


@pytest.mark.parametrize('flags, expected', [
    ('os.O_RDONLY', 'read'), ('os.O_WRONLY | os.O_CREAT', 'write'),
    ('os.O_RDWR', 'write'), ('os.O_RDONLY | os.O_TRUNC', 'write'),
    ('flags', 'unknown'), ('0', 'unknown'), ('os.O_RDONLY | flags', 'unknown'),
])
def test_os_open_flags_are_separate_from_the_path_operand(flags, expected):
    selected, = _selected(f'os.open(path, {flags}, dir_fd=directory)')
    assert selected.expression.id == 'path'
    assert selected.operation == expected
    assert selected.metadata()['uncredited_options'] == ['dir_fd']


def test_duplicate_path_arguments_reject_the_entire_call():
    tree = ast.parse('shutil.copy(source, destination, src=another)')
    bindings = PythonApiBindings(tree)
    assert bindings.select_paths(tree.body[0].value, lambda name: False) == ()
    assert next(iter(bindings.rejections.values()))['detail'] == 'duplicate_path_argument'


def test_match_capture_shadows_a_known_callable():
    source = '''
def f(value, user):
    match value:
        case {'reader': open}:
            open(user)
'''
    assert _selected(source) == ()
