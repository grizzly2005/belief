"""Composite origins must never borrow one constituent's protection."""

from belief.audit_case import audit_case_from_dataflow_path
from belief.dataflow import analyze_source_dataflow
import pytest


def test_composed_sources_remain_visible_without_borrowing_a_sanitizer():
    code = """def handler(request):
    first = secure_filename(request.args['first'])
    second = request.args['second']
    open(first + second)
"""
    path, = analyze_source_dataflow(code, "synthetic.py").paths
    assert {node.expression for node in path.source_origins} == {"request.args['first']", "request.args['second']"}
    assert not path.sanitizers and not path.guarantees
    assert path.to_dict()["source_ambiguous"] is True
    case = audit_case_from_dataflow_path(path)
    assert case.structured_dataflow["source_ambiguous"] is True
    assert case.status != "protected"


@pytest.mark.parametrize("statement", ["first += request.args['second']",
                                       "first = first + request.args['second']"])
def test_augmented_assignment_preserves_both_origins_without_borrowed_protection(statement):
    code = "def handler(request):\n    first = secure_filename(request.args['first'])\n    " + statement + "\n    open(first)\n"
    path, = analyze_source_dataflow(code, "synthetic.py").paths
    assert {node.expression for node in path.source_origins} == {"request.args['first']", "request.args['second']"}
    assert path.source_ambiguous
    assert not path.sanitizers and not path.guarantees


@pytest.mark.parametrize("code", [
    "parts = [request.args['a']]\n    parts.append(request.args['b'])\n    open(''.join(parts))",
    "d = {}\n    d['a'] = request.args['a']\n    d['b'] = request.args['b']\n    open(d['a'])",
    "o.x = request.args['a']\n    o.x += request.args['b']\n    open(o.x)",
])
def test_unmodeled_mutations_are_explicitly_ambiguous(code):
    paths = analyze_source_dataflow("def handler(request, o):\n    " + code + "\n", "synthetic.py").paths
    assert paths and all(path.source_ambiguous for path in paths)
    assert all(not path.sanitizers and not path.guarantees for path in paths)


def test_branch_sources_remain_visible_and_do_not_inherit_a_sibling_guard():
    code = """def handler(request, condition):
    if condition:
        value = secure_filename(request.args['first'])
    else:
        value = request.args['second']
    open(value)
"""
    path, = analyze_source_dataflow(code, "synthetic.py").paths
    assert {node.expression for node in path.source_origins} == {"request.args['first']", "request.args['second']"}
    assert not path.sanitizers and not path.guarantees


def test_instance_receiver_is_not_itself_external_input():
    code = """class Reader:
    def read(self):
        return open(self.configured_file)
    @staticmethod
    def other(self):
        return open(self)
"""
    paths = analyze_source_dataflow(code, "synthetic.py").paths
    assert len(paths) == 1
    assert paths[0].function_name == "Reader.other"


def test_calls_on_same_line_and_files_differing_by_case_keep_distinct_cases():
    cases = []
    for path in ("App/views.py", "app/views.py"):
        summary = analyze_source_dataflow("def handler(path):\n    open(path); open(path)\n", path)
        assert len(summary.paths) == 2
        cases.extend(audit_case_from_dataflow_path(item) for item in summary.paths)
    assert len({case.case_id for case in cases}) == 4
