"""Branch termination (D2) and unrecognized-guard traces; synthetic sources only.

Positive cases must be credited by both path producers, negative cases by
neither: a terminator that only one producer understands recreates the
contradictory verdicts this change is meant to remove.
"""

from __future__ import annotations

import ast
from textwrap import dedent, indent

import pytest

from belief.bridges.path_traversal_bridge import scan_source
from belief.dataflow import analyze_source_dataflow
from belief.path_guards import NoReturnIndex, suite_effect, suite_terminates

_FILE = "synthetic_termination.py"
_HEAD = "import os\nfrom pathlib import Path\nBASE = Path('/srv/data').resolve()\n"
_GUARDED = "candidate = (BASE / name).resolve()\nif not candidate.is_relative_to(BASE):\n"


def _effect(prelude: str, suite: str) -> str:
    return suite_effect(ast.parse(suite).body, NoReturnIndex(ast.parse(prelude)))


@pytest.mark.parametrize(
    ("prelude", "suite", "expected"),
    [
        ("from flask import abort\n", "abort(403)", "function"),
        ("from werkzeug.exceptions import abort as deny\n", "deny(403)", "function"),
        ("import werkzeug.exceptions as we\n", "we.abort(404)", "function"),
        ("import werkzeug.exceptions\n", "werkzeug.exceptions.abort(404)", "function"),
        ("import sys\n", "sys.exit(1)", "function"),
        ("import os\n", "os._exit(1)", "function"),
        ("", "exit(1)", "function"),
        ("def deny():\n    raise ValueError()\n", "deny()", "function"),
        (
            "from flask import abort\ndef deny():\n    abort(403)\ndef refuse():\n    deny()\n",
            "refuse()",
            "function",
        ),
        ("", "continue", "loop"),
        ("", "break", "loop"),
        ("", "if strict:\n    continue\nelse:\n    return None", "loop"),
        ("", "if strict:\n    raise ValueError()\nelse:\n    return None", "function"),
        # Absence of an import is not evidence that a name is the stdlib one.
        ("", "sys.exit(1)", ""),
        ("", "abort(403)", ""),
        # Any second binding of the name, anywhere in the module, removes the credit.
        ("from flask import abort\nabort = lambda code: None\n", "abort(403)", ""),
        ("from flask import abort\ndef view():\n    abort = print\n", "abort(403)", ""),
        ("from flask import abort\ndef view(abort):\n    pass\n", "abort(403)", ""),
        ("def exit(code):\n    pass\n", "exit(1)", ""),
        ("from flask import *\nfrom flask import abort\n", "abort(403)", ""),
        ("from .local import abort\n", "abort(403)", ""),
        ("from flask import abort\n", "self.abort(403)", ""),
        # Helpers that may return, yield, or are wrapped earn nothing.
        ("def deny(flag):\n    if flag:\n        return None\n    raise ValueError()\n", "deny(1)", ""),
        ("def deny():\n    yield 1\n    raise ValueError()\n", "deny()", ""),
        ("async def deny():\n    raise ValueError()\n", "deny()", ""),
        ("import functools\n@functools.cache\ndef deny():\n    raise ValueError()\n", "deny()", ""),
        (
            "def deny():\n    try:\n        raise ValueError()\n    except ValueError:\n        pass\n",
            "deny()",
            "",
        ),
        ("def deny():\n    raise ValueError()\ndef deny():\n    pass\n", "deny()", ""),
        ("", "log.error('bad path')", ""),
    ],
)
def test_suite_effect_credits_only_declared_and_unshadowed_exits(prelude, suite, expected):
    assert _effect(prelude, suite) == expected


def test_suite_terminates_keeps_its_function_level_meaning():
    index = NoReturnIndex(ast.parse("import sys\n"))
    assert suite_terminates(ast.parse("sys.exit(1)").body, index)
    assert not suite_terminates(ast.parse("sys.exit(1)").body)  # no index, no credit
    assert not suite_terminates(ast.parse("continue").body, index)


def test_truncated_noreturn_index_credits_nothing():
    module = ast.parse("from flask import abort\n" + "x = 1\n" * 64)
    index = NoReturnIndex(module, max_nodes=16)
    assert not index.complete
    assert not index.is_noreturn_call(ast.parse("abort(403)").body[0].value)


def _handler(prelude: str, body: str, parameters: str = "name") -> str:
    return (
        _HEAD
        + prelude
        + f"def handler({parameters}):\n"
        + indent(dedent(body).strip() + "\n", "    ")
    )


def _credited(source: str) -> tuple[bool, bool]:
    paths = analyze_source_dataflow(source, _FILE).paths
    assert paths, "the synthetic source must reach the sink"
    return all(path.guarantees for path in paths), scan_source(source, _FILE) == []


@pytest.mark.parametrize(
    ("prelude", "suite"),
    [
        ("from flask import abort\n", "abort(403)"),
        ("import sys\n", "sys.exit(1)"),
        ("def deny():\n    raise PermissionError('outside')\n", "deny()"),
        ("", "raise PermissionError('outside')"),
        ("", "return None"),
    ],
)
def test_both_producers_credit_a_guard_whose_branch_cannot_return(prelude, suite):
    source = _handler(prelude, _GUARDED + f"    {suite}\nopen(candidate)")
    assert _credited(source) == (True, True)


@pytest.mark.parametrize(
    ("prelude", "suite"),
    [
        ("log = print\n", "log('outside root')"),
        ("from flask import abort\nabort = lambda code: None\n", "abort(403)"),
        ("", "abort(403)"),
        ("def deny(flag=False):\n    if flag:\n        return None\n    raise ValueError()\n", "deny()"),
    ],
)
def test_neither_producer_credits_a_branch_that_can_fall_through(prelude, suite):
    source = _handler(prelude, _GUARDED + f"    {suite}\nopen(candidate)")
    assert _credited(source) == (False, False)
    path = analyze_source_dataflow(source, _FILE).paths[0]
    assert "not_dominating" in {item["reason"] for item in path.guard_rejections}


# The source is read inside the loop: a loop target is not a tracked binding in
# the local dataflow today, so iterating over tainted names directly would
# produce no path at all.
_LOOP = "for attempt in range(2):\n    candidate = (BASE / name).resolve()\n    if not candidate.is_relative_to(BASE):\n"


def test_continue_protects_the_rest_of_the_iteration_in_both_producers():
    source = _handler("", _LOOP + "        continue\n    open(candidate)")
    assert _credited(source) == (True, True)


@pytest.mark.parametrize("exit_statement", ["continue", "break"])
def test_a_loop_exit_does_not_protect_a_sink_after_the_loop(exit_statement):
    source = _handler(
        "", "candidate = BASE\n" + _LOOP + f"        {exit_statement}\nopen(candidate)"
    )
    assert _credited(source) == (False, False)


def test_a_reassigned_value_left_by_continue_is_unguarded_after_the_loop():
    # The value is contained before the loop and re-derived inside it: only the
    # iteration that falls through is checked, the one that continues is not.
    source = _handler(
        "",
        _GUARDED + "    raise ValueError()\n" + _LOOP + "        continue\nopen(candidate)",
    )
    assert _credited(source) == (False, False)


def test_a_loop_exit_in_a_nested_function_does_not_leak_into_the_outer_loop():
    source = _handler(
        "",
        "for attempt in range(2):\n"
        "    def inner(items):\n"
        "        for item in items:\n"
        "            if not item:\n"
        "                continue\n"
        "    candidate = (BASE / name).resolve()\n"
        "    if not candidate.is_relative_to(BASE):\n"
        "        log('outside')\n"
        "    open(candidate)",
    )
    assert _credited(source) == (False, False)


def _rejections(body: str, parameters: str = "name") -> list[dict]:
    paths = analyze_source_dataflow(_handler("", body, parameters), _FILE).paths
    assert len(paths) == 1
    assert not paths[0].guarantees  # an unrecognized condition never earns credit
    return [item for item in paths[0].guard_rejections if item["reason"] == "guard_unrecognized"]


def test_unmodeled_rejecting_condition_on_the_sink_value_is_traced():
    # The D2 example was ``startswith(str(BASE))``; decision P1 now models it as
    # an undelimited prefix (next test), so an unmodeled check is used here.
    (item,) = _rejections(
        "candidate = os.path.abspath(os.path.join(BASE, name))\n"
        "if not candidate.endswith('.txt'):\n"
        "    raise ValueError()\n"
        "open(candidate)"
    )
    assert item["check_kind"] == "unrecognized"
    assert item["value"] == "candidate"
    assert item["guard"] == "not candidate.endswith('.txt')"
    assert item["position"] == "precedes_sink"
    assert item["branch_effects"] == {"body": "function", "orelse": ""}
    assert item["schema"] == "guard_rejection.v1" and item["line"] and item["sink_line"]


def test_undelimited_prefix_check_is_modeled_with_its_own_reason():
    # Decision P1: a prefix check without separator is no longer "unrecognized".
    body = (
        "candidate = os.path.abspath(os.path.join(BASE, name))\n"
        "if not candidate.startswith(str(BASE)):\n"
        "    raise ValueError()\n"
        "open(candidate)"
    )
    paths = analyze_source_dataflow(_handler("", body, "name"), _FILE).paths
    assert len(paths) == 1 and not paths[0].sanitized
    assert [item["reason"] for item in paths[0].guard_rejections] == ["prefix_without_separator"]


def test_unmodeled_condition_on_an_ancestor_of_the_sink_value_is_traced():
    (item,) = _rejections(
        "if '..' in name.split('/'):\n"
        "    raise ValueError()\n"
        "candidate = os.path.join(BASE, name)\n"
        "open(candidate)"
    )
    assert item["value"] == "name" and item["position"] == "precedes_sink"


def test_unmodeled_condition_enclosing_the_sink_is_traced():
    (item,) = _rejections(
        "candidate = os.path.join(BASE, name)\nif is_safe(BASE, candidate):\n    open(candidate)"
    )
    assert item["position"] == "encloses_sink"
    assert item["branch_effects"] == {"body": "", "orelse": ""}


@pytest.mark.parametrize(
    "body",
    [
        # Presence and type tests say nothing about where the path points.
        "if not name:\n    return None\ncandidate = os.path.join(BASE, name)\nopen(candidate)",
        "if name is None or name == '':\n    return None\nopen(os.path.join(BASE, name))",
        "if not isinstance(name, str):\n    raise TypeError()\nopen(os.path.join(BASE, name))",
        # A condition that neither encloses the sink nor leaves the suite.
        "candidate = os.path.join(BASE, name)\nif is_safe(candidate):\n    log('fine')\nopen(candidate)",
        # A condition placed after the sink.
        "candidate = os.path.join(BASE, name)\nopen(candidate)\nif is_safe(candidate):\n    return None",
        # A condition in a sibling suite.
        "candidate = os.path.join(BASE, name)\nif strict:\n    if not is_safe(candidate):\n        raise ValueError()\nelse:\n    open(candidate)",
    ],
)
def test_irrelevant_conditions_leave_no_unrecognized_trace(body):
    assert _rejections(body) == []


def test_condition_on_an_unrelated_tracked_value_is_not_attributed_to_the_sink():
    assert (
        _rejections(
            "if not is_allowed(other):\n    raise ValueError()\nopen(os.path.join(BASE, name))",
            "name, other",
        )
        == []
    )


def test_recognized_guard_is_not_also_reported_as_unrecognized():
    path = analyze_source_dataflow(
        _handler("", _GUARDED + "    raise ValueError()\nopen(candidate)"), _FILE
    ).paths[0]
    assert path.guarantees
    assert not any(item["reason"] == "guard_unrecognized" for item in path.guard_rejections)
