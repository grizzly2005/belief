"""Engine alignment with guard-policy decisions P1-P4 (2026-11-14).

P1: lexical containment stays actionable (``lexical_only``).
P2: a configuration root is credited under a visible assumption.
P3: covered in ``test_path_guards.py`` (distinct attribute / same attribute).
P4: a sanitizer of another danger class has no effect (``wrong_danger_class``).
Reading A: a credited-under-assumption case keeps ``protected_by_guard`` but
carries the assumption, a low confidence and the missing verification.
"""

from __future__ import annotations

import pytest

from belief.audit_case import audit_case_from_dataflow_path
from belief.dataflow import (
    SYMLINK_RESOLUTION_MISSING,
    analyze_source_dataflow,
    sanitizer_applies_to_sink,
)
from belief.reportability.scoring import assess_audit_case_reportability

_HEADER = (
    "import os\nimport html\n"
    "from flask import Flask, request\n"
    "app = Flask(__name__)\n"
    'BASE = "/srv/files"\n'
)


def _route(body: str, *, prelude: str = "") -> str:
    lines = "".join(f"    {line}\n" for line in body.strip("\n").splitlines())
    return _HEADER + prelude + '@app.route("/f")\ndef f():\n' + lines


def _only_path(source: str):
    paths = analyze_source_dataflow(source, "app.py").paths
    assert len(paths) == 1, paths
    return paths[0]


# --- P1 -------------------------------------------------------------------

_LEXICAL = """
name = request.args.get("name")
dest = os.path.abspath(os.path.join(BASE, name))
if not dest.startswith(BASE + os.sep):
    return "forbidden", 403
open(dest, "rb")
"""


def test_p1_lexical_containment_is_traced_but_not_counted():
    path = _only_path(_route(_LEXICAL))

    assert path.guarantees, "the lexical guard must stay visible"
    assert path.counted_guarantees == ()
    assert path.sanitized is False
    assert [item["reason"] for item in path.uncounted_guards] == ["lexical_only"]
    assert SYMLINK_RESOLUTION_MISSING in path.missing_sanitizers
    assert "lexical_only" in {item["reason"] for item in path.guard_rejections}
    payload = path.to_dict()
    assert payload["guarantees"] == []
    assert [item["reason"] for item in payload["uncounted_guards"]] == ["lexical_only"]


def test_p1_lexical_case_is_never_protected():
    path = _only_path(_route(_LEXICAL))
    case = audit_case_from_dataflow_path(path)

    # A dataflow-only case is at most needs_review; the point is that the
    # lexical guard never turns it into a protected case.
    assert case.status == "needs_review"
    assert SYMLINK_RESOLUTION_MISSING in case.missing_guarantees
    assessment = assess_audit_case_reportability(case)
    assert assessment.verdict != "protected_by_guard"
    assert assessment.assumptions == []


def test_p1_startswith_without_separator_has_its_own_reason():
    body = _LEXICAL.replace("BASE + os.sep", "BASE")
    path = _only_path(_route(body))

    assert path.sanitized is False
    assert "prefix_without_separator" in {item["reason"] for item in path.guard_rejections}


@pytest.mark.parametrize("prefix", ['"/srv/files/"', '"files"', '".."'])
def test_p1_literal_prefix_with_separator_or_relative_is_not_undelimited(prefix):
    # Only an absolute literal without a trailing separator, or a name, is an
    # undelimited root prefix; other literals keep their previous reasons.
    body = _LEXICAL.replace("BASE + os.sep", prefix)
    path = _only_path(_route(body))

    assert "prefix_without_separator" not in {
        item["reason"] for item in path.guard_rejections
    }


# --- P2 -------------------------------------------------------------------

_CONFIG_ROOT = """
name = request.args.get("name")
dest = os.path.realpath(os.path.join(STORE, name))
if os.path.commonpath([STORE, dest]) != STORE:
    return "forbidden", 403
open(dest, "rb")
"""


def test_p2_configuration_root_is_credited_with_a_visible_assumption():
    path = _only_path(_route(_CONFIG_ROOT, prelude='STORE = os.environ["STORE"]\n'))

    assert path.sanitized is True
    assert tuple(path.assumptions) == ("root.configuration_trusted",)
    [record] = path.guard_assumptions
    assert record["reason"] == "root_configuration_assumption"
    assert record["assumption"] == "root.configuration_trusted"
    assert record["sink_line"] == path.sink_line


def test_p2_request_root_is_not_a_configuration_root():
    body = _CONFIG_ROOT.replace(
        'name = request.args.get("name")',
        'name = request.args.get("name")\nroot = request.args.get("root")',
    ).replace("STORE", "root")
    path = _only_path(_route(body))

    assert path.sanitized is False
    assert path.guard_assumptions == ()
    assert "root_tainted" in {item["reason"] for item in path.guard_rejections}


# --- Reading A --------------------------------------------------------------


def test_reading_a_keeps_the_verdict_but_surfaces_the_assumption():
    path = _only_path(_route(_CONFIG_ROOT, prelude='STORE = os.environ["STORE"]\n'))
    case = audit_case_from_dataflow_path(path)

    assert case.status == "protected"
    assert case.metadata["assumptions"] == ["root.configuration_trusted"]
    assert case.metadata["guard_assumptions"][0]["reason"] == "root_configuration_assumption"

    assessment = assess_audit_case_reportability(case)
    assert assessment.verdict == "protected_by_guard"
    assert assessment.confidence == "low"
    assert assessment.assumptions == ["root.configuration_trusted"]
    assert "guard credited under unverified assumption" in assessment.negative_factors
    assert (
        "verification of assumption: root.configuration_trusted"
        in assessment.missing_evidence
    )
    assert assessment.to_dict()["assumptions"] == ["root.configuration_trusted"]


def test_reading_a_leaves_unconditional_credits_untouched():
    body = _CONFIG_ROOT.replace("STORE", "BASE")
    path = _only_path(_route(body))
    case = audit_case_from_dataflow_path(path)

    assert path.sanitized is True
    assert path.guard_assumptions == ()
    assert "assumptions" not in case.metadata
    assessment = assess_audit_case_reportability(case)
    assert assessment.verdict == "protected_by_guard"
    assert assessment.assumptions == []
    assert "assumptions" not in assessment.to_dict()
    assert not any(item.startswith("verification of assumption") for item in assessment.missing_evidence)


# --- P4 -------------------------------------------------------------------


def test_p4_html_escape_does_not_sanitize_a_path_sink():
    body = """
name = html.escape(request.args.get("name"))
dest = os.path.join(BASE, name)
open(dest, "rb")
"""
    path = _only_path(_route(body))

    assert path.sanitizers, "the sanitizer must stay visible"
    assert path.counted_sanitizers == ()
    assert path.sanitized is False
    [uncounted] = path.uncounted_guards
    assert uncounted["reason"] == "wrong_danger_class"
    assert uncounted["danger_class"] == "xss"
    assert uncounted["sink_category"] == "path"
    assert "wrong_danger_class" in {item["reason"] for item in path.guard_rejections}
    case = audit_case_from_dataflow_path(path)
    assert case.status == "needs_review"
    assert case.sanitizers == ()


def test_p4_basename_still_sanitizes_a_path_sink():
    body = """
name = os.path.basename(request.args.get("name"))
dest = os.path.join(BASE, name)
open(dest, "rb")
"""
    path = _only_path(_route(body))

    assert path.counted_sanitizers
    assert path.sanitized is True
    assert path.uncounted_guards == ()


@pytest.mark.parametrize(
    ("call_name", "sink_category", "expected"),
    [
        ("html.escape", "template", True),
        ("html.escape", "path", False),
        ("os.path.basename", "path", True),
        ("os.path.basename", "query", False),
        # Validator classes of the taxonomy fail closed on every sink.
        ("Depends", "path", False),
        ("pydantic.BaseModel", "query", False),
        # A name outside the taxonomy keeps the historical behaviour.
        ("project_specific_clean", "path", True),
    ],
)
def test_p4_danger_class_table(call_name, sink_category, expected):
    from belief.dataflow import DataFlowNode

    node = DataFlowNode(
        node_id="n1",
        kind="sanitizer",
        expression=f"{call_name}(value)",
        line=1,
        metadata={"call_name": call_name},
    )
    assert sanitizer_applies_to_sink(node, sink_category) is expected


@pytest.mark.parametrize("order", ["escape_first", "basename_first"])
def test_p4_branch_merge_keeps_only_sanitizers_shared_by_every_branch(order):
    escape = 'name = html.escape(request.args.get("name"))'
    basename = 'name = os.path.basename(request.args.get("name"))'
    first, second = (escape, basename) if order == "escape_first" else (basename, escape)
    body = f"""
if request.args.get("mode"):
    {first}
else:
    {second}
dest = os.path.join(BASE, name)
open(dest, "rb")
"""
    paths = analyze_source_dataflow(_route(body), "app.py").paths

    assert paths
    # One branch carries only an xss sanitizer: the merged flow is not
    # sanitized for the path sink, whichever branch is written first.
    assert all(path.sanitized is False for path in paths)
