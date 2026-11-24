"""First-party synthetic path guards; no external project is scanned here."""

from __future__ import annotations

from textwrap import dedent, indent

import pytest

from belief.bridges.path_traversal_bridge import scan_source
from belief.dataflow import analyze_source_dataflow


def _source(body: str) -> str:
    return (
        "import os\nfrom pathlib import Path\n"
        "BASE = Path('/srv/data').resolve()\n"
        "OTHER = Path('/srv/other').resolve()\n"
        "def handler(name, request):\n" + indent(dedent(body).strip() + "\n", "    ")
    )


_CANDIDATE = "candidate = (BASE / name).resolve()\n"
_CHECK = "os.path.commonpath([str(BASE), str(candidate)])"


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (
            "candidate = os.path.join(BASE, name)\nif os.path.commonpath([BASE, candidate]) != BASE:\n    raise ValueError()\nopen(candidate)",
            "not_normalized",
        ),
        (
            "root = request.args['root']\ncandidate = (Path(root) / name).resolve()\nif not candidate.is_relative_to(root):\n    raise ValueError()\nopen(candidate)",
            "root_tainted",
        ),
        (
            "root = BASE\ncandidate = (root / name).resolve()\nroot = OTHER\nif not candidate.is_relative_to(root):\n    raise ValueError()\nopen(candidate)",
            "root_reassigned",
        ),
        (
            _CANDIDATE
            + "other = (BASE / name).resolve()\nif not other.is_relative_to(BASE):\n    raise ValueError()\nopen(candidate)",
            "other_value",
        ),
        (
            _CANDIDATE
            + "if strict:\n    if not candidate.is_relative_to(BASE):\n        raise ValueError()\nopen(candidate)",
            "not_dominating",
        ),
        (
            _CANDIDATE
            + "open(candidate)\nif not candidate.is_relative_to(BASE):\n    raise ValueError()",
            "post_sink",
        ),
        (
            _CANDIDATE
            + "if not candidate.is_relative_to(BASE) and strict:\n    raise ValueError()\nopen(candidate)",
            "bool_composition",
        ),
        (
            "candidate = os.path.abspath(os.path.join(BASE, name))\nif os.path.commonpath([BASE, candidate]) != BASE:\n    raise ValueError()\nopen(candidate)",
            "lexical_only",
        ),
    ],
)
def test_guard_refusal_has_a_value_and_sink_bound_explanation(body, expected):
    from belief.audit_case import audit_case_from_dataflow_path

    path = analyze_source_dataflow(_source(body), "synthetic_paths.py").paths[0]
    rejections = path.guard_rejections
    assert expected in {item["reason"] for item in rejections}
    assert all(item["sink_line"] == path.sink_line for item in rejections)
    assert all(item["guard"] and item["line"] for item in rejections)
    assert path.to_dict()["guard_rejections"] == list(rejections)
    case = audit_case_from_dataflow_path(path)
    assert case.structured_dataflow["guard_rejections"] == list(rejections)


def test_a_later_guard_in_a_sibling_branch_is_not_mislabeled_post_sink():
    source = _source(
        _CANDIDATE
        + "if strict:\n    open(candidate)\nelse:\n    if not candidate.is_relative_to(BASE):\n        raise ValueError()"
    )
    path = analyze_source_dataflow(source, "synthetic_paths.py").paths[0]
    assert not any(item["reason"] == "post_sink" for item in path.guard_rejections)


@pytest.mark.parametrize("root", ["request.root", "unknown_root()", "request.env['file']"])
def test_unmodeled_root_does_not_become_trusted_by_absence_of_taint(root):
    source = _source(
        f"root = {root}\ncandidate = os.path.realpath(os.path.join(root, name))\nif os.path.commonpath([root, candidate]) != root:\n    raise ValueError()\nopen(candidate)"
    )
    path = analyze_source_dataflow(source, "synthetic_paths.py").paths[0]
    assert not path.guarantees
    assert scan_source(source, "synthetic_paths.py")


def test_direct_attribute_root_is_not_more_trusted_than_its_alias():
    source = _source(
        "candidate = (Path(request.root) / name).resolve()\nif not candidate.is_relative_to(request.root):\n    raise ValueError()\nopen(candidate)"
    )
    path = analyze_source_dataflow(source, "synthetic_paths.py").paths[0]
    assert not path.guarantees
    assert scan_source(source, "synthetic_paths.py")


def test_different_fields_of_a_parameter_credit_the_root_under_a_visible_assumption():
    # Decision P3: a root read from a distinct attribute of the value's source
    # object is credited, but only under a stated, unverified assumption.
    source = "import os\ndef include(ctx):\n    root = os.path.dirname(os.path.realpath(ctx.env['file']))\n    rel = ctx.attrs['path']\n    dest = os.path.realpath(os.path.join(root, rel))\n    if os.path.isabs(rel) or os.path.commonpath([root, dest]) != root:\n        return\n    open(dest)\n"
    path = analyze_source_dataflow(source, "synthetic_paths.py").paths[0]
    assert path.guarantees
    assert path.sanitized is True
    assert tuple(path.assumptions) == ("root.attribute_not_controlled_by_value_input",)
    [record] = path.guard_assumptions
    assert record["schema"] == "guard_assumption.v1"
    assert record["reason"] == "root_same_object"
    assert record["root_value_relation"] == "distinct_attribute"
    assert record["root_trust"]["value"] == "parameter_unknown"
    assert record["root_access"] == ["ctx.env['file']"]
    assert record["value_access"] == ["ctx.attrs['path']"]
    assert record["sink_line"] == path.sink_line
    assert not any(item["reason"] == "root_parameter_unknown" for item in path.guard_rejections)
    payload = path.to_dict()
    assert payload["assumptions"] == ["root.attribute_not_controlled_by_value_input"]
    assert payload["guard_assumptions"] == [record]


def test_root_from_the_same_attribute_as_the_value_is_tainted():
    # Decision P3, negative side (fixture F6.7): root and value both come from
    # ctx.env['file'], so the root is controlled by the same input.
    source = "import os\ndef include(ctx):\n    requested = ctx.env['file']\n    root = os.path.dirname(os.path.realpath(requested))\n    dest = os.path.realpath(os.path.join(root, requested))\n    if os.path.isabs(requested) or os.path.commonpath([root, dest]) != root:\n        return\n    open(dest)\n"
    path = analyze_source_dataflow(source, "synthetic_paths.py").paths[0]
    assert not path.counted_guarantees
    assert path.sanitized is False
    assert path.guard_assumptions == ()
    reasons = {item["reason"] for item in path.guard_rejections}
    assert "root_tainted" in reasons
    assert "root_same_object" not in reasons


@pytest.mark.parametrize(
    "prelude",
    [
        # The root's source attribute is rebound by a loop target.
        "for ctx in contexts:\n    pass\n",
        # The object is mutated in place through an alias before the read.
        "alias = ctx\nalias.env = ctx.attrs\n",
    ],
)
def test_unstable_source_object_never_earns_the_distinct_attribute_credit(prelude):
    body = (
        prelude
        + "root = os.path.dirname(os.path.realpath(ctx.env['file']))\n"
        "rel = ctx.attrs['path']\n"
        "dest = os.path.realpath(os.path.join(root, rel))\n"
        "if os.path.isabs(rel) or os.path.commonpath([root, dest]) != root:\n"
        "    return\n"
        "open(dest)\n"
    )
    source = "import os\ndef include(ctx, contexts):\n" + indent(body, "    ")
    path = analyze_source_dataflow(source, "synthetic_paths.py").paths[0]
    assert not path.counted_guarantees
    assert path.guard_assumptions == ()


def test_shadowed_os_namespace_cannot_assert_realpath_resolution():
    source = _source(
        "os = request.filesystem\n"
        + _CANDIDATE
        + f"if {_CHECK} != str(BASE):\n    raise ValueError()\nopen(candidate)"
    )
    assert not analyze_source_dataflow(source, "synthetic_paths.py").paths[0].guarantees
    assert scan_source(source, "synthetic_paths.py")


@pytest.mark.parametrize(
    "guard",
    [
        f"if os.path.isabs(name) or {_CHECK} != str(BASE):\n    return\nopen(candidate)",
        f"if not os.path.isabs(name) and {_CHECK} == str(BASE):\n    open(candidate)",
        f"if not (os.path.isabs(name) or {_CHECK} != str(BASE)):\n    open(candidate)",
        f"if {_CHECK} != str(BASE) or len(name) > 500:\n    return\nopen(candidate)",
    ],
)
def test_pure_compound_guard_can_prove_the_safe_branch(guard):
    source = _source(_CANDIDATE + guard)
    path = analyze_source_dataflow(source, "synthetic_paths.py").paths[0]
    assert path.guarantees
    assert scan_source(source, "synthetic_paths.py") == []


@pytest.mark.parametrize(
    "guard",
    [
        f"if rebase() or {_CHECK} != str(BASE):\n    return\nopen(candidate)",
        f"if (root := BASE) or {_CHECK} != str(BASE):\n    return\nopen(candidate)",
        f"if {_CHECK} == str(BASE) or strict:\n    open(candidate)",
        f"if {_CHECK} != str(BASE) and strict:\n    return\nopen(candidate)",
    ],
)
def test_compound_guard_with_side_effect_or_wrong_polarity_stays_unproven(guard):
    source = _source(_CANDIDATE + guard)
    assert not analyze_source_dataflow(source, "synthetic_paths.py").paths[0].guarantees
    assert scan_source(source, "synthetic_paths.py")


def test_exhausted_module_index_stays_unknown_without_losing_function_analysis():
    prefix = "import os\nfrom pathlib import Path\nBASE = Path('/srv/data').resolve()\n"
    prefix += "\n".join(f"SETTING_{index} = {index}" for index in range(1100)) + "\n"
    source = (
        prefix
        + "def handler(name):\n    candidate = (BASE / name).resolve()\n    if not candidate.is_relative_to(BASE):\n        return\n    open(candidate)\n"
    )
    summary = analyze_source_dataflow(source, "synthetic_paths.py", max_nodes=200)
    assert len(summary.paths) == 1
    assert not summary.paths[0].guarantees
    assert summary.analysis_statistics["path_bindings_complete"] is False
    assert summary.analysis_statistics["path_binding_nodes_visited"] <= 4096
    assert any(
        item.get("analysis_gap", {}).get("stage") == "path_root_index"
        for item in summary.diagnostics
    )
    assert not any(
        item.get("reason") == "analysis_truncated_max_nodes" for item in summary.diagnostics
    )
    assert scan_source(source, "synthetic_paths.py")


def test_conditional_metadata_does_not_promote_score_or_status():
    from dataclasses import replace
    from belief.audit_case import audit_case_from_dataflow_path
    from belief.reportability.scoring import assess_audit_case_reportability

    source = _source(
        "root = unknown_root()\ncandidate = os.path.realpath(os.path.join(root, name))\nif os.path.commonpath([root, candidate]) != root:\n    return\nopen(candidate)"
    )
    path = analyze_source_dataflow(source, "synthetic_paths.py").paths[0]
    case = audit_case_from_dataflow_path(path)
    baseline = replace(
        case,
        metadata={},
        structured_dataflow={
            key: value
            for key, value in case.structured_dataflow.items()
            if key != "guard_rejections"
        },
    )
    assert case.status == baseline.status == "needs_review"
    assert (
        assess_audit_case_reportability(case).to_dict()
        == assess_audit_case_reportability(baseline).to_dict()
    )


@pytest.mark.parametrize(
    "guard",
    [
        f"if {_CHECK} != str(BASE):\n    raise ValueError()\nopen(candidate)",
        f"if {_CHECK} == str(BASE):\n    open(candidate)",
        f"if {_CHECK} != str(BASE):\n    raise ValueError()\nelse:\n    open(candidate)",
        "if os.path.commonpath([str(candidate), str(BASE)]) != str(BASE):\n    return\nopen(candidate)",
        "if not candidate.is_relative_to(BASE):\n    raise ValueError()\nopen(candidate)",
        "if candidate.is_relative_to(BASE):\n    open(candidate)",
        "if not candidate.is_relative_to(BASE):\n    return\nelse:\n    open(candidate)",
        "if candidate.is_relative_to(BASE):\n    pass\nelse:\n    raise ValueError()\nopen(candidate)",
        "if not str(candidate).startswith(str(BASE) + os.sep):\n    raise ValueError()\nopen(candidate)",
        "if str(candidate).startswith(str(BASE) + os.sep):\n    open(candidate)",
        "if not str(candidate).startswith(str(BASE) + os.sep):\n    return\nelse:\n    open(candidate)",
        "if str(candidate).startswith(str(BASE) + os.sep):\n    pass\nelse:\n    raise ValueError()\nopen(candidate)",
    ],
)
def test_resolved_same_value_same_root_guards_apply_on_the_safe_branch(guard):
    source = _source(_CANDIDATE + guard)
    paths = analyze_source_dataflow(source, "synthetic_paths.py").paths
    assert len(paths) == 1
    assert [g.expression for g in paths[0].guarantees] == ["path.is_within_store == true"]
    assert paths[0].guarantees[0].metadata["containment_mode"] == "resolved"
    assert scan_source(source, "synthetic_paths.py") == []


@pytest.mark.parametrize(
    "body",
    [
        f"candidate = os.path.join(BASE, name)\nif {_CHECK} != str(BASE):\n    raise ValueError()\nopen(candidate)",
        "candidate = BASE / name\nif not candidate.is_relative_to(BASE):\n    raise ValueError()\nopen(candidate)",
        _CANDIDATE
        + "other = (BASE / request.args['other']).resolve()\nif not other.is_relative_to(BASE):\n    raise ValueError()\nopen(candidate)",
        "root = request.args['root']\ncandidate = (Path(root) / name).resolve()\nif not candidate.is_relative_to(root):\n    raise ValueError()\nopen(candidate)",
        _CANDIDATE + f"open(candidate)\nif {_CHECK} != str(BASE):\n    raise ValueError()",
        _CANDIDATE
        + "if not candidate.is_relative_to(BASE):\n    raise ValueError()\ncandidate = candidate / request.args['suffix']\nopen(candidate)",
        _CANDIDATE
        + "if strict:\n    if not candidate.is_relative_to(BASE):\n        raise ValueError()\nopen(candidate)",
        _CANDIDATE + f"if {_CHECK} != str(BASE):\n    open(candidate)",
        _CANDIDATE + f"if {_CHECK} != str(BASE):\n    log.warning('escape')\nopen(candidate)",
        "candidate = os.path.join(BASE, name)\nos.path.realpath(candidate)\nopen(candidate)",
        _CANDIDATE + "candidate.is_relative_to(BASE)\nopen(candidate)",
        _CANDIDATE
        + "if not str(candidate).startswith(str(BASE)):\n    raise ValueError()\nopen(candidate)",
        "candidate = os.path.join(BASE, name)\nif not str(candidate).startswith(str(BASE) + os.sep):\n    raise ValueError()\nopen(candidate)",
        _CANDIDATE
        + f"if {_CHECK} != str(BASE) and strict:\n    raise ValueError()\nopen(candidate)",
        "candidate = (OTHER / name).resolve()\nif not candidate.is_relative_to(BASE):\n    raise ValueError()\nopen(candidate)",
        "root = BASE\ncandidate = (root / name).resolve()\nroot = request.args['root']\nif not candidate.is_relative_to(root):\n    raise ValueError()\nopen(candidate)",
        _CANDIDATE
        + "if not candidate.is_relative_to(BASE):\n    if strict:\n        raise ValueError()\nopen(candidate)",
        _CANDIDATE
        + "try:\n    if not candidate.is_relative_to(BASE):\n        raise ValueError()\nexcept ValueError:\n    pass\nopen(candidate)",
        _CANDIDATE
        + "for item in items:\n    if not candidate.is_relative_to(BASE):\n        raise ValueError()\nopen(candidate)",
        _CANDIDATE
        + "if not candidate.is_relative_to(BASE):\n    raise ValueError()\ncandidate = candidate / '..' / '..' / 'outside'\nopen(candidate)",
        _CANDIDATE
        + "if not candidate.is_relative_to(BASE):\n    raise ValueError()\ncandidate /= request.args['suffix']\nopen(candidate)",
        "root = request.args['root']\ncandidate = os.path.realpath(os.path.join(root, name))\nif os.path.commonpath([root, candidate]) != root:\n    raise ValueError()\nopen(candidate)",
    ],
)
def test_ineffective_or_misbound_guards_do_not_protect_the_sink(body):
    source = _source(body)
    paths = analyze_source_dataflow(source, "synthetic_paths.py").paths
    assert len(paths) == 1
    assert not paths[0].guarantees
    assert paths[0].missing_sanitizers
    assert scan_source(source, "synthetic_paths.py")


def test_lexical_containment_keeps_symlink_risk_explicit():
    source = _source(
        "candidate = os.path.normpath(os.path.join(BASE, name))\n"
        f"if {_CHECK} != str(BASE):\n    raise ValueError()\nopen(candidate)"
    )
    path = analyze_source_dataflow(source, "synthetic_paths.py").paths[0]
    assert path.guarantees[0].metadata["containment_mode"] == "lexical"
    assert path.guarantees[0].metadata["residual_risks"] == ["path.symlink_resolution_not_proven"]
    assert path.missing_sanitizers
    from belief.audit_case import audit_case_from_dataflow_path
    from belief.reportability.scoring import assess_audit_case_reportability

    case = audit_case_from_dataflow_path(path)
    assert case.status != "protected"
    assert assess_audit_case_reportability(case).verdict != "protected_by_guard"
    # The native detector requires resolution before suppressing its warning.
    assert scan_source(source, "synthetic_paths.py")


def test_alias_retains_the_checked_value_but_path_extension_does_not():
    prefix = (
        _CANDIDATE
        + "if not candidate.is_relative_to(BASE):\n    raise ValueError()\nalias = candidate\n"
    )
    good = _source(prefix + "open(alias)")
    assert analyze_source_dataflow(good, "synthetic_paths.py").paths[0].guarantees
    assert scan_source(good, "synthetic_paths.py") == []
    bad = _source(prefix + "alias /= request.args['suffix']\nopen(alias)")
    assert not analyze_source_dataflow(bad, "synthetic_paths.py").paths[0].guarantees
    assert scan_source(bad, "synthetic_paths.py")


@pytest.mark.parametrize(
    ("call", "operation"),
    [
        ("open(candidate)", "read"),
        ("open(candidate, 'rb')", "read"),
        ("open(candidate, mode='w')", "write"),
        ("open(candidate, 'r+')", "write"),
        ("open(candidate, mode=mode)", "unknown"),
        ("os.remove(candidate)", "delete"),
    ],
)
def test_path_operation_does_not_guess_an_unknown_mode(call, operation):
    path = analyze_source_dataflow(_source(_CANDIDATE + call), "synthetic_paths.py").paths[0]
    assert path.sink.metadata["path_operation"] == operation
    if operation == "read":
        assert path.missing_sanitizers == ("path.is_within_store",)
