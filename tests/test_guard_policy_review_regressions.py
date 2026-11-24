"""Regressions found by the adversarial review of the P1-P4 alignment.

Decisions P2/P3 credit roots that the engine used to refuse outright, which
made several older imprecisions matter: they could hand a guard credit to a
root the attacker influences. Each test pins one such input. A credit is only
allowed when nothing about the root is uncertain except the stated assumption.
"""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

import pytest

from belief.audit_case import AuditCase, audit_case_from_dataflow_path
from belief.audit_dedup import cluster_audit_cases
from belief.audit_reconcile import reconcile_audit_cases
from belief.dataflow import analyze_source_dataflow

_FLASK = "import os, html\nfrom flask import Flask, request\napp = Flask(__name__)\n"
_GUARDED_SINK = (
    "    dest = os.path.realpath(os.path.join(root, name))\n"
    "    if os.path.commonpath([root, dest]) != root:\n"
    '        return "forbidden", 403\n'
    '    open(dest, "rb")\n'
)


def _only_path(source: str):
    paths = [path for path in analyze_source_dataflow(source, "app.py").paths]
    assert len(paths) == 1, paths
    return paths[0]


def _route(prelude: str, root_lines: str) -> str:
    return (
        _FLASK
        + prelude
        + '@app.route("/f")\ndef f():\n    name = request.args.get("name")\n'
        + root_lines
        + _GUARDED_SINK
    )


def _assert_not_credited(path):
    assert path.sanitized is False
    assert path.counted_guarantees == ()
    assert path.guard_assumptions == ()


# --- P2: root trust -----------------------------------------------------------

_STORE = 'STORE = os.environ["STORE"]\n'


@pytest.mark.parametrize(
    ("prelude", "root_lines"),
    [
        # An unmodeled part (request data through an alias) outranks configuration.
        (_STORE, '    q = request.args\n    root = os.path.join(STORE, q.get("sub", ""))\n'),
        # So does a same-file helper returning request data.
        (
            _STORE + 'def user_dir():\n    return request.args["d"]\n',
            "    root = os.path.join(STORE, user_dir())\n",
        ),
        # The caller picks which environment variable becomes the root.
        ("ENV = os.environ\n", '    q = request.args\n    root = ENV[q["k"]]\n'),
        # A default read from the user is not configuration.
        ('STORE = os.environ.get("STORE", input())\n', "    root = STORE\n"),
        ("STORE = os.getenv(input())\n", "    root = STORE\n"),
    ],
)
def test_p2_configuration_mixed_with_untrusted_data_is_not_credited(prelude, root_lines):
    _assert_not_credited(_only_path(_route(prelude, root_lines)))


@pytest.mark.parametrize(
    "elsewhere",
    [
        'def reset():\n    global STORE\n    STORE = request.args["s"]\n',
        'def reset():\n    globals()["STORE"] = request.args["s"]\n',
        'def reset():\n    os.environ["STORE"] = request.args["s"]\n',
    ],
)
def test_p2_configuration_root_rebound_elsewhere_is_not_credited(elsewhere):
    path = _only_path(_route(_STORE + elsewhere, "    root = STORE\n"))
    _assert_not_credited(path)


def test_p2_environment_read_inside_the_route_follows_environment_writes():
    source = (
        _FLASK
        + 'def reset():\n    os.putenv("STORE", request.args["s"])\n'
        + '@app.route("/f")\ndef f():\n    name = request.args.get("name")\n'
        + '    root = os.environ["STORE"]\n'
        + _GUARDED_SINK
    )
    # Already refused today (the environment read is a second source, so the
    # value is ambiguous); the environment write must not change that.
    _assert_not_credited(_only_path(source))
    module_root = _route(_STORE + 'def reset():\n    os.putenv("STORE", request.args["s"])\n',
                         "    root = STORE\n")
    _assert_not_credited(_only_path(module_root))


def test_p2_controls_stay_credited():
    path = _only_path(_route(_STORE, "    root = STORE\n"))
    assert path.sanitized is True
    assert tuple(path.assumptions) == ("root.configuration_trusted",)
    path = _only_path(_route("ENV = os.environ\n", '    root = ENV["STORE"]\n'))
    assert tuple(path.assumptions) == ("root.configuration_trusted",)


def test_mixed_configuration_and_parameter_root_is_not_credited():
    # Two creditable kinds would need two assumptions at once: refused.
    source = (
        "import os\n" + _STORE
        + "def include(ctx):\n"
        "    root = os.path.join(STORE, ctx.sub)\n"
        "    rel = ctx.attrs['path']\n"
        "    dest = os.path.realpath(os.path.join(root, rel))\n"
        "    if os.path.isabs(rel) or os.path.commonpath([root, dest]) != root:\n"
        "        return\n"
        "    open(dest)\n"
    )
    _assert_not_credited(_only_path(source))


# --- P3: access paths ----------------------------------------------------------


def _include(prelude: str, root: str = "ctx.env['file']", value: str = "ctx.attrs['path']") -> str:
    return (
        "import os\ndef include(ctx):\n"
        + prelude
        + f"    root = os.path.dirname(os.path.realpath({root}))\n"
        f"    rel = {value}\n"
        "    dest = os.path.realpath(os.path.join(root, rel))\n"
        "    if os.path.isabs(rel) or os.path.commonpath([root, dest]) != root:\n"
        "        return\n"
        "    open(dest)\n"
    )


def test_p3_control_distinct_attributes_are_credited():
    assert _only_path(_include("")).sanitized is True


@pytest.mark.parametrize(
    ("prelude", "root", "value"),
    [
        # Unpacked elements may be one object.
        ("    env, attrs = ctx\n", "env['file']", "attrs['path']"),
        # List and starred targets are bound like tuple targets.
        ("    [a] = [ctx.env['file']]\n", "ctx.env['file']", "a"),
        ("    first, *rest = [ctx.env['file'], 1]\n", "ctx.env['file']", "first"),
        # Attribute and item access to one member, and ``__dict__``.
        ("", "ctx.file", "ctx['file']"),
        ("", "ctx.__dict__['env']['file']", "ctx.env['file']"),
    ],
)
def test_p3_aliasing_never_fakes_a_distinct_attribute(prelude, root, value):
    _assert_not_credited(_only_path(_include(prelude, root, value)))


@pytest.mark.parametrize(
    "prelude",
    [
        "    for c in (ctx,):\n        c.env = c.attrs\n",
        "    with contextlib.nullcontext(ctx) as c:\n        c.env = c.attrs\n",
        "    (c := ctx).env = ctx.attrs\n",
        "    vars(ctx)['env'] = ctx.attrs\n",
        "    vars(ctx).update(env=ctx.attrs)\n",
        "    object.__setattr__(ctx, 'env', ctx.attrs)\n",
        "    dict.update(ctx.attrs, ctx.env)\n",
    ],
)
def test_p3_in_place_writes_through_any_alias_revoke_the_credit(prelude):
    source = _include(prelude).replace("import os\n", "import os, contextlib\n", 1)
    _assert_not_credited(_only_path(source))


def test_p3_try_else_reads_the_binding_left_by_the_body():
    source = (
        "import os\ndef include(ctx):\n"
        "    root = os.path.dirname(os.path.realpath(ctx.env['file']))\n"
        "    rel = ctx.attrs['path']\n"
        "    try:\n"
        "        rel = ctx.env['file']\n"
        "    except KeyError:\n"
        "        return\n"
        "    else:\n"
        "        dest = os.path.realpath(os.path.join(root, rel))\n"
        "        if os.path.isabs(rel) or os.path.commonpath([root, dest]) != root:\n"
        "            return\n"
        "        open(dest)\n"
    )
    path = _only_path(source)
    _assert_not_credited(path)
    assert "root_tainted" in {item["reason"] for item in path.guard_rejections}


def test_p3_loop_carried_rebinding_revokes_the_credit():
    source = (
        "import os\ndef include(ctx):\n"
        "    root = os.path.dirname(os.path.realpath(ctx.env['file']))\n"
        "    rel = ctx.attrs['path']\n"
        "    for _ in range(2):\n"
        "        dest = os.path.realpath(os.path.join(root, rel))\n"
        "        if os.path.isabs(rel) or os.path.commonpath([root, dest]) != root:\n"
        "            continue\n"
        "        open(dest)\n"
        "        rel = ctx.env['file']\n"
    )
    _assert_not_credited(_only_path(source))


# --- P1/P4: branch merges --------------------------------------------------------

_STORAGE = (
    "import os, html\nfrom flask import Flask, request\n"
    "from django.core.files.storage import default_storage\napp = Flask(__name__)\n"
    'BASE = "/srv/files"\n@app.route("/f")\ndef f():\n    name = request.args.get("name")\n'
)


@pytest.mark.parametrize(
    "body",
    [
        "    if request.args.get('m'):\n        dest = default_storage.path(name)\n"
        "    else:\n        dest = html.escape(name)\n",
        "    if request.args.get('m'):\n        dest = html.escape(name)\n"
        "    else:\n        dest = default_storage.path(name)\n",
        "    try:\n        dest = default_storage.path(name)\n"
        "    except ValueError:\n        dest = html.escape(name)\n",
        "    if request.args.get('m'):\n        dest = default_storage.path(name)\n"
        "    else:\n        dest = name\n",
    ],
)
def test_merge_keeps_a_guard_only_when_every_branch_has_it(body):
    path = _only_path(_STORAGE + body + '    open(dest, "rb")\n')

    _assert_not_credited(path)
    assert "not_on_every_branch" in {item["reason"] for item in path.uncounted_guards}
    assert "not_on_every_branch" in {item["reason"] for item in path.guard_rejections}


def test_merge_keeps_a_guarantee_property_shared_by_every_branch():
    body = (
        "    if request.args.get('m'):\n        dest = default_storage.path(name)\n"
        "    else:\n        dest = default_storage.path(name.lower())\n"
    )
    path = _only_path(_STORAGE + body + '    open(dest, "rb")\n')
    assert path.sanitized is True


def test_merge_traces_the_sanitizer_it_drops():
    body = (
        "    raw = request.args.get('raw')\n"
        "    if request.args.get('m'):\n        dest = html.escape(raw)\n"
        "    else:\n        dest = os.path.basename(raw)\n"
    )
    path = _only_path(_STORAGE + body + '    open(dest, "rb")\n')
    assert path.sanitized is False
    dropped = {item["expression"]: item for item in path.uncounted_guards}
    assert dropped["html.escape(raw)"]["reason"] == "not_on_every_branch"
    assert dropped["os.path.basename(raw)"]["danger_class"] == "path"


# --- Reportability and grouping ----------------------------------------------------


def _config_case() -> AuditCase:
    return audit_case_from_dataflow_path(_only_path(_route(_STORE, "    root = STORE\n")))


@pytest.mark.parametrize(
    ("results", "annotated"),
    [
        ([], True),
        ([{"id": "a", "outcome": "enforced"}, {"id": "b", "outcome": "bypassed"}], True),
        ([{"id": "a", "outcome": "enforced"}, {"id": "b", "outcome": "bypassed", "state": "unresolved"}], True),
        ([{"id": "a", "outcome": "enforced"}], False),
    ],
)
def test_only_an_uncontested_enforced_proof_verifies_the_assumption(monkeypatch, results, annotated):
    import belief.reportability.scoring as scoring

    def verified(result, **_):
        state = result.get("state", "verified")
        return SimpleNamespace(
            state=state, proof_id=str(result["id"]),
            reasons=() if state == "verified" else (f"stub_{state}",),
        )

    monkeypatch.setattr(scoring, "assess_validation_result_proof", verified)
    base = _config_case()
    case = replace(base, metadata={**base.metadata, "validation_results": results})
    assessment = scoring.assess_audit_case_reportability(case)
    assert bool(assessment.assumptions) is annotated
    assert ("guard credited under unverified assumption" in assessment.negative_factors) is annotated


def test_dedup_keeps_an_assumption_credit_apart_from_an_unconditional_one():
    source = (
        _FLASK + 'BASE = "/srv/files"\n' + _STORE
        + '@app.route("/a")\ndef a():\n    name = request.args.get("name")\n    root = BASE\n'
        + _GUARDED_SINK
        + '@app.route("/b")\ndef b():\n    name = request.args.get("name")\n    root = STORE\n'
        + _GUARDED_SINK
    )
    cases = [
        audit_case_from_dataflow_path(path)
        for path in analyze_source_dataflow(source, "app.py").paths
    ]
    assert len(cases) == 2
    clusters = cluster_audit_cases(cases)
    assert len(clusters) == 2
    assert sorted(
        tuple(cluster["representative"].metadata.get("assumptions") or ()) for cluster in clusters
    ) == [(), ("root.configuration_trusted",)]


def test_reconciliation_keeps_every_member_assumption():
    case = _config_case()
    twin = replace(
        case,
        case_id=case.case_id + "-twin",
        rule_id="OTHER_RULE",
        metadata={key: value for key, value in case.metadata.items()
                  if key not in {"assumptions", "guard_assumptions"}},
    )
    merged = reconcile_audit_cases([twin, case])
    protected = [item for item in merged if item.status == "protected"]
    assert protected
    assert all(
        item.metadata.get("assumptions") == ["root.configuration_trusted"] for item in protected
    )
