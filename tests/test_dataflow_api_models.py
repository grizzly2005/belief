"""Synthetic filesystem flows; no third-party target executes here."""

import pytest

from belief.dataflow import analyze_source_dataflow
from belief.bridges.path_traversal_bridge import scan_source


def _paths(source):
    return [item for item in analyze_source_dataflow(source, "synthetic.py").paths
            if item.sink_category == "path"]


def test_copy_keyword_destination_keeps_its_own_source():
    source = '''
from shutil import copyfile as duplicate
def handler():
    candidate = request.args['destination']
    duplicate('/trusted/input', dst=candidate)
'''
    path, = _paths(source)
    assert path.source.expression == "request.args['destination']"
    assert path.sink.metadata['api_model']['operand'] == 'destination'
    assert path.sink.metadata['api_model']['canonical_name'] == 'shutil.copyfile'
    assert path.sink.metadata['path_operation'] == 'write'


def test_copy_operands_do_not_borrow_each_others_guarantee_or_source():
    source = '''
def handler():
    root = os.path.realpath('/srv/source')
    source = os.path.realpath(os.path.join(root, request.args['source']))
    if os.path.commonpath([root, source]) != root:
        raise ValueError('outside source root')
    destination = request.args['destination']
    shutil.copyfile(src=source, dst=destination)
'''
    paths = {item.sink.metadata['api_model']['operand']: item for item in _paths(source)}
    assert len(paths) == 2
    assert paths['source'].guarantees
    assert paths['source'].source.expression == "request.args['source']"
    assert paths['destination'].source.expression == "request.args['destination']"
    assert paths['destination'].guarantees == ()
    assert len({item.sink.node_id for item in paths.values()}) == 2


def test_same_value_in_both_copy_roles_is_not_deduplicated():
    paths = _paths("def f():\n    path = request.args['path']\n    shutil.copy(path, path)\n")
    assert len(paths) == 2
    assert {item.sink.variable for item in paths} == {'source', 'destination'}


@pytest.mark.parametrize('call, operation', [
    ('p.read_text()', 'read'), ('p.read_bytes()', 'read'),
    ('p.write_text("constant")', 'write'), ('p.write_bytes(b"constant")', 'write'),
    ('p.open("r")', 'read'), ('p.open(mode="w")', 'write'),
    ('p.unlink()', 'delete'),
])
def test_pathlib_alias_receiver_taint_reaches_the_filesystem(call, operation):
    source = f"from pathlib import Path as P\ndef f():\n    p = P(request.args['path'])\n    {call}\n"
    path, = _paths(source)
    assert path.source.expression == "request.args['path']"
    assert path.sink.metadata['path_operation'] == operation
    assert path.sink.metadata['api_model']['resolution'] == 'concrete_path_receiver'


@pytest.mark.parametrize('body', [
    'p = Path("/trusted/file"); p.write_text(request.args["content"])',
    'p = "/trusted/file"; p.read_text(request.args["encoding"])',
    'p = PurePath(request.args["path"]); p.open()',
    'p = Path(request.args["path"]); p = client; p.open()',
    'p = Path(request.args["path"]); p = str(p); p.open()',
    'client.open(request.args["path"])',
])
def test_nonpath_values_and_file_content_are_not_path_operands(body):
    assert _paths(f'def f():\n    {body}\n') == []


def test_mixed_branch_receiver_type_is_unknown():
    assert _paths('''
def f(flag):
    if flag:
        p = Path(request.args['path'])
    else:
        p = client
    p.open()
''') == []


def test_path_open_mode_source_does_not_replace_the_path_source():
    path, = _paths('''
def f():
    p = Path(request.args['path'])
    p.open(mode=request.args['mode'])
''')
    assert path.source.expression == "request.args['path']"
    assert path.sink.metadata['path_operation'] == 'unknown'


def test_native_bridge_selects_copy_keyword_paths_and_preserves_metadata():
    source = '''
from shutil import copyfile as duplicate
def f(name):
    duplicate('/trusted/input', dst=os.path.join('/srv/output', name))
'''
    finding, = scan_source(source, 'synthetic.py')
    assert finding['api_model']['operand'] == 'destination'
    assert finding['path_operation'] == 'write'
    raw, = scan_source(source, 'synthetic.py', _raw=True)
    assert raw['api_metadata']['api_model'] == finding['api_model']


def test_native_bridge_handles_alias_path_receiver_but_not_write_content():
    source = '''
from pathlib import Path as P
def f(name):
    p = P('/srv') / name
    p.write_text('constant')
'''
    finding, = scan_source(source, 'synthetic.py')
    assert finding['api_model']['canonical_name'] == 'pathlib.Path.write_text'
    assert scan_source("def f(content):\n    Path('/srv/file').write_text(content)", 'synthetic.py') == []


def test_native_bridge_does_not_interpret_unknown_open_as_filesystem():
    assert scan_source("def f(name):\n    client.open(os.path.join('/srv', name))", 'synthetic.py') == []


@pytest.mark.parametrize('mutation', [
    'for p in objects:\n        pass',
    '(p := client)',
    'p += other',
    'match obj:\n        case {"p": p}:\n            pass',
])
def test_unsupported_receiver_writes_cannot_reuse_an_old_path_type(mutation):
    source = f"def f(objects, obj):\n    p = Path(request.args['path'])\n    {mutation}\n    p.open()\n"
    assert _paths(source) == []


def test_rejected_model_is_visible_without_creating_a_finding():
    source = "def f():\n    client.open(request.args['path'])\n"
    summary = analyze_source_dataflow(source, 'synthetic.py')
    assert summary.paths == []
    assert any(item['reason'] == 'sink_model_unresolved' for item in summary.diagnostics)
    assert summary.analysis_statistics['api_rejections_recorded'] == 1
    diagnostics = []
    assert scan_source(source, 'synthetic.py', diagnostics=diagnostics) == []
    assert diagnostics[0]['reason'] == 'sink_model_unresolved'


def test_dir_fd_or_custom_opener_does_not_create_containment_credit():
    paths = _paths('''
def f():
    candidate = request.args['path']
    os.open(candidate, os.O_RDONLY, dir_fd=trusted_directory)
    open(candidate, opener=trusted_opener)
''')
    assert len(paths) == 2
    assert all(not item.guarantees and not item.sanitizers for item in paths)
    assert all(item.missing_sanitizers == ('path.is_within_store',) for item in paths)


def test_alias_containment_is_not_implicitly_assumed_supported():
    path, = _paths('''
from pathlib import Path as P
def f():
    root = P('/srv').resolve()
    p = (root / request.args['path']).resolve()
    if not p.is_relative_to(root):
        raise ValueError('outside')
    p.read_text()
''')
    assert path.guarantees == ()
    assert path.missing_sanitizers


def test_api_rejection_samples_have_an_explicit_bound():
    source = 'def f():\n' + ''.join(f'    client.open({index})\n' for index in range(160))
    summary = analyze_source_dataflow(source, 'synthetic.py')
    assert summary.analysis_statistics['api_rejections_recorded'] == 128
    assert not summary.analysis_statistics['api_rejections_complete']
    assert any(item['reason'] == 'sink_model_unresolved_observations_truncated' for item in summary.diagnostics)


def test_named_containment_predicate_remains_an_explicit_coverage_gap():
    # The current guard vocabulary does not model predicate-value aliases.
    # Do not silently turn that missing model into positive safety evidence.
    path, = _paths('''
def f():
    root = os.path.realpath('/srv')
    p = os.path.realpath(os.path.join(root, request.args['path']))
    common = os.path.commonpath([root, p])
    if common != root:
        raise ValueError('outside')
    open(p)
''')
    assert path.guarantees == ()
    assert path.missing_sanitizers == ('path.is_within_store',)
