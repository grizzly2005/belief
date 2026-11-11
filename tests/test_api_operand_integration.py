"""Keep API operand evidence separate through report-facing conversions."""

from belief.audit_case import audit_case_from_dataflow_path, build_audit_cases
from belief.bridges import BridgeResult
from belief.bridges.belief_adapter import adapt_one, adapt_one_findings
from belief.bridges.path_traversal_bridge import scan_source, run
from belief.dataflow import analyze_source_dataflow, attach_dataflow_to_findings
from belief.models import Finding


SOURCE = '''
def handler(request):
    candidate = os.path.join('/srv', request.args['path'])
    shutil.copy(candidate, candidate)
'''


def test_both_operand_roles_survive_adapter_attachment_and_audit_case_dedup():
    summary = analyze_source_dataflow(SOURCE, 'synthetic.py')
    raw = scan_source(SOURCE, 'synthetic.py')
    assert len(raw) == 2
    bridge = BridgeResult(source='path_traversal', findings=raw)
    for findings in (adapt_one_findings(bridge), [Finding.from_belief(item) for item in adapt_one(bridge)]):
        assert len(findings) == 2
        assert len({item.dedup_key for item in findings}) == 2
        assert len({item.fingerprint for item in findings}) == 2
        attach_dataflow_to_findings(findings, [summary])
        assert all(item.metadata.get('dataflow') for item in findings)
        for finding in findings:
            assert finding.metadata['dataflow']['api_model']['operand'] == finding.metadata['api_model']['operand']
        cases = build_audit_cases(findings)
        assert len(cases) == 2
        assert len({item.case_id for item in cases}) == 2
        assert {item.metadata['api_model']['operand'] for item in cases} == {'source', 'destination'}
        assert all(item.status != 'reportable_candidate' for item in cases)


def test_direct_path_cases_have_distinct_identifiers_for_both_roles():
    summary = analyze_source_dataflow(SOURCE, 'synthetic.py')
    cases = [audit_case_from_dataflow_path(path) for path in summary.paths]
    assert len(cases) == 2
    assert len({item.case_id for item in cases}) == 2
    assert {item.metadata['api_model']['operand'] for item in cases} == {'source', 'destination'}


def test_ambiguous_external_finding_does_not_borrow_a_protected_operand():
    summary = analyze_source_dataflow(SOURCE, 'synthetic.py')
    finding = Finding(file='synthetic.py', line=4, cwe='CWE-22', title='unbound operation')
    attach_dataflow_to_findings([finding], [summary])
    assert not finding.metadata.get('dataflow')


def test_file_bridge_exports_unresolved_model_diagnostics(tmp_path):
    fixture = tmp_path / 'synthetic.py'
    fixture.write_text("def f(name):\n    client.open(name)\n", encoding='utf-8')
    result = run(str(fixture))
    assert result.findings == []
    assert result.errors == []
    observation = result.metadata['python_api_models']
    assert observation['recorded_diagnostic_count'] == 1
    assert observation['diagnostics'][0]['reason'] == 'sink_model_unresolved'


def test_same_api_in_distinct_files_keeps_distinct_case_identity():
    findings = []
    for filename in ('first.py', 'second.py'):
        raw = scan_source(SOURCE, filename)
        bridge = BridgeResult(source='path_traversal', findings=raw)
        findings.extend(adapt_one_findings(bridge))
        beliefs = adapt_one(bridge)
        assert all(item.scope.function_name == 'handler' for item in beliefs)
    assert len({item.dedup_key for item in findings}) == 4


def test_old_paired_fixture_shape_does_not_get_trusted_root_credit():
    source = '''
import os
def read_asset(root, path):
    full_path = os.path.abspath(os.path.join(root, path))
    common = os.path.commonpath([root, full_path])
    if common != root:
        raise ValueError('outside root')
    return open(full_path).read()
'''
    summary = analyze_source_dataflow(source, 'synthetic.py')
    findings = adapt_one_findings(BridgeResult(source='path_traversal', findings=scan_source(source, 'synthetic.py')))
    attach_dataflow_to_findings(findings, [summary])
    assert findings and all(item.metadata.get('dataflow') for item in findings)
    cases = build_audit_cases(findings)
    assert cases and all(item.status != 'protected' for item in cases)
    assert all(not path.guarantees for path in summary.paths)
