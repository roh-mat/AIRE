import json
import os
import explain_agent

# Simple test harness: load sample_vb_test published DLL JSON or call helper to build a small method JSON
# For now, construct a small fake method object and exercise explain_method in local mode.

def test_explain_local_stub():
    method = {
        'Name': 'TestMethod',
        'FullName': 'Sample.TestMethod',
        'Signature': 'void TestMethod()',
        'Attributes': [],
        'IL': 'IL_0000: nop\nIL_0001: ret'
    }
    res = explain_agent.explain_method(method, mode='local')
    assert isinstance(res, dict)
    assert 'summary' in res


def test_format_for_external():
    method = {
        'Name': 'Method_001',
        'FullName': 'Sample.Method_001',
        'IL': 'IL_0000: push rbp\nIL_0001: mov rbp, rsp\nIL_0002: sub rsp, 0x40\nIL_0003: call System.String::Concat\nIL_0004: ret'
    }
    f = explain_agent.format_for_external(method)
    assert f['binary_type'] == 'VB.NET'
    assert f['architecture'] == 'windows_x64'
    assert f['method_name'] == 'Method_001'
    assert isinstance(f['raw_code'], str)
    assert 'push rbp' in f['raw_code']


def test_extract_analysis_text():
    response = {
        'method_name': 'Main',
        'analysis': {
            'explanation': 'FULL STRUCTURED OUTPUT'
        }
    }
    out = explain_agent.extract_analysis_text(response)
    assert out == 'FULL STRUCTURED OUTPUT'


def test_extract_analysis_text_structured_dict():
    response = {
        'method_name': 'Main',
        'analysis': {
            'explanation': {
                'summary': 'Method entry point',
                'side_effects': ['writes console', 'reads args']
            }
        }
    }
    out = explain_agent.extract_analysis_text(response)
    assert 'Summary: Method entry point' in out
    assert 'Side Effects:' in out
    assert '- writes console' in out


def test_extract_analysis_text_structured_json_string():
    response = {
        'method_name': 'Main',
        'analysis': {
            'explanation': '{"summary": "Parsed JSON", "risk_level": "low"}'
        }
    }
    out = explain_agent.extract_analysis_text(response)
    assert 'Summary: Parsed JSON' in out
    assert 'Risk Level: low' in out


if __name__ == '__main__':
    test_explain_local_stub()
    test_format_for_external()
    test_extract_analysis_text()
    test_extract_analysis_text_structured_dict()
    test_extract_analysis_text_structured_json_string()
    print('OK')
