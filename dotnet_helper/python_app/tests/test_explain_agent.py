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
    assert f['method_name'] == 'Sample.Method_001'
    assert isinstance(f['assembly'], list)
    assert f['assembly'][0].startswith('push rbp')


if __name__ == '__main__':
    test_explain_local_stub()
    test_format_for_external()
    print('OK')
