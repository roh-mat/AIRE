"""
analysis_agent.py

Local analysis agent for .NET IL JSON (DotNetHelper output).
- Parses the JSON describing types/methods + IL
- Produces per-method natural-language explanations (inputs, outputs, side-effects)
- Flags suspicious artifacts: hard-coded secrets (high-entropy strings, long hex/base64), crypto usages, P/Invoke, reflection, file/network calls

Safety: This tool is intended for analyzing assemblies you own or are authorized to analyze. Do not use it to extract secrets from software you are not allowed to inspect.
"""

import argparse
import json
import math
import os
import re
from collections import Counter

HEX_RE = re.compile(r"\b[0-9a-fA-F]{16,}\b")
BASE64_RE = re.compile(r"\b(?:[A-Za-z0-9+/]{4}){3,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?\b")
POTENTIAL_KEY_RE = re.compile(r"(?i)(key|secret|passwd|token|api|credential|auth|license)")
URL_RE = re.compile(r"https?://[\w\-\./?=#%&]+")

# APIs indicative of crypto/network/IO
CRYPTO_APIS = [
    'System.Security.Cryptography',
    'Aes', 'Rijndael', 'RSA', 'HMAC', 'SHA1', 'SHA256', 'SHA512', 'CryptoStream', 'RandomNumberGenerator'
]
IO_APIS = ['System.IO', 'File', 'Directory', 'FileStream', 'StreamWriter', 'StreamReader']
NETWORK_APIS = ['System.Net', 'HttpClient', 'WebClient', 'Socket', 'TcpClient']
REGISTRY_APIS = ['Microsoft.Win32.Registry']
PROCESS_APIS = ['System.Diagnostics.Process', 'Process::Start']
REFLECTION_APIS = ['System.Reflection', 'Type.GetType', 'Assembly.Load', 'Activator.CreateInstance']


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    prob = [float(c) / len(s) for c in counts.values()]
    return -sum(p * math.log2(p) for p in prob)


def suspect_string(s: str):
    s = s.strip()
    ent = shannon_entropy(s)
    flags = []
    if HEX_RE.search(s):
        flags.append('hex-like')
    if BASE64_RE.search(s):
        flags.append('base64-like')
    if POTENTIAL_KEY_RE.search(s):
        flags.append('key-word')
    # heuristic: high entropy and reasonably long
    if len(s) >= 16 and ent > 3.5:
        flags.append('high-entropy')
    return flags, ent


def analyze_method(method):
    # method: dict with Name, FullName, Signature, Attributes, IL
    report = {}
    report['name'] = method.get('Name')
    report['fullname'] = method.get('FullName')
    report['signature'] = method.get('Signature')
    report['attributes'] = method.get('Attributes')
    il = method.get('IL', '')
    report['has_body'] = 'No IL body' not in il and il.strip() != ''

    # Find called APIs and opcodes
    called = set()
    strings = []
    suspicious_strings = []
    for line in il.splitlines():
        # find calls to methods (simple heuristic: 'call ' or 'callvirt ')
        if 'call' in line or 'callvirt' in line or 'calli' in line:
            # attempt to extract token after call
            m = re.search(r"call(?:virt|i)?\s+(.*)$", line)
            if m:
                called.add(m.group(1).strip())
        # find ldstr (string constants)
        m2 = re.search(r"ldstr\s+\"(.*)\"", line)
        if m2:
            s = m2.group(1)
            strings.append(s)
            flags, ent = suspect_string(s)
            if flags:
                suspicious_strings.append({'string': s, 'flags': flags, 'entropy': ent})
        # find p/invoke or external calls - look for 'call' to non-IL members or PInvoke hints
        if 'pinvoke' in line.lower() or 'pinvokeimpl' in line.lower():
            called.add('P/Invoke')

    # classify called APIs
    api_flags = set()
    for call in list(called):
        for sym in CRYPTO_APIS:
            if sym in call:
                api_flags.add('crypto')
        for sym in IO_APIS:
            if sym in call:
                api_flags.add('io')
        for sym in NETWORK_APIS:
            if sym in call:
                api_flags.add('network')
        for sym in REGISTRY_APIS:
            if sym in call:
                api_flags.add('registry')
        for sym in PROCESS_APIS:
            if sym in call:
                api_flags.add('process')
        for sym in REFLECTION_APIS:
            if sym in call:
                api_flags.add('reflection')

    # basic inputs/outputs
    sig = method.get('Signature', '')
    inputs = []
    outputs = None
    # quick parse signature like 'System.Int32 (System.Int32,System.Int32)'
    m = re.match(r"([^\s]+)\s*\((.*)\)", sig)
    if m:
        outputs = m.group(1)
        params = m.group(2)
        if params.strip():
            inputs = [p.strip() for p in params.split(',')]

    # produce summary
    summary_lines = []
    summary_lines.append(f"Method {report['fullname']}")
    summary_lines.append(f" - Signature: {sig}")
    summary_lines.append(f" - Attributes: {report['attributes']}")
    if inputs:
        summary_lines.append(f" - Parameters: {', '.join(inputs)}")
    if outputs:
        summary_lines.append(f" - Returns: {outputs}")
    if api_flags:
        summary_lines.append(f" - Detects API usage: {', '.join(sorted(api_flags))}")
    if called:
        summary_lines.append(f" - Example calls: {', '.join(list(called)[:5])}")
    if strings:
        summary_lines.append(f" - Embedded strings: {len(strings)} (useful for clues, see suspicious list)")
    if suspicious_strings:
        summary_lines.append(f" - Suspicious string candidates: {len(suspicious_strings)}")

    report['summary'] = '\n'.join(summary_lines)
    report['called'] = list(called)
    report['strings'] = strings
    report['suspicious_strings'] = suspicious_strings
    report['api_flags'] = list(api_flags)
    return report


def analyze_types(types):
    out = []
    for t in types:
        t_report = {'type': t.get('FullName'), 'methods': []}
        for m in t.get('Methods', []):
            mrep = analyze_method(m)
            t_report['methods'].append(mrep)
        out.append(t_report)
    return out


def generate_report(analysis, short=False):
    lines = []
    lines.append('Analysis Report')
    lines.append('===============')
    for t in analysis:
        lines.append(f"Type: {t['type']}")
        for m in t['methods']:
            lines.append('')
            lines.append(m['summary'])
            if not short:
                # details
                if m['suspicious_strings']:
                    lines.append('  Suspicious strings:')
                    for s in m['suspicious_strings']:
                        lines.append(f"    - {s['string'][:120]} (flags={s['flags']}, entropy={s['entropy']:.2f})")
                if m['api_flags']:
                    lines.append(f"  API flags: {', '.join(m['api_flags'])}")
                if m['called']:
                    lines.append('  Calls (sample):')
                    for c in m['called'][:10]:
                        lines.append(f"    - {c}")
    return '\n'.join(lines)


def cli_main():
    p = argparse.ArgumentParser(description='Analyze DotNetHelper JSON and produce a human-readable report.')
    p.add_argument('json', help='Path to DotNetHelper JSON file')
    p.add_argument('-o', '--out', help='Optional output text file')
    p.add_argument('--short', action='store_true', help='Produce shorter summaries')
    args = p.parse_args()

    if not os.path.exists(args.json):
        print('JSON file not found:', args.json)
        return
    with open(args.json, 'r', encoding='utf8') as f:
        data = json.load(f)
    analysis = analyze_types(data)
    report = generate_report(analysis, short=args.short)
    if args.out:
        with open(args.out, 'w', encoding='utf8') as f:
            f.write(report)
        print('Wrote report to', args.out)
    else:
        print(report)


if __name__ == '__main__':
    cli_main()