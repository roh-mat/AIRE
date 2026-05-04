"""
explain_agent.py

LLM-based explanation agent for DotNetHelper JSON.
Supports two modes:
- remote OpenAI-compatible API (uses OPENAI_API_KEY env var)
- local "none" mode (placeholder) — to use a real local model, replace or extend the `local_infer` function

The agent builds a structured prompt that includes:
- assembly/type/method metadata
- method IL (truncated if too long)
- request for structured JSON output explaining: summary, inputs, outputs, side-effects, data flows, suspicious strings/keys, recommended reversal steps

Security & privacy: before sending any data to a remote API, the caller (GUI) should prompt the user for consent.
"""

import os
import json
import textwrap
import importlib
import re
from datetime import datetime
from typing import Dict, Any, Optional

import requests
DEFAULT_MODEL = os.getenv('EXPLAIN_AGENT_MODEL', 'gpt-4o-mini')
OPENAI_API_URL = os.getenv('OPENAI_API_URL', 'https://api.openai.com/v1/chat/completions')

MAX_IL_CHARS = 6000  # truncate IL to fit into prompt

SYSTEM_PROMPT = """
You are a skilled reverse-engineering assistant specializing in .NET IL analysis.
Given structured JSON describing a method (name, signature, attributes, and IL), produce a detailed explanation in JSON with these fields:
- summary: 1-3 sentence plain description of what the method does
- inputs: list of (name?, type) inferred from signature or IL
- outputs: return type
- side_effects: list of observable side-effects (console/file/network/process/registry/crypto/reflection)
- dataflows: short description of how data moves between inputs, locals, calls, and outputs
- suspicious: list of suspicious findings (hardcoded keys, high-entropy strings, P/Invoke, reflection, crypto use)
- recommended_next_steps: actions for a reverse engineer to further analyze this method
Return strictly valid JSON in the assistant message only. Do NOT include extra commentary outside the JSON block.
""".strip()


class ExplainAgentError(Exception):
    pass


def _build_method_prompt(method: Dict[str, Any]) -> str:
    name = method.get('Name')
    fullname = method.get('FullName')
    sig = method.get('Signature')
    attrs = method.get('Attributes')
    il = method.get('IL', '')
    if not il:
        il = '// No IL'
    # truncate IL if too large
    if len(il) > MAX_IL_CHARS:
        il = il[:MAX_IL_CHARS] + '\n// TRUNCATED...'

    prompt = textwrap.dedent(f"""
    Method: {fullname}
    Signature: {sig}
    Attributes: {attrs}

    IL:
    {il}

    Please analyze the method and produce the JSON described in the system prompt.
    """)
    return prompt


def remote_infer(prompt: str, model: str = DEFAULT_MODEL, api_key_env: str = 'OPENAI_API_KEY', timeout: int = 30) -> str:
    api_key = os.getenv(api_key_env)
    if not api_key:
        raise ExplainAgentError('OPENAI API key not found in environment variable')
    headers = {
        'Authorization': f'Bearer {api_key}',
        'Content-Type': 'application/json',
    }
    payload = {
        'model': model,
        'messages': [
            {'role': 'system', 'content': SYSTEM_PROMPT},
            {'role': 'user', 'content': prompt}
        ],
        'temperature': 0.0,
        'max_tokens': 1200,
    }
    resp = requests.post(OPENAI_API_URL, headers=headers, json=payload, timeout=timeout)
    if resp.status_code != 200:
        raise ExplainAgentError(f'Remote API error: {resp.status_code} {resp.text}')
    data = resp.json()
    # extract assistant message
    try:
        content = data['choices'][0]['message']['content']
        return content
    except Exception as e:
        raise ExplainAgentError('Failed to parse API response: ' + str(e))


def local_infer(prompt: str) -> str:
    # Placeholder for local model inference (e.g., llama.cpp, transformers)
    # Return a simple JSON skeleton to show integration.
    stub = {
        'summary': 'Stub: local inference not implemented. Run remote mode or add a local model.',
        'inputs': [],
        'outputs': None,
        'side_effects': [],
        'dataflows': 'N/A',
        'suspicious': [],
        'recommended_next_steps': ['Enable remote mode or implement local_infer using a local LLM.']
    }
    return json.dumps(stub, indent=2)


def explain_method(method: Dict[str, Any], mode: str = 'remote', model: Optional[str] = None, api_key_env: str = 'OPENAI_API_KEY') -> Dict[str, Any]:
    prompt = _build_method_prompt(method)
    model = model or DEFAULT_MODEL
    if mode == 'remote':
        raw = remote_infer(prompt, model=model, api_key_env=api_key_env)
    else:
        raw = local_infer(prompt)
    # attempt to parse resulting JSON from assistant message using a heuristic
    # find first '{' and last '}'
    try:
        start = raw.index('{')
        end = raw.rindex('}')
        j = json.loads(raw[start:end+1])
        return j
    except Exception:
        # fallback: try to parse raw as JSON directly
        try:
            return json.loads(raw)
        except Exception as e:
            raise ExplainAgentError('Failed to parse explanation as JSON: ' + str(e) + '\nRaw output:\n' + raw)


def format_for_external(method: Dict[str, Any]) -> Dict[str, Any]:
    """Format a method dict into the external JSON schema required by the remote analyzer."""
    il = method.get('IL', '') or ''

    # Keep method name concise for endpoint compatibility.
    method_name = method.get('Name') or method.get('FullName') or 'UnknownMethod'
    return {
        'binary_type': 'VB.NET',
        'architecture': 'windows_x64',
        'method_name': method_name,
        'raw_code': il
    }


def send_to_endpoint(method: Dict[str, Any], endpoint: str = 'https://jj8078-aire-ai-analysis.hf.space/analyze', timeout: int = 15) -> Dict[str, Any]:
    """POST the formatted method JSON to the given endpoint and return parsed JSON response."""
    payload = format_for_external(method)
    try:
        resp = requests.post(endpoint, json=payload, timeout=timeout)
    except Exception as e:
        raise ExplainAgentError(f'Network error: {e}')
    if resp.status_code != 200:
        raise ExplainAgentError(f'Failed to send: {resp.status_code} {resp.text}')
    try:
        return resp.json()
    except Exception:
        return {'status': 'ok', 'text': resp.text}


def _titleize(key: str) -> str:
    return key.replace('_', ' ').replace('-', ' ').strip().title()


def _render_structured(value: Any, indent: int = 0) -> str:
    """Render nested dict/list explanation into human-readable text."""
    pad = '  ' * indent
    lines = []

    if isinstance(value, dict):
        for k, v in value.items():
            heading = _titleize(str(k))
            if isinstance(v, (dict, list)):
                lines.append(f"{pad}{heading}:")
                nested = _render_structured(v, indent + 1)
                if nested:
                    lines.append(nested)
            else:
                lines.append(f"{pad}{heading}: {v}")
        return '\n'.join(lines)

    if isinstance(value, list):
        for item in value:
            if isinstance(item, (dict, list)):
                lines.append(f"{pad}-")
                nested = _render_structured(item, indent + 1)
                if nested:
                    lines.append(nested)
            else:
                lines.append(f"{pad}- {item}")
        return '\n'.join(lines)

    return f"{pad}{value}"


def _humanize_text_block(text: str, width: int = 110) -> str:
    """Convert dense/raw explanation text into line-by-line readable text."""
    if text is None:
        return ''

    t = str(text)

    # If endpoint returned escaped control characters as raw text, normalize them.
    t = t.replace('\\r\\n', '\n').replace('\\n', '\n').replace('\\t', '    ')
    t = t.replace('\r\n', '\n').replace('\r', '\n')

    out_lines = []
    for raw_line in t.split('\n'):
        line = raw_line.strip()
        if not line:
            out_lines.append('')
            continue

        # Keep markdown-like headings and bullet items as their own lines.
        if line.startswith(('#', '-', '*', '•')):
            wrapped = textwrap.wrap(line, width=width, break_long_words=False, break_on_hyphens=False)
            out_lines.extend(wrapped if wrapped else [line])
            continue

        # If a line is a long paragraph, split it into sentence lines first.
        if len(line) > width:
            sentence_parts = re.split(r'(?<=[.!?])\s+', line)
            for sentence in sentence_parts:
                sentence = sentence.strip()
                if not sentence:
                    continue
                wrapped = textwrap.wrap(sentence, width=width, break_long_words=False, break_on_hyphens=False)
                out_lines.extend(wrapped if wrapped else [sentence])
        else:
            out_lines.append(line)

    return '\n'.join(out_lines).strip()


def extract_analysis_text(response: Dict[str, Any]) -> str:
    """Extract human-displayable analysis text from endpoint response."""
    if not isinstance(response, dict):
        return str(response)

    analysis = response.get('analysis')
    if isinstance(analysis, dict) and 'explanation' in analysis:
        explanation = analysis.get('explanation')

        # Structured explanation from endpoint.
        if isinstance(explanation, (dict, list)):
            return _render_structured(explanation)

        # Some endpoints return explanation as JSON string; parse if possible.
        if isinstance(explanation, str):
            stripped = explanation.strip()
            if stripped.startswith('{') or stripped.startswith('['):
                try:
                    parsed = json.loads(stripped)
                    return _render_structured(parsed)
                except Exception:
                    return _humanize_text_block(explanation)
            return _humanize_text_block(explanation)

        return _humanize_text_block(str(explanation))

    if 'text' in response:
        return _humanize_text_block(str(response['text']))
    return _humanize_text_block(json.dumps(response, indent=2))


def create_pdf_report(
    *,
    method_name: str,
    endpoint: str,
    analysis_text: str,
    output_path: str,
    response_json: Optional[Dict[str, Any]] = None,
) -> str:
    """Create a structured PDF report for the analysis output.

    Requires `reportlab` package.
    Returns output path when successful.
    """
    try:
        pagesizes = importlib.import_module('reportlab.lib.pagesizes')
        styles_mod = importlib.import_module('reportlab.lib.styles')
        platypus = importlib.import_module('reportlab.platypus')

        A4 = pagesizes.A4
        getSampleStyleSheet = styles_mod.getSampleStyleSheet
        Paragraph = platypus.Paragraph
        Preformatted = platypus.Preformatted
        SimpleDocTemplate = platypus.SimpleDocTemplate
        Spacer = platypus.Spacer
    except Exception as e:
        raise ExplainAgentError(
            'PDF generation requires reportlab. Install with: pip install reportlab\n'
            f'Original error: {e}'
        )

    styles = getSampleStyleSheet()
    doc = SimpleDocTemplate(output_path, pagesize=A4)
    story = []

    generated_at = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    story.append(Paragraph('AIRE Analysis Report', styles['Title']))
    story.append(Spacer(1, 8))
    story.append(Paragraph(f'<b>Method:</b> {method_name}', styles['Normal']))
    story.append(Paragraph(f'<b>Endpoint:</b> {endpoint}', styles['Normal']))
    story.append(Paragraph(f'<b>Generated:</b> {generated_at}', styles['Normal']))
    story.append(Spacer(1, 12))

    story.append(Paragraph('Analysis', styles['Heading2']))
    # Wrap the analysis text to a narrower width for PDF pages to avoid overflow
    report_text = _humanize_text_block(analysis_text or '(empty analysis)', width=80)
    # Also ensure very long lines are forcibly wrapped to the PDF-friendly width
    wrapped_lines = []
    for ln in report_text.split('\n'):
        if len(ln) > 200:
            # fallback hard-wrap for extremely long tokens
            import textwrap as _tw
            wrapped_lines.extend(_tw.wrap(ln, width=80, break_long_words=True, break_on_hyphens=False))
        else:
            wrapped_lines.append(ln)
    final_report_text = '\n'.join(wrapped_lines)
    story.append(Preformatted(final_report_text, styles['Code']))

    if response_json is not None:
        story.append(Spacer(1, 12))
        story.append(Paragraph('Raw Endpoint Response', styles['Heading2']))
        raw_text = json.dumps(response_json, indent=2)
        raw_wrapped = _humanize_text_block(raw_text, width=80)
        story.append(Preformatted(raw_wrapped, styles['Code']))

    doc.build(story)
    return output_path


def cli_main():
    import argparse
    p = argparse.ArgumentParser(description='Explain a single method JSON using an LLM (remote or local)')
    p.add_argument('method_json', help='JSON file containing a single method object')
    p.add_argument('--mode', choices=['remote', 'local'], default='remote')
    p.add_argument('--model', help='Model name for remote mode (defaults to env or builtin)')
    p.add_argument('--api-env', default='OPENAI_API_KEY', help='Environment variable to read the API key from')
    args = p.parse_args()
    if not os.path.exists(args.method_json):
        print('File not found:', args.method_json)
        return
    with open(args.method_json, 'r', encoding='utf8') as f:
        method = json.load(f)
    print('Running explain... (mode=', args.mode, ')')
    res = explain_method(method, mode=args.mode, model=args.model, api_key_env=args.api_env)
    print(json.dumps(res, indent=2))


if __name__ == '__main__':
    cli_main()
