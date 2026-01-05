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
import requests
from typing import Dict, Any, Optional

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
    assembly = []
    for line in il.splitlines():
        # Remove IL offsets like 'IL_0001: ' if present
        if ':' in line:
            try:
                parts = line.split(':', 1)[1].strip()
            except Exception:
                parts = line.strip()
        else:
            parts = line.strip()
        if parts:
            assembly.append(parts)
    return {
        'binary_type': 'VB.NET',
        'architecture': 'windows_x64',
        'method_name': method.get('FullName') or method.get('Name'),
        'assembly': assembly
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
