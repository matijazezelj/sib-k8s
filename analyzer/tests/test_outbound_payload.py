"""Real analyzer -> provider SDK -> loopback HTTP capture; no external network.

Only redacted findings may be saved. All request bodies remain in process memory.
"""
import asyncio
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import socket
import sys
import threading

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src import analyzer, llm
from src.config import settings, ObfuscationLevel, LLMProvider
from src.obfuscator import Obfuscator
from tests.secret_pattern_cases import cases


@pytest.mark.parametrize('provider_name', ['ollama', 'openai', 'anthropic'])
@pytest.mark.parametrize('level', list(ObfuscationLevel))
def test_outbound_payload(monkeypatch, provider_name, level):
    captured = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers['Content-Length']))
            captured.append({'path': self.path, 'headers': dict(self.headers),
                             'raw': body.decode(), 'body': json.loads(body)})
            if self.path.startswith('/api/generate'):
                response = {'response': 'Synthetic analysis OK', 'done': True}
            elif self.path.startswith('/v1/chat/completions'):
                response = {'id': 'mock', 'object': 'chat.completion', 'created': 0,
                            'model': 'mock', 'choices': [{'index': 0, 'finish_reason': 'stop',
                            'message': {'role': 'assistant', 'content': 'Synthetic analysis OK'}}]}
            else:
                response = {'id': 'msg_mock', 'type': 'message', 'role': 'assistant',
                            'model': 'mock', 'content': [{'type': 'text', 'text': 'Synthetic analysis OK'}],
                            'stop_reason': 'end_turn', 'stop_sequence': None,
                            'usage': {'input_tokens': 1, 'output_tokens': 1}}
            data = json.dumps(response).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f'http://127.0.0.1:{server.server_port}'
    # Fail closed if a provider or future code attempts any non-loopback connection.
    original_connect = socket.socket.connect
    def loopback_only(sock, address):
        assert address[0] == '127.0.0.1', 'External network forbidden'
        return original_connect(sock, address)
    monkeypatch.setattr(socket.socket, 'connect', loopback_only)
    for key in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy'):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv('ANTHROPIC_BASE_URL', url)
    monkeypatch.setattr(settings, 'llm_provider', LLMProvider(provider_name))
    monkeypatch.setattr(settings, 'obfuscation_level', level)
    monkeypatch.setattr(settings, 'ollama_url', url)
    monkeypatch.setattr(settings, 'openai_base_url', url + '/v1')
    monkeypatch.setattr(settings, 'openai_api_key', 'mock-not-a-credential')
    monkeypatch.setattr(settings, 'anthropic_api_key', 'mock-not-a-credential')
    monkeypatch.setattr(settings, 'llm_model', 'mock')
    monkeypatch.setattr(settings, 'cache_enabled', False)
    monkeypatch.setattr(settings, 'loki_url', None)
    monkeypatch.setattr(analyzer, 'obfuscator', Obfuscator(level))
    monkeypatch.setattr(llm, '_provider', None)
    findings = []
    fixtures = [f for f in cases() if f['expected']]

    def strings(value):
        if isinstance(value, str):
            yield value
            # Inspect decoded nested JSON as well as serialized request bytes.
            yield value.replace('\\n', '\n').replace('\\"', '"')
        elif isinstance(value, dict):
            for k, v in value.items():
                yield from strings(k)
                yield from strings(v)
        elif isinstance(value, list):
            for v in value:
                yield from strings(v)

    async def exercise():
        for fixture in fixtures:
            text = fixture['text']
            alert = {'rule': 'Synthetic audit credential exposure', 'priority': 'Warning',
                     'source': 'k8s_audit', 'time': '2026-01-01T00:00:00Z',
                     'output': 'Audit event credential material: ' + text,
                     'output_fields': {'ka.verb': 'create', 'ka.target.resource': 'pods',
                                       'ka.req.command': [text], 'nested': {'message': text}}}
            # Metadata and dictionary keys must not bypass the outbound boundary.
            if fixture['case'] == 'positive':
                alert['rule'] += ' ' + text
                alert['output_fields']['ka.verb'] = text
                alert['output_fields']['nested'][text] = 'synthetic context'
            result = await analyzer.analyze_alert(alert)
            assert result['analysis'] == 'Synthetic analysis OK'
            request = captured[-1]
            # Only inserted redaction markers are exempt, never input prefixes.
            assert '[REDACTED-' not in text
            haystacks = [re.sub(r'\[REDACTED-[A-Z-]+\]', '', s) for s in strings(request)]
            secrets = [text[start:end] for start, end in fixture['secret_ranges']]
            full = any(secret in s for secret in secrets for s in haystacks)
            windows = {secret[i:i+8] for secret in secrets for i in range(len(secret)-7)}
            retained = sum(any(window in s for s in haystacks) for window in windows)
            findings.append({'pattern': fixture['pattern'], 'case': fixture['case'],
                             'full_secret_leaked': full, 'eight_char_windows': retained,
                             'body_bytes': len(request['raw'].encode()),
                             'body_sha256': hashlib.sha256(request['raw'].encode()).hexdigest()})
        await llm._provider.client.aclose() if provider_name == 'ollama' else await llm._provider.client.close()

    try:
        asyncio.run(exercise())
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
    assert len(captured) == len(fixtures) == 284
    assert len({f['pattern'] for f in fixtures}) == 41
    report = {'phase': os.getenv('SECRET_PATTERN_PHASE', 'after'), 'provider': provider_name,
              'level': level.value, 'requests': len(captured), 'findings': findings}
    evidence = os.getenv('OUTBOUND_EVIDENCE_DIR')
    if evidence:
        path = Path(evidence)
        path.mkdir(parents=True, exist_ok=True)
        (path / f"{report['phase']}-{provider_name}-{level.value}.json").write_text(json.dumps(report, indent=2)+'\n')
    leaks = [(f['pattern'], f['case']) for f in findings if f['full_secret_leaked'] or f['eight_char_windows']]
    if report['phase'] == 'before':
        assert len(leaks) == (54 if level == ObfuscationLevel.MINIMAL else 51)
        assert len({pattern for pattern, _ in leaks}) == 41
        pytest.xfail(f'Baseline outbound leakage: {leaks}')
    assert not leaks, f'Outbound leakage: {leaks}'
