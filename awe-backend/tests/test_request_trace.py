"""Audit HTTP transport output against a local recorder, without running probes."""
import http.client
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'dockerfiles'))
from forbidden_bypass.transport import Transport, context
from forbidden_bypass.engine import save


@pytest.fixture
def recorder():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            self.server.received.append({
                'line': self.requestline, 'headers': list(self.headers.items()),
                'body': self.rfile.read(int(self.headers.get('Content-Length', '0'))),
            })
            self.send_response(200)
            self.send_header('Content-Length', '0')
            self.end_headers()

        do_GET = do_POST

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    server.received = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def transport(server, request_context=None):
    url = f'http://127.0.0.1:{server.server_port}/'
    config = {'url': url, 'max_requests': 10, 'max_duration': 5, 'timeout': 1,
              'delay': 0, 'max_response_bytes': 1024}
    return Transport(config, context(request_context or {}, url))


def test_trace_matches_sent_request_and_redacts_private_values(recorder, tmp_path):
    client = transport(recorder, {'method': 'POST', 'headers': {
        'Authorization': 'Bearer session-secret', 'Cookie': 'session=cookie-secret',
        'X-Custom': 'custom-secret'}, 'body': 'body-secret'})
    response = client.request('/space%20name?token=query-secret', purpose='audit')
    record = client.records[0]
    trace = record['request_trace']
    received = recorder.received[0]
    assert response.status == 200
    assert trace['state'] == 'sent'
    assert trace['request_line'] == 'POST /space%20name?[redacted] HTTP/1.1'
    assert received['line'] == 'POST /space%20name?token=query-secret HTTP/1.1'
    assert [name for name, _ in trace['headers']] == [name for name, _ in received['headers']]
    assert dict(trace['headers']) == {
        'Host': f'127.0.0.1:{recorder.server_port}', 'Authorization': '[redacted]',
        'Cookie': '[redacted]', 'X-Custom': '[redacted]', 'Content-Length': '11', 'Connection': 'close'}
    assert received['body'] == b'body-secret'
    assert trace['body_bytes'] == 11 and trace['started_at'] and trace['redacted']
    assert record['elapsed_ms'] >= 0
    assert all(secret not in json.dumps(record) for secret in (
        'session-secret', 'cookie-secret', 'custom-secret', 'body-secret', 'query-secret'))
    save({'requests': client.records}, tmp_path)
    assert json.loads((tmp_path / '403-bypass-report.json').read_text())['requests'][0]['request_trace'] == trace
    assert json.loads((tmp_path / '403-bypass-evidence.jsonl').read_text())['request_trace'] == trace


def test_trace_keeps_transmitted_header_order_after_overrides(recorder):
    client = transport(recorder, {'headers': {'X-One': 'one', 'X-Two': 'two'}})
    client.request('/ordinary', headers={'x-one': 'replacement'})
    headers = client.records[0]['request_trace']['headers']
    assert [name for name, _ in headers] == [name for name, _ in recorder.received[0]['headers']]
    assert [name for name, _ in headers] == ['Host', 'X-Two', 'x-one', 'Connection']
    assert dict(headers)['x-one'] == '[redacted]'


def test_trace_uses_the_http_library_serialized_line(recorder):
    client = transport(recorder)
    assert client.request('//ordinary').status == 200
    assert client.records[0]['request_trace']['request_line'] == recorder.received[0]['line']


def test_trace_distinguishes_connect_and_send_failures(recorder, monkeypatch):
    def fail_connect(self):
        raise OSError('private connection error')

    with monkeypatch.context() as patch:
        patch.setattr(http.client.HTTPConnection, 'connect', fail_connect)
        client = transport(recorder)
        assert client.request('/ordinary').status == 0
        trace = client.records[0]['request_trace']
        assert trace['state'] == 'not_sent' and trace['headers'] == []

    def fail_send(self, *args, **kwargs):
        raise OSError('private send error')

    monkeypatch.setattr(http.client.HTTPConnection, 'endheaders', fail_send)
    client = transport(recorder)
    assert client.request('/ordinary').status == 0
    assert client.records[0]['request_trace']['state'] == 'send_failed_or_partial'
    assert client.records[0]['request_trace']['headers']
    assert 'private send error' not in json.dumps(client.records)


def test_trace_marks_send_complete_even_if_response_fails(recorder, monkeypatch):
    def fail_response(self):
        raise http.client.RemoteDisconnected('private response error')

    monkeypatch.setattr(http.client.HTTPConnection, 'getresponse', fail_response)
    client = transport(recorder)
    assert client.request('/ordinary').status == 0
    assert client.records[0]['request_trace']['state'] == 'sent'
    assert 'private response error' not in json.dumps(client.records)
