import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from fastapi import FastAPI
from fastapi.testclient import TestClient
import httpx
import pytest

from awe_backend.projects import ProjectStore
from awe_backend.replay import HttpReplayService
from awe_backend.routes.dependencies import get_project_store, get_replay_service
from awe_backend.routes.testing import router
from awe_backend.schemas import ProjectCreate, RepeaterRequest


@pytest.mark.asyncio
@pytest.mark.parametrize('body,length', [('研究者😀\r\n', '1'), ('abc', '999'), ('', '99'), ('edited', 'invalid')])
async def test_replay_frames_the_actual_body_bytes(body, length):
    calls = []
    def handle(request):
        calls.append(request)
        return httpx.Response(200, text='ok')
    payload = RepeaterRequest(url='https://example.test/', method='POST', body=body,
        headers={'Content-Length': length, 'content-length': '5', 'Content-Type': 'text/plain'})
    result = await HttpReplayService(transport=httpx.MockTransport(handle)).send(payload)
    assert calls[0].content == body.encode('utf-8')
    assert calls[0].headers.get_list('content-length') == [str(len(body.encode('utf-8')))]
    assert result.request.headers['content-length'] == str(len(body.encode('utf-8')))
    assert payload.headers['Content-Length'] == length


@pytest.mark.asyncio
async def test_chunked_framing_does_not_include_a_competing_content_length():
    def handle(request):
        assert request.headers['transfer-encoding'] == 'chunked'
        assert 'content-length' not in request.headers
        assert request.content == b'body'
        return httpx.Response(200, text='ok')
    await HttpReplayService(transport=httpx.MockTransport(handle)).send(RepeaterRequest(
        url='https://example.test/', method='POST', body='body',
        headers={'Transfer-Encoding': 'chunked', 'Content-Length': '1'}))


def test_api_sends_edited_bodies_to_a_real_http_server_with_correct_lengths(tmp_path):
    received = []
    class Echo(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        def log_message(self, *_args): pass
        def do_POST(self):
            length = self.headers['Content-Length']
            body = self.rfile.read(int(length))
            received.append((length, body))
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Content-Type', 'text/plain; charset=utf-8')
            self.end_headers()
            self.wfile.write(body)
    server = ThreadingHTTPServer(('127.0.0.1', 0), Echo)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        store = ProjectStore(tmp_path)
        url = f'http://127.0.0.1:{server.server_port}/echo'
        project = store.create(ProjectCreate(name='Local framing test', target=url))
        app = FastAPI(); app.include_router(router, prefix='/api/v1')
        app.dependency_overrides[get_project_store] = lambda: store
        app.dependency_overrides[get_replay_service] = lambda: HttpReplayService()
        with TestClient(app) as client:
            for body, old_length in [('  研究者😀\r\nline\n\nend  ', '1'), ('x', '999'), ('', '99')]:
                result = client.post(f'/api/v1/projects/{project.id}/repeater/send', json={
                    'url': url, 'method': 'POST', 'body': body, 'headers': {'content-length': old_length}})
                assert result.status_code == 200, result.text
                assert result.json()['body'] == body
                assert received[-1] == (str(len(body.encode('utf-8'))), body.encode('utf-8'))
    finally:
        server.shutdown(); server.server_close(); thread.join(timeout=5)
