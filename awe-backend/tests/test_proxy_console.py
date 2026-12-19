"""Exercise the real listener + control socket using isolated in-memory stores."""
import asyncio
import logging
from pathlib import Path
import queue
import threading

import httpx
import pytest
from fastapi import FastAPI
from bson import ObjectId

from awe_backend.config import Settings, get_settings
from awe_backend.routes import proxy as routes
from awe_backend.routes.dependencies import get_repository_factory
from proxy._intercept import InterceptGate, decision_body, decision_headers
from proxy._models import ProxyResponse
from proxy._monitor import RuntimeLog, validate_settings
from proxy._traffic import TrafficStore
from proxy._ws_store import WSStore
from proxy.server import ProxyServer

DEFAULTS = {"paused": False, "capture_enabled": True, "capture_patterns": ["."],
            "intercept_enabled": False, "intercept_patterns": [], "log_level": "INFO"}


@pytest.mark.parametrize('patch', [
    {"paused": "false"}, {"capture_patterns": ["["]}, {"capture_patterns": "."},
    {"log_level": "TRACE"}, {"port": 1}, {"intercept_patterns": ["a"] * 101},
])
def test_settings_reject_invalid_updates_atomically(patch):
    original = dict(DEFAULTS)
    with pytest.raises(ValueError):
        validate_settings(original, patch)
    assert original == DEFAULTS


def test_bounded_logs_preserve_credentials_and_handle_restart_and_expired_cursor():
    ring = RuntimeLog(capacity=3)
    for index in range(5):
        record = logging.LogRecord('proxy.test', logging.INFO, '', 0,
                                  f'GET https://user:password@example.test/path?token=secret#{index}', (), None)
        ring.emit(record)
    result = ring.snapshot(after=1, session_id=ring.session_id)
    assert result['truncated']
    assert [row['id'] for row in result['entries']] == [3, 4, 5]
    assert [row['message'] for row in result['entries']] == [
        f'GET https://user:password@example.test/path?token=secret#{index}' for index in range(2, 5)]
    assert ring.snapshot(after=500, session_id='old-process')['reset']
    first = ring.snapshot(limit=2)
    assert [row['id'] for row in first['entries']] == [4, 5]
    assert ring.snapshot(after=first['cursor'])['entries'] == []


@pytest.mark.asyncio
async def test_disabling_intercept_forwards_original_bytes_and_headers():
    gate = InterceptGate()
    gate.set_enabled(True)
    request = asyncio.create_task(gate.maybe_intercept('example.test', 'POST', 'http://example.test/', [('x-header', 'value')], b'\xff\x00'))
    await asyncio.sleep(0)
    assert len(gate.list_pending()) == 1
    gate.set_enabled(False)
    result = await asyncio.wait_for(request, 1)
    assert result['action'] == 'forward'
    assert decision_headers(result) == [('x-header', 'value')]
    assert decision_body(result) == b'\xff\x00'
    assert gate.list_pending() == []


def traffic_store():
    store = TrafficStore.__new__(TrafficStore)
    store._enabled, store._scope = True, []
    store._lock = threading.Lock()
    store._counts = dict.fromkeys(['observed_requests', 'captured_requests', 'dropped_requests', 'storage_errors'], 0)
    store._queue = queue.Queue()
    store.set_scope(['.'])
    store.shutdown = lambda: None
    return store


def websocket_store():
    store = WSStore.__new__(WSStore)
    store._enabled, store._patterns, store._hosts = True, [], {}
    store._lock = threading.Lock()
    store._queue = queue.Queue()
    store.configure(True, ['.'])
    store.shutdown = lambda: None
    return store


def test_capture_controls_apply_to_http_and_websockets_without_blocking_transport():
    http, ws = traffic_store(), websocket_store()
    response = ProxyResponse(200, 'OK', 'HTTP/1.1', [], b'ok')
    for enabled, patterns, host, expected in [(False, ['.'], 'a.test', False), (True, ['^b\\.test$'], 'a.test', False), (True, ['^b\\.test$'], 'b.test', True), (True, [], 'a.test', False)]:
        http.set_enabled(enabled); http.set_scope(patterns); ws.configure(enabled, patterns)
        http.capture(host, 'GET', 'http://' + host, [], b'', response)
        assert (not http._queue.empty()) is expected
        if expected: http._queue.get_nowait()
        assert bool(ws.create_connection(host, '/socket')) is expected
    assert http.stats()['observed_requests'] == 4


@pytest.mark.asyncio
async def test_console_controls_real_http_listener_and_recovers_when_offline(monkeypatch, tmp_path):
    import proxy.server as server_module
    monkeypatch.setenv('AWE_PROXY_CONTROL_HOST', '127.0.0.1')
    monkeypatch.setenv('AWE_PROXY_CONTROL_PORT', '0')
    monkeypatch.setenv('AWE_DESKTOP_TOKEN', 'isolated-control-token')
    monkeypatch.setattr(server_module, '_CONTROL_PORT_FILE', tmp_path / 'control.txt')
    monkeypatch.setattr(server_module, 'CertificateAuthority', lambda: None)
    traffic, ws = traffic_store(), websocket_store()
    monkeypatch.setattr(server_module, 'TrafficStore', lambda: traffic)
    monkeypatch.setattr(server_module, 'WSStore', lambda: ws)
    class Upstream:
        async def request(self, *args): return ProxyResponse(200, 'OK', 'HTTP/1.1', [], b'fixture')
        async def aclose(self): pass
    monkeypatch.setattr(server_module, 'UpstreamClient', lambda **kwargs: Upstream())
    server = ProxyServer(port=0, http3=False)
    runner = asyncio.create_task(server.start())
    for _ in range(100):
        if server._server: break
        await asyncio.sleep(.01)
    port = server._server.sockets[0].getsockname()[1]
    settings = Settings(legacy_src_dir=Path(__file__).resolve().parents[2] / 'src', proxy_control_host='127.0.0.1', proxy_control_port=server._control.port)
    app = FastAPI()
    app.include_router(routes.router)
    app.dependency_overrides[get_settings] = lambda: settings
    async def visit():
        reader, writer = await asyncio.open_connection('127.0.0.1', port)
        writer.write(b'GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n'); await writer.drain()
        result = await asyncio.wait_for(reader.read(), 2)
        writer.close(); await writer.wait_closed()
        return result
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
            status = (await client.get('/proxy/status')).json()
            assert status['online'] and status['listener']['port'] == port
            assert b'200 OK' in await visit()
            await client.patch('/proxy/settings', json={'intercept_enabled': True})
            waiting = asyncio.create_task(visit())
            for _ in range(100):
                rows = (await client.get('/proxy/pending')).json()
                if rows: break
                await asyncio.sleep(.01)
            assert len(rows) == 1
            assert (await client.post('/proxy/pending/' + rows[0]['id'], json={'decision': 'forward'})).status_code == 200
            assert b'200 OK' in await waiting
            assert (await client.post('/proxy/pending/' + rows[0]['id'], json={'decision': 'drop'})).status_code == 400
            await client.patch('/proxy/settings', json={'intercept_enabled': False})
            idle_reader, idle_writer = await asyncio.open_connection('127.0.0.1', port)
            await asyncio.sleep(0)
            assert (await client.patch('/proxy/settings', json={'paused': True})).status_code == 200
            assert await asyncio.wait_for(idle_reader.read(), 2) == b''
            idle_writer.close(); await idle_writer.wait_closed()
            assert b'503 Service Unavailable' in await visit()
            assert (await client.patch('/proxy/settings', json={'paused': False, 'capture_enabled': False})).status_code == 200
            assert b'200 OK' in await visit()
            assert not traffic.enabled and not ws._enabled
            invalid = await client.patch('/proxy/settings', json={'capture_enabled': True, 'capture_patterns': ['[']})
            assert invalid.status_code == 400 and not traffic.enabled
            logs = (await client.get('/proxy/logs')).json()
            assert any('settings updated' in row['message'] for row in logs['entries'])
            await server._control.shutdown()
            assert (await client.get('/proxy/status')).json()['online'] is False
            assert (await client.patch('/proxy/settings', json={'paused': True})).status_code == 503
    finally:
        runner.cancel()
        await asyncio.gather(runner, return_exceptions=True)
        await server._cleanup()


@pytest.mark.asyncio
async def test_activity_returns_lightweight_summaries_and_full_selected_message():
    identifier = ObjectId()
    document = {'_id': identifier, 'project_id': 'project-a', 'host': 'example.test', 'path': '/', 'method': 'GET', 'status_code': 200, 'timestamp': '2026-11-30', 'request': {'url': 'http://example.test/', 'headers': {'cookie': 'sensitive'}, 'body': 'large'}, 'response': {'body': 'response-body'}}
    class Cursor:
        def sort(self, *args): return self
        def limit(self, value): return self
        def __iter__(self): return iter([document])
    class Collection:
        def find(self, query, projection): self.query = query; return Cursor()
        def find_one(self, query): return document if query['_id'] == identifier else None
    collection = Collection()
    class Factory:
        def traffic(self): return collection
    app = FastAPI(); app.include_router(routes.router)
    app.dependency_overrides[get_repository_factory] = Factory
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        listing = (await client.get('/proxy/activity?project_id=unassigned')).json()
        assert collection.query == {'project_id': None}
        assert 'body' not in listing[0]['request'] and 'headers' not in listing[0]['request']
        detail = (await client.get(f'/proxy/activity/{identifier}')).json()
        assert detail['response']['body'] == 'response-body' and detail['project_id'] == 'project-a'
        assert (await client.get('/proxy/activity/invalid')).status_code == 404


def test_console_routes_require_authentication_and_csrf(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    from awe_backend.auth import CSRF_HEADER, hash_password
    from awe_backend.main import create_app
    settings = Settings(auth_enabled=True, secret_key='isolated-proxy-console-auth-secret',
                        admin_password_hash=hash_password('proxy-console-fixture-password'), workspace_dir=tmp_path)
    monkeypatch.setattr(routes, '_call', lambda *args, **kwargs: {'settings': DEFAULTS, 'stats': {}})
    client = TestClient(create_app(settings))
    for path in ['/proxy/status', '/proxy/logs', '/proxy/activity', '/proxy/activity/page', '/proxy/pending']:
        assert client.get('/api/v1' + path).status_code == 401
    assert client.patch('/api/v1/proxy/settings', json={'paused': True}).status_code == 401
    login = client.post('/api/v1/auth/login', json={'username': 'admin', 'password': 'proxy-console-fixture-password'})
    assert login.status_code == 200
    assert client.patch('/api/v1/proxy/settings', json={'paused': True}).status_code == 403
    assert client.patch('/api/v1/proxy/settings', json={'paused': True}, headers={CSRF_HEADER: login.json()['csrf_token']}).status_code == 200


@pytest.mark.asyncio
async def test_activity_pages_are_bounded_filterable_and_stable_during_new_captures():
    import copy
    import re

    def document(number):
        return {'_id': ObjectId(f'{number:024x}'), 'project_id': 'alpha' if number % 2 else None,
                'host': 'literal[1].test', 'path': f'/capture/{number}', 'method': 'GET',
                'status_code': 200, 'timestamp': '2026-12-05T12:00:00Z',
                'request': {'url': f'https://literal[1].test/capture/{number}', 'body': 'large', 'headers': {'cookie': 'secret'}},
                'response': {'body': 'large-response', 'headers': {}}}

    def field(doc, name):
        value = doc
        for part in name.split('.'):
            value = value.get(part, {}) if isinstance(value, dict) else {}
        return value

    def matches(doc, query):
        for key, value in query.items():
            if key == '$or':
                if not any(matches(doc, clause) for clause in value): return False
            elif isinstance(value, dict) and '$lt' in value:
                if not doc[key] < value['$lt']: return False
            elif isinstance(value, dict) and '$regex' in value:
                if not re.search(value['$regex'], str(field(doc, key)), re.I): return False
            elif doc.get(key) != value:
                return False
        return True

    class Cursor:
        def __init__(self, docs): self.docs = docs
        def sort(self, key, direction): self.docs.sort(key=lambda doc: doc[key], reverse=direction == -1); return self
        def limit(self, value):
            assert value == 21
            self.docs = self.docs[:value]
            return self
        def __iter__(self): return iter(self.docs)

    class Collection:
        docs = [document(index) for index in range(1, 46)]
        def find(self, query, projection):
            self.query, self.projection = query, projection
            docs = [copy.deepcopy(doc) for doc in self.docs if matches(doc, query)]
            for doc in docs:
                for key in projection:
                    parent, child = key.split('.')
                    doc[parent].pop(child, None)
            return Cursor(docs)

    collection = Collection()
    class Factory:
        def traffic(self): return collection
    app = FastAPI(); app.include_router(routes.router)
    app.dependency_overrides[get_repository_factory] = Factory
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        first = (await client.get('/proxy/activity/page')).json()
        assert len(first['items']) == 20 and first['items'][0]['path'] == '/capture/45'
        assert 'body' not in first['items'][0]['request'] and 'headers' not in first['items'][0]['response']
        assert collection.projection == {'request.body': 0, 'request.headers': 0, 'response.body': 0, 'response.headers': 0}
        collection.docs.append(document(46))
        second = (await client.get('/proxy/activity/page', params={'before': first['next_cursor']})).json()
        third = (await client.get('/proxy/activity/page', params={'before': second['next_cursor']})).json()
        assert [len(page['items']) for page in (first, second, third)] == [20, 20, 5]
        assert len({item['id'] for page in (first, second, third) for item in page['items']}) == 45
        assert third['next_cursor'] is None
        filtered = (await client.get('/proxy/activity/page', params={'project_id': 'unassigned', 'search': '[1]'})).json()
        assert len(filtered['items']) == 20 and all(item['project_id'] is None for item in filtered['items'])
        assert collection.query['project_id'] is None
        assert (await client.get('/proxy/activity/page', params={'search': 'does-not-exist'})).json() == {'items': [], 'next_cursor': None}
        assert len((await client.get('/proxy/activity/page', params={'search': '200'})).json()['items']) == 20
        assert (await client.get('/proxy/activity/page', params={'search': '9' * 100})).json()['items'] == []
        assert (await client.get('/proxy/activity/page?before=invalid')).status_code == 400
