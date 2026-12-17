"""Scope enforcement at the interception gate and through real proxy/control sockets."""
import asyncio
import json
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import pytest
from fastapi import FastAPI

from awe_backend.config import Settings, get_settings
from awe_backend.projects import ProjectStore
from awe_backend.schemas import ProjectCreate, ScopeConfig
from awe_backend.routes import proxy as routes
from awe_backend.routes.dependencies import get_project_store
from proxy._intercept import InterceptGate, decision_body
from proxy._scope import ProjectScope, ProjectScopeSource


def rule(value, kind='domain', included=True):
    return {'value': value, 'entry_type': kind, 'in_scope': included}


@pytest.mark.parametrize('url,scope,expected', [
    ('http://example.test/', {}, True),
    ('https://sub.example.test/', {}, True),
    ('http://outside.test/', {}, False),
    ('http://example.test.evil/', {}, False),
    ('http://sub.example.test/', {'include_subdomains': False}, False),
    ('https://blocked.example.test/', {'entries': [rule('example.test'), rule('blocked.example.test', included=False)]}, False),
    ('https://a.b.example.test/', {'entries': [rule('*.example.test', 'wildcard')]}, True),
    ('https://example.test/', {'entries': [rule('*.example.test', 'wildcard')]}, True),
    ('https://other.test/', {'entries': [rule('^other\\.test$', 'regex')]}, True),
    ('https://other.test.evil/', {'entries': [rule('^other\\.test$', 'regex')]}, False),
    ('https://bad.example.test/', {'entries': [rule('example.test'), rule('^bad\\.', 'regex', False)]}, False),
    ('http://api.test:8080/Admin/one', {'entries': [rule('http://api.test:8080/Admin', 'url')]}, True),
    ('http://api.test:8080/admin/one', {'entries': [rule('http://api.test:8080/Admin', 'url')]}, False),
    ('https://api.test:8080/Admin', {'entries': [rule('http://api.test:8080/Admin', 'url')]}, False),
    ('http://api.test:8081/Admin', {'entries': [rule('http://api.test:8080/Admin', 'url')]}, False),
    ('http://api.test.evil:8080/Admin', {'entries': [rule('http://api.test:8080/Admin', 'url')]}, False),
    ('https://example.test/private', {'entries': [rule('example.test'), rule('https://example.test/private', 'url', False)]}, False),
    ('https://example.test/public', {'entries': [rule('example.test'), rule('https://example.test/private', 'url', False)]}, True),
    ('http://outside.test/', {'entries': [rule('[', 'regex')]}, False),
    ('https://api-one.example.test/', {'entries': [rule('api-*.example.test', 'wildcard')]}, True),
    ('https://other.example.test/', {'entries': [rule('api-*.example.test', 'wildcard')]}, False),
    ('https://nested.example.test/', {'entries': [rule('example.test', 'wildcard')], 'include_subdomains': False}, True),
    ('https://example.test/api?role=Member', {'entries': [rule('https://example.test/api?role=Member', 'url')]}, True),
    ('https://example.test/api?role=Guest', {'entries': [rule('https://example.test/api?role=Member', 'url')]}, False),
])
def test_scope_rules(url, scope, expected):
    assert ProjectScope('https://example.test', scope).matches(url) is expected


def test_ip_and_international_hosts():
    assert ProjectScope('::1', {}).matches('http://[0:0:0:0:0:0:0:1]/')
    assert ProjectScope('bücher.test', {}).matches('https://xn--bcher-kva.test/')


def write_project(directory, entries=None):
    directory.mkdir(exist_ok=True)
    (directory / '.awe-project.json').write_text(json.dumps({'id': 'project', 'target': 'example.test'}))
    (directory / '.awe-scope.json').write_text(json.dumps({'entries': entries or [], 'include_subdomains': True}))


def test_scope_source_reloads_changes_and_never_widens_on_missing_or_invalid_state(tmp_path):
    write_project(tmp_path)
    source = ProjectScopeSource('project', str(tmp_path))
    assert source.matches('https://example.test/private')
    (tmp_path / '.awe-scope.json').write_text(json.dumps({'entries': [rule('https://example.test/private', 'url', False)]}))
    assert not source.matches('https://example.test/private')
    assert source.matches('https://example.test/public')
    (tmp_path / '.awe-scope.json').write_text('{broken')
    assert not source.matches('https://example.test/public')
    (tmp_path / '.awe-project.json').unlink()
    assert not source.matches('https://example.test/public')


@pytest.mark.asyncio
async def test_gate_bypasses_outside_scope_and_other_projects_and_intersects_host_patterns(tmp_path):
    write_project(tmp_path)
    gate = InterceptGate()
    gate.set_enabled(True, in_scope_only=True, project_id='project', project_directory=str(tmp_path))
    headers, body = [('X-Fixture', 'one')], b'\xff\x00'
    for url, project_id in [('http://outside.test/', None), ('http://example.test/', 'other')]:
        result = await asyncio.wait_for(gate.maybe_intercept(urlsplit(url).hostname, 'POST', url, headers, body, project_id), .2)
        assert result['action'] == 'forward' and decision_body(result) == body
        assert gate.list_pending() == []
    waiting = asyncio.create_task(gate.maybe_intercept('example.test', 'POST', 'http://example.test/', headers, body))
    await asyncio.sleep(0)
    assert len(gate.list_pending()) == 1
    gate.set_enabled(True, ['^api\\.'], in_scope_only=True, project_id='project', project_directory=str(tmp_path))
    result = await asyncio.wait_for(waiting, 1)
    assert decision_body(result) == body
    result = await asyncio.wait_for(gate.maybe_intercept('example.test', 'GET', 'http://example.test/', [], b''), .2)
    assert result['action'] == 'forward'


@pytest.mark.asyncio
async def test_enabling_scope_releases_previously_queued_out_of_scope_requests(tmp_path):
    write_project(tmp_path)
    gate = InterceptGate(); gate.set_enabled(True)
    waiting = asyncio.create_task(gate.maybe_intercept('outside.test', 'POST', 'http://outside.test/', [('x-original', 'yes')], b'original'))
    await asyncio.sleep(0)
    assert len(gate.list_pending()) == 1
    gate.set_enabled(True, in_scope_only=True, project_id='project', project_directory=str(tmp_path))
    assert gate.list_pending() == []
    result = await asyncio.wait_for(waiting, 1)
    assert result['headers'] == [['x-original', 'yes']] and decision_body(result) == b'original'


@pytest.mark.asyncio
async def test_live_scope_edit_releases_waiting_request_without_any_ui_polling(tmp_path):
    write_project(tmp_path)
    gate = InterceptGate(); gate.set_enabled(True, in_scope_only=True, project_id='project', project_directory=str(tmp_path))
    waiting = asyncio.create_task(gate.maybe_intercept('example.test', 'POST', 'http://example.test/', [], b'original'))
    await asyncio.sleep(0)
    assert len(gate.list_pending()) == 1
    (tmp_path / '.awe-scope.json').write_text(json.dumps({'entries': [rule('example.test', included=False)]}))
    result = await asyncio.wait_for(waiting, 2)
    assert result['action'] == 'forward' and decision_body(result) == b'original'


@pytest.mark.asyncio
async def test_scope_filter_through_real_listener_and_control_api(monkeypatch, tmp_path):
    import proxy.server as server_module
    from proxy._models import ProxyResponse
    from test_proxy_console import traffic_store, websocket_store
    workspace = ProjectStore(tmp_path / 'workspace')
    project = workspace.create(ProjectCreate(name='Scoped', target='example.test'))
    monkeypatch.setenv('AWE_PROXY_CONTROL_HOST', '127.0.0.1'); monkeypatch.setenv('AWE_PROXY_CONTROL_PORT', '0')
    monkeypatch.setattr(server_module, '_CONTROL_PORT_FILE', tmp_path / 'control')
    monkeypatch.setattr(server_module, 'CertificateAuthority', lambda: None)
    monkeypatch.setattr(server_module, 'TrafficStore', traffic_store)
    monkeypatch.setattr(server_module, 'WSStore', websocket_store)
    class Upstream:
        async def request(self, *args): return ProxyResponse(200, 'OK', 'HTTP/1.1', [], b'forwarded')
        async def aclose(self): pass
    monkeypatch.setattr(server_module, 'UpstreamClient', lambda **kwargs: Upstream())
    server = server_module.ProxyServer(port=0, http3=False)
    runner = asyncio.create_task(server.start())
    while not server._server:
        if runner.done(): await runner
        await asyncio.sleep(.01)
    port = server._server.sockets[0].getsockname()[1]
    settings = Settings(legacy_src_dir=Path(__file__).resolve().parents[2] / 'src', proxy_control_host='127.0.0.1', proxy_control_port=server._control.port)
    app = FastAPI(); app.include_router(routes.router)
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_project_store] = lambda: workspace
    async def visit(host):
        reader, writer = await asyncio.open_connection('127.0.0.1', port)
        writer.write(f'GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n'.encode()); await writer.drain()
        try: return await asyncio.wait_for(reader.read(), 3)
        finally: writer.close(); await writer.wait_closed()
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
            response = await client.patch('/proxy/settings', json={'intercept_enabled': True, 'intercept_in_scope_only': True, 'intercept_project_id': project.id})
            assert response.status_code == 200, response.text
            assert response.json()['settings']['intercept_in_scope_only']
            assert 'intercept_project_directory' not in response.json()['settings']
            assert b'200 OK' in await visit('outside.test')
            waiting = asyncio.create_task(visit('example.test'))
            for _ in range(100):
                pending = (await client.get('/proxy/pending')).json()
                if pending: break
                await asyncio.sleep(.01)
            assert len(pending) == 1 and pending[0]['host'] == 'example.test'
            # Editing scope releases the original request without a UI decision.
            workspace.put_scope(project.id, ScopeConfig(entries=[rule('example.test', included=False)]))
            assert b'200 OK' in await waiting
            denied = await client.patch('/proxy/settings', json={'intercept_project_directory': '/tmp'})
            assert denied.status_code == 400
            denied = await client.patch('/proxy/settings', json={'intercept_project_id': 'missing-project'})
            assert denied.status_code == 404
            assert (await client.get('/proxy/status')).json()['settings']['intercept_project_id'] == project.id
            assert (await client.patch('/proxy/settings', json={'intercept_in_scope_only': False})).status_code == 200
            waiting = asyncio.create_task(visit('outside.test'))
            for _ in range(100):
                pending = (await client.get('/proxy/pending')).json()
                if pending: break
                await asyncio.sleep(.01)
            assert pending
            await client.patch('/proxy/settings', json={'intercept_enabled': False})
            assert b'200 OK' in await waiting
    finally:
        runner.cancel(); await asyncio.gather(runner, return_exceptions=True); await server._cleanup()


@pytest.mark.parametrize('scope', [
    {'include_subdomains': 'false'}, {'entries': {}},
    {'entries': [{'value': 'example.test', 'in_scope': 'false'}]},
    {'entries': [rule('example.test'), rule('[', 'regex', False)]},
])
def test_invalid_scope_never_widens_interception(tmp_path, scope):
    write_project(tmp_path)
    (tmp_path / '.awe-scope.json').write_text(json.dumps(scope))
    assert not ProjectScopeSource('project', str(tmp_path)).matches('https://example.test/')


@pytest.mark.parametrize('scoped', [False, True])
def test_project_intercept_api_resolves_scope_on_the_server(tmp_path, scoped):
    from unittest.mock import Mock
    from awe_backend.routes.testing import configure_intercept
    from awe_backend.schemas import InterceptConfig
    store = ProjectStore(tmp_path)
    project = store.create(ProjectCreate(name='Scoped', target='example.test'))
    control = Mock()
    configure_intercept(project.id, InterceptConfig(enabled=True, patterns=['example'], in_scope_only=scoped), store, control)
    payload = control.command.call_args.kwargs['settings']
    assert payload == {'intercept_enabled': True, 'intercept_patterns': ['example'], 'intercept_in_scope_only': scoped,
                       'intercept_project_id': project.id, 'intercept_project_directory': str(store.project_dir(project.id).resolve())}
    control.reset_mock()
    configure_intercept(project.id, InterceptConfig(enabled=False, patterns=[]), store, control)
    control.set_intercept.assert_called_once_with(False, [])
    control.command.assert_not_called()
