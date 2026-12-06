import asyncio
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import docker
import httpx
import pytest

from awe_backend.config import Settings, get_settings
from awe_backend.projects import ProjectStore
from awe_backend.routing import TrafficRouting, RoutingConflict
from awe_backend.schemas import ProjectCreate, RepeaterRequest
from awe_backend.replay import HttpReplayService
from egress import policy
from egress.containers import options, validate_tool


@pytest.fixture
def projects(tmp_path):
    store = ProjectStore(tmp_path)
    return [store.project_dir(store.create(ProjectCreate(name=name)).id) for name in ("Alpha", "Beta")]


def save(directory, **value):
    (directory / policy.FILE).write_text(json.dumps(value))


def test_routing_is_project_scoped_persistent_and_fails_closed(projects):
    alpha, beta = projects
    assert policy.proxy_url(alpha) is None
    save(alpha, mode="tor", state="ready", proxy_url="socks5://127.0.0.1:9050")
    with policy.project(alpha):
        assert policy.proxy_url() == "socks5://127.0.0.1:9050"
        with policy.project(beta):
            assert policy.proxy_url() is None
        assert policy.proxy_url() is not None
    assert policy.proxy_url() is None
    for value in ({"mode":"tor", "state":"blocked"}, {"mode":"direct", "state":"switching"}, {"mode":"tor", "state":"ready"}):
        save(alpha, **value)
        with pytest.raises(policy.RoutingUnavailable):
            policy.proxy_url(alpha)
    (alpha / policy.FILE).write_text("{bad json")
    with pytest.raises(policy.RoutingUnavailable):
        policy.proxy_url(alpha)
    assert policy.proxy_url(beta) is None


@pytest.mark.asyncio
async def test_switch_blocks_new_requests_disconnects_streams_and_preserves_failure(projects, monkeypatch):
    alpha, beta = projects
    service = TrafficRouting(Settings(workspace_dir=alpha.parent))
    monkeypatch.setattr(service, "_gateway", lambda _id: {"container_id":"gateway", "proxy_url":"socks5://127.0.0.1:9050"})
    monkeypatch.setattr(service, "_stop", lambda _id: None)
    monkeypatch.setattr(service, "status", lambda directory: policy.read(directory))
    disconnected = []
    async def disconnect(project_id):
        assert policy.read(alpha)["state"] == "switching"
        with pytest.raises(policy.RoutingUnavailable):
            policy.proxy_url(alpha)
        assert policy.proxy_url(beta) is None
        disconnected.append(project_id)
    await service.change(alpha, "tor", disconnect, lambda: None)
    assert disconnected == [alpha.name]
    assert policy.read(alpha)["mode"] == "tor"
    with policy.activity(alpha):
        with pytest.raises(RoutingConflict):
            await service.change(alpha, "direct", disconnect, lambda: None)
    async def failed(_id):
        raise ConnectionError("Proxy unavailable")
    with pytest.raises(ConnectionError):
        await service.change(alpha, "direct", failed, lambda: None)
    assert policy.read(alpha)["state"] == "blocked"
    with pytest.raises(policy.RoutingUnavailable):
        policy.proxy_url(alpha)
    await service.change(alpha, "direct", disconnect, lambda: None)
    assert policy.proxy_url(alpha) is None


def test_tool_namespace_cannot_assume_tor_uid_or_join_another_projects_gateway(projects):
    alpha, _ = projects
    save(alpha, mode="tor", state="ready", container_id="gateway", proxy_url="socks5://127.0.0.1:9050")
    gateway = SimpleNamespace(id="gateway", status="running", attrs={"State":{"Health":{"Status":"healthy"}}},
        labels={"awe.tor.project":alpha.name,"awe.tor.owner":hashlib.sha256(str(alpha.parent).encode()).hexdigest()[:16]})
    client = SimpleNamespace(containers=SimpleNamespace(get=lambda _id: gateway))
    selected = options(alpha, client)
    assert selected == {"network_mode":"container:gateway", "cap_drop":["ALL"], "cap_add":["CHOWN","DAC_OVERRIDE","FOWNER"], "security_opt":["no-new-privileges:true"], "user":"0:0"}
    gateway.labels["awe.tor.project"] = "other-project"
    with pytest.raises(policy.RoutingUnavailable):
        options(alpha, client)
    gateway.status = "exited"
    with pytest.raises(policy.RoutingUnavailable):
        options(alpha, client)


def test_tor_tool_compatibility_requires_tcp_connect_scans(projects):
    alpha, beta = projects
    save(alpha, mode="tor", state="blocked")
    for key in ("shuffledns", "dnsx", "naabu"):
        with pytest.raises(policy.RoutingUnavailable): validate_tool(alpha, key, {})
        validate_tool(beta, key, {})
    for flags in ("-sS", "-sV", "-sT -Pn --unprivileged -sU", "-sT -Pn --unprivileged -O"):
        with pytest.raises(policy.RoutingUnavailable): validate_tool(alpha, "nmap", {"flags":flags})
    validate_tool(alpha, "nmap", {"flags":"-sT -Pn --unprivileged -sV"})


@pytest.mark.asyncio
async def test_repeater_proxy_http_and_raw_socket_send_names_through_socks(projects, monkeypatch):
    """A fake SOCKS server resolves a .invalid name; local DNS must never see it."""
    from proxy._upstream import UpstreamClient
    alpha, beta = projects
    received = []
    async def socks(reader, writer):
        try:
            version, count = await reader.readexactly(2)
            assert version == 5
            await reader.readexactly(count)
            writer.write(b"\x05\x00"); await writer.drain()
            header = await reader.readexactly(4)
            assert header == b"\x05\x01\x00\x03"
            length = (await reader.readexactly(1))[0]
            name = (await reader.readexactly(length)).decode()
            await reader.readexactly(2)
            received.append(name)
            writer.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50"); await writer.drain()
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\ntor"); await writer.drain()
        finally:
            writer.close(); await writer.wait_closed()
    server = await asyncio.start_server(socks, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    save(alpha, mode="tor", state="ready", proxy_url=f"socks5://127.0.0.1:{port}")
    monkeypatch.setenv("NO_PROXY", "*")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    upstream = UpstreamClient()
    try:
        with policy.project(alpha):
            response = await HttpReplayService().send(RepeaterRequest(method="GET", url="http://target.invalid/"))
            assert response.body == "tor"
            assert (await upstream.request("GET", "http://target.invalid/", [], b"")).body == b"tor"
            reader, writer = await policy.open_connection("target.invalid", 80)
            writer.write(b"GET / HTTP/1.1\r\nHost: target.invalid\r\n\r\n"); await writer.drain()
            assert (await reader.read()).endswith(b"tor")
            writer.close(); await writer.wait_closed()
        assert received == ["target.invalid"] * 3
        # Broken Tor cannot fall back to the fake endpoint or environment proxy.
        server.close(); await server.wait_closed()
        with policy.project(alpha), pytest.raises(httpx.HTTPError):
            await HttpReplayService().send(RepeaterRequest(method="GET", url="http://target.invalid/"))
    finally:
        server.close(); await server.wait_closed()
        await upstream.aclose()


def test_gateway_restart_interruption_is_recoverable_and_direct_status_needs_no_docker(projects):
    alpha, _ = projects
    service = TrafficRouting(Settings(workspace_dir=alpha.parent), client_factory=lambda: (_ for _ in ()).throw(docker.errors.DockerException("offline")))
    assert service.status(alpha)["mode"] == "direct"
    save(alpha, mode="tor", state="switching")
    assert service.status(alpha)["state"] == "blocked"
    save(alpha, mode="tor", state="ready", container_id="gone")
    assert service.status(alpha)["state"] == "blocked"
    service.reconcile()
    assert policy.read(alpha)["state"] == "blocked"


def test_api_modes_and_middleware_block_test_requests_without_affecting_other_projects(projects, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from awe_backend.routing_middleware import ProjectRoutingMiddleware
    from awe_backend.routes import routing
    from awe_backend.routes.dependencies import get_project_store, get_proxy_control, get_docker_operation_manager, get_terminal_manager
    alpha, beta = projects
    settings = Settings(workspace_dir=alpha.parent)
    store = ProjectStore(alpha.parent)
    gateway = SimpleNamespace(id="gateway", status="running", attrs={"State":{"Health":{"Status":"healthy"}}},
        labels={"awe.tor.owner":hashlib.sha256(str(alpha.parent).encode()).hexdigest()[:16], "awe.tor.project":alpha.name})
    client = SimpleNamespace(containers=SimpleNamespace(get=lambda _id: gateway, list=lambda **_kwargs: []), close=lambda: None)
    service = TrafficRouting(settings, client_factory=lambda: client)
    monkeypatch.setattr(service, "_gateway", lambda _id: {"container_id":"gateway", "proxy_url":"socks5://127.0.0.1:9050"})
    monkeypatch.setattr(service, "_stop", lambda _id: None)
    calls = []
    def command(action, **values):
        assert policy.read(alpha)["state"] == "switching"
        calls.append((action, values))
    async def disconnect(project_id, selected_scope=''):
        if selected_scope:
            assert policy.selection(policy.read(alpha),selected_scope)['state'] == 'switching'
        else:
            command('disconnect_project', project_id=project_id)
    app = FastAPI()
    app.add_middleware(ProjectRoutingMiddleware, workspace=alpha.parent, api_prefix="/api/v1")
    app.include_router(routing.router, prefix="/api/v1")
    app.dependency_overrides.update({get_settings: lambda: settings, get_project_store: lambda: store,
        routing.get_traffic_routing: lambda: service, routing.get_routing_disconnect: lambda: disconnect,
        get_docker_operation_manager: lambda: SimpleNamespace(recent_tool_runs=lambda **kwargs: []),
        get_terminal_manager: lambda: SimpleNamespace(sessions={})})
    @app.get('/api/v1/projects/{project_id}/probe')
    async def probe(project_id):
        return {"proxy":policy.proxy_url()}
    with TestClient(app) as browser:
        path = f'/api/v1/projects/{alpha.name}/routing'
        assert browser.get(path).json()["mode"] == "direct"
        assert browser.put(path, json={"mode":"invalid"}).status_code == 422
        reply = browser.put(path, json={"mode":"tor"})
        assert reply.status_code == 200 and reply.json()["mode"] == "tor"
        assert set(reply.json()) == {"mode", "state", "message"}
        assert calls == [("disconnect_project", {"project_id":alpha.name})]
        assert browser.get(f'/api/v1/projects/{beta.name}/probe').json() == {"proxy":None}
        save(alpha, mode="tor", state="blocked")
        assert browser.get(f'/api/v1/projects/{alpha.name}/probe').status_code == 503
        assert browser.put(path, json={"mode":"direct"}).status_code == 200
        assert browser.get(f'/api/v1/projects/{alpha.name}/probe').json() == {"proxy":None}
        assert browser.get('/api/v1/projects/0000000000000000/routing').status_code == 404
        assert browser.put(path+'?scope=graphql',json={'mode':'tor'}).status_code == 200
        assert browser.get(f'/api/v1/projects/{alpha.name}/probe',headers={'X-AWE-Routing-Scope':'graphql'}).json()['proxy']
        assert browser.get(f'/api/v1/projects/{alpha.name}/probe',headers={'X-AWE-Routing-Scope':'jwt'}).json() == {'proxy':None}
        preferences = browser.get(path+'/preferences').json()
        assert preferences['scopes']['graphql'] == 'tor' and preferences['mode'] == 'direct'
        assert browser.put(path+'?scope=graphql',json={'mode':'inherit'}).status_code == 200
        assert browser.get(path+'?scope=../../bad').status_code == 422


@pytest.mark.asyncio
async def test_proxy_mode_switch_closes_only_affected_project_streams():
    from proxy.server import ProxyServer
    from unittest.mock import AsyncMock
    alpha = asyncio.create_task(asyncio.Event().wait())
    beta = asyncio.create_task(asyncio.Event().wait())
    server = ProxyServer.__new__(ProxyServer)
    server._handlers = {alpha: SimpleNamespace(_project_id="alpha"), beta: SimpleNamespace(_project_id="beta")}
    server._upstream = SimpleNamespace(close_project=AsyncMock())
    try:
        assert await server.disconnect_project("alpha") == 1
        assert alpha.cancelled() and not beta.done()
        server._upstream.close_project.assert_awaited_once_with('alpha')
    finally:
        beta.cancel()
        await asyncio.gather(alpha, beta, return_exceptions=True)


def test_external_proxy_project_username_requires_the_real_password():
    import base64
    from proxy._handler import _proxy_credentials_match
    def header(user, password):
        return [("Proxy-Authorization", "Basic " + base64.b64encode(f'{user}:{password}'.encode()).decode())]
    assert _proxy_credentials_match(header('user/aaaaaaaaaaaaaaaa', 'secret'), 'user', 'secret')
    assert not _proxy_credentials_match(header('user/aaaaaaaaaaaaaaaa', 'wrong'), 'user', 'secret')
    assert not _proxy_credentials_match(header('user/../../bad', 'secret'), 'user', 'secret')


@pytest.mark.asyncio
async def test_tab_overrides_keep_gateway_alive_and_do_not_block_unrelated_requests(projects, monkeypatch):
    directory, _ = projects
    service = TrafficRouting(Settings(workspace_dir=directory.parent))
    stopped = []
    monkeypatch.setattr(service, '_gateway', lambda project_id: {'container_id':'gateway','proxy_url':'socks5://127.0.0.1:9050'})
    monkeypatch.setattr(service, '_stop', lambda project_id: stopped.append(project_id))
    monkeypatch.setattr(service, 'status', lambda path, scope='': policy.selection(policy.read(path), scope))
    async def disconnect(project_id): pass
    await service.change(directory, 'tor', disconnect, lambda:None, 'repeater:one')
    assert policy.proxy_url(directory,'repeater:one') is not None
    assert policy.proxy_url(directory,'repeater:two') is None
    assert policy.proxy_url(directory,'graphql') is None
    await service.change(directory, 'direct', disconnect, lambda:None)
    assert not stopped and policy.proxy_url(directory,'repeater:one')
    with policy.project(directory), policy.scope('graphql'), policy.activity():
        await service.change(directory, 'tor', disconnect, lambda:None, 'intruder')
        with pytest.raises(RoutingConflict):
            await service.change(directory, 'tor', disconnect, lambda:None, 'graphql')
    await service.change(directory, 'direct', disconnect, lambda:None, 'repeater:one')
    assert not stopped
    await service.change(directory, 'inherit', disconnect, lambda:None, 'intruder')
    assert stopped == [directory.name]
    assert 'intruder' not in policy.read(directory)['scopes']


@pytest.mark.asyncio
@pytest.mark.parametrize('pending_scope,conflicting_scope', [
    ('browser:one', ''), ('browser:one', 'browser'),
    ('browser', 'browser:one'), ('', 'browser:one'),
])
async def test_overlapping_route_changes_are_serialized(projects, monkeypatch, pending_scope, conflicting_scope):
    directory, _ = projects
    service = TrafficRouting(Settings(workspace_dir=directory.parent))
    monkeypatch.setattr(service, '_stop', lambda project_id: None)
    monkeypatch.setattr(service, 'status', lambda path, scope='': policy.selection(policy.read(path), scope))
    entered, release = asyncio.Event(), asyncio.Event()
    async def paused_disconnect(project_id):
        entered.set()
        await release.wait()
    async def disconnect(project_id): pass
    pending = asyncio.create_task(service.change(directory, 'direct', paused_disconnect, lambda:None, pending_scope))
    try:
        await asyncio.wait_for(entered.wait(), 1)
        with pytest.raises(RoutingConflict):
            await service.change(directory, 'direct', disconnect, lambda:None, conflicting_scope)
        if pending_scope:
            # Independent controls remain usable while another route switches.
            await service.change(directory, 'direct', disconnect, lambda:None, 'graphql')
    finally:
        release.set()
        await pending
    assert not service.changes


def test_scope_fallback_and_direct_override_survive_tor_failure(projects):
    directory, _ = projects
    save(directory, mode='tor', state='blocked', gateway_state='blocked', scopes={
        'repeater':{'mode':'direct','state':'ready'},
        'repeater:one':{'mode':'tor','state':'ready'},
        'graphql':{'mode':'direct','state':'ready'},
    })
    assert policy.proxy_url(directory,'repeater:two') is None
    assert policy.proxy_url(directory,'graphql') is None
    with pytest.raises(policy.RoutingUnavailable): policy.proxy_url(directory,'repeater:one')
    with pytest.raises(policy.RoutingUnavailable): policy.proxy_url(directory,'jwt')


@pytest.mark.asyncio
async def test_proxy_disconnect_aborts_stalled_tls_and_keeps_other_tabs_connected():
    from proxy.server import ProxyServer
    from unittest.mock import AsyncMock
    aborted = []
    task_one = asyncio.create_task(asyncio.Event().wait())
    task_two = asyncio.create_task(asyncio.Event().wait())
    server = ProxyServer.__new__(ProxyServer)
    server._upstream = SimpleNamespace(close_project=AsyncMock())
    server._handlers = {
        task_one:SimpleNamespace(_project_id='project',_routing_scope='browser:one',_writer=SimpleNamespace(transport=SimpleNamespace(abort=lambda:aborted.append('one')))),
        task_two:SimpleNamespace(_project_id='project',_routing_scope='browser:two',_writer=SimpleNamespace(transport=SimpleNamespace(abort=lambda:aborted.append('two')))),
    }
    try:
        assert await asyncio.wait_for(server.disconnect_project('project','browser:one'),1) == 1
        assert aborted == ['one'] and not task_two.done()
        server._upstream.close_project.assert_awaited_once_with('project','browser:one')
    finally:
        task_two.cancel()
        await asyncio.gather(task_one,task_two,return_exceptions=True)


@pytest.mark.asyncio
async def test_handler_tls_shutdown_has_a_deadline():
    from proxy._handler import ConnectionHandler
    aborted = []
    class Writer:
        transport = SimpleNamespace(abort=lambda:aborted.append(True))
        def close(self): pass
        async def wait_closed(self): await asyncio.Event().wait()
    reader = asyncio.StreamReader(); reader.feed_eof()
    handler = ConnectionHandler(reader,Writer(),None,None,None)
    await asyncio.wait_for(handler.handle(),2)
    assert aborted == [True]


def test_image_scopes_are_stable_and_independent(projects):
    from egress.containers import image_scope
    directory, _ = projects
    first, second = image_scope('awe/first'), image_scope('awe/second')
    assert first == image_scope('awe/first:latest')
    assert first == image_scope('docker.io/awe/first:latest')
    assert image_scope('python') == image_scope('index.docker.io/library/python:latest')
    assert first != second
    save(directory, mode='direct', state='ready', gateway_state='ready', proxy_url='socks5://127.0.0.1:9050',scopes={first:{'mode':'tor','state':'ready'}})
    assert policy.proxy_url(directory,first)
    assert policy.proxy_url(directory,second) is None


def test_exports_keep_tool_choices_without_live_endpoints_or_closed_tab_ids():
    value = policy.portable({'mode':'direct','state':'ready','proxy_url':'socks5://private:9050','container_id':'live',
        'scopes':{'jwt':{'mode':'tor'},'graphql':{'mode':'direct'},'docker:aW1hZ2U':{'mode':'tor'},'browser:temporary':{'mode':'tor'},'repeater:temporary':{'mode':'tor'}}})
    assert value['mode'] == 'direct' and value['state'] == 'ready'
    assert value['gateway_state'] == 'blocked'
    assert set(value['scopes']) == {'jwt','graphql','docker:aW1hZ2U'}
    assert 'container_id' not in value and 'proxy_url' not in value


@pytest.mark.asyncio
async def test_desktop_routing_uses_in_process_proxy_and_other_tools_do_not_need_proxy_ipc(tmp_path, monkeypatch):
    from fastapi import Request
    from unittest.mock import AsyncMock
    from awe_backend.routes.routing import get_routing_disconnect
    local = SimpleNamespace(disconnect_project=AsyncMock())
    request = Request({'type':'http','app':SimpleNamespace(state=SimpleNamespace(interception_proxy=local))})
    monkeypatch.setattr('awe_backend.routes.routing.get_proxy_control',lambda *_: (_ for _ in ()).throw(AssertionError('Must not use TCP control IPC')))
    disconnect = get_routing_disconnect(request,Settings(workspace_dir=tmp_path))
    await disconnect('project','browser:one')
    local.disconnect_project.assert_awaited_once_with('project','browser:one')
    await disconnect('project','graphql')
    assert local.disconnect_project.await_count == 1
