import asyncio
from contextlib import asynccontextmanager
import json
from types import SimpleNamespace

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest
from starlette.websockets import WebSocketDisconnect

from awe_backend.projects import ProjectStore
from awe_backend.routes.dependencies import get_project_store
from awe_backend.routes.websocket_live import router
from awe_backend.schemas import ProjectCreate
from egress import policy


def test_live_websocket_bridge_routes_binary_and_text_and_rejects_unsafe_connections(tmp_path, monkeypatch):
    store = ProjectStore(tmp_path)
    project = store.create(ProjectCreate(name='WebSocket route', target='http://target.invalid'))
    directory = store.project_dir(project.id)
    (directory / policy.FILE).write_text(json.dumps({'mode':'tor','state':'ready','proxy_url':'socks5://127.0.0.1:9050'}))
    sockets, calls = [], []
    async def socket_for(host, port):
        assert policy.proxy_url() == 'socks5://127.0.0.1:9050'
        assert (host, port) == ('target.invalid', 80)
        sock = SimpleNamespace(close=lambda: None)
        sockets.append(sock)
        return sock
    class Echo:
        def __init__(self): self.queue = asyncio.Queue()
        async def send(self, value): await self.queue.put(value)
        def __aiter__(self): return self
        async def __anext__(self): return await self.queue.get()
    @asynccontextmanager
    async def connect(url, **options):
        calls.append((url, options))
        assert options['sock'] is sockets[-1]
        yield Echo()
    monkeypatch.setattr(policy, 'socket_for', socket_for)
    monkeypatch.setattr('awe_backend.routes.websocket_live.websockets.connect', connect)
    app = FastAPI(); app.include_router(router, prefix='/api/v1')
    app.dependency_overrides[get_project_store] = lambda: store
    path = f'/api/v1/projects/{project.id}/websockets/live'
    with TestClient(app) as client:
        with pytest.raises(WebSocketDisconnect) as denied:
            with client.websocket_connect(path): pass
        assert denied.value.code == 4403
        with client.websocket_connect(path, headers={'origin':'http://testserver'}) as ws:
            ws.send_json({'url':'ws://target.invalid/socket'})
            assert ws.receive_json() == {'type':'ready'}
            assert policy.active.get(directory) == 1
            ws.send_text('hello'); assert ws.receive_text() == 'hello'
            ws.send_bytes(b'\x00\x01\xff'); assert ws.receive_bytes() == b'\x00\x01\xff'
        assert directory not in policy.active
        assert len(calls) == 1 and calls[0][0] == 'ws://target.invalid/socket'
        with client.websocket_connect(path, headers={'origin':'http://testserver'}) as ws:
            ws.send_json({'url':'ws://outside.invalid/socket'})
            assert 'outside the project scope' in ws.receive_json()['message']
        assert len(calls) == 1
        (directory / policy.FILE).write_text(json.dumps({'mode':'tor','state':'blocked'}))
        with client.websocket_connect(path, headers={'origin':'http://testserver'}) as ws:
            ws.send_json({'url':'ws://target.invalid/socket'})
            assert ws.receive_json()['type'] == 'error'
        assert len(calls) == 1


@pytest.mark.asyncio
async def test_real_websocket_client_uses_socks_remote_name_resolution(tmp_path):
    import websockets
    from awe_backend.testing_services import WebSocketClientService
    seen, tasks = [], set()
    async def echo(connection):
        async for value in connection:
            await connection.send(value)
    async def socks(reader, writer):
        upstream = None
        pumps = []
        try:
            version, count = await reader.readexactly(2)
            assert version == 5
            await reader.readexactly(count)
            writer.write(b'\x05\x00'); await writer.drain()
            assert await reader.readexactly(4) == b'\x05\x01\x00\x03'
            size = (await reader.readexactly(1))[0]
            seen.append((await reader.readexactly(size)).decode())
            port = int.from_bytes(await reader.readexactly(2), 'big')
            remote, upstream = await asyncio.open_connection('127.0.0.1', port)
            writer.write(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50'); await writer.drain()
            async def pipe(source, destination):
                while data := await source.read(65536):
                    destination.write(data); await destination.drain()
            pumps = [asyncio.create_task(pipe(reader, upstream)), asyncio.create_task(pipe(remote, writer))]
            await asyncio.wait(pumps, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in pumps: task.cancel()
            await asyncio.gather(*pumps, return_exceptions=True)
            writer.close(); await writer.wait_closed()
            if upstream: upstream.close(); await upstream.wait_closed()
    def accept(reader, writer):
        task = asyncio.create_task(socks(reader, writer)); tasks.add(task); task.add_done_callback(tasks.discard)
    server = await asyncio.start_server(accept, '127.0.0.1', 0)
    try:
        async with websockets.serve(echo, '127.0.0.1', 0) as destination:
            port = destination.sockets[0].getsockname()[1]
            (tmp_path / policy.FILE).write_text(json.dumps({'mode':'tor','state':'ready','proxy_url':f'socks5://127.0.0.1:{server.sockets[0].getsockname()[1]}'}))
            with policy.project(tmp_path):
                assert await WebSocketClientService().send(f'ws://target.invalid:{port}/socket', 'through-tor-route') == 'through-tor-route'
            assert seen == ['target.invalid']
    finally:
        server.close(); await server.wait_closed()
        await asyncio.gather(*tasks, return_exceptions=True)
