"""Desktop-only service entrypoint. The server entrypoint remains unchanged."""
from __future__ import annotations
import asyncio
import json
import os
import secrets
import socket
from contextlib import contextmanager
from pathlib import Path
from fastapi import Request


class DesktopPortUnavailable(RuntimeError):
    pass


@contextmanager
def desktop_listener(port: int):
    """Reserve the configured port before starting any desktop services."""
    with socket.socket() as listener:
        if os.name == 'nt':
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            listener.bind(('127.0.0.1', port))
        except OSError as error:
            raise DesktopPortUnavailable(
                f'AWE cannot bind to 127.0.0.1:{port}: {error.strerror}. '
                'Close the application using this port, or set AWE_DESKTOP_PORT '
                'to another fixed port. AWE will not switch ports automatically.'
            ) from error
        yield listener


async def run():
    from .config import get_settings
    settings = get_settings()
    with desktop_listener(settings.desktop_port) as listener:
        await serve(settings, listener)


async def serve(settings, sock):
    import uvicorn
    from fastapi import HTTPException, Request
    from starlette.responses import JSONResponse, FileResponse
    from .main import create_app
    from .browser_proxy import BrowserProxy
    from .routes.dependencies import get_project_store
    from .routes.traffic_helpers import _host_in_project_scope
    from proxy.server import ProxyServer
    app = create_app(settings)
    app.state.mcp_endpoint = f'http://127.0.0.1:{settings.desktop_port}{settings.api_prefix}/mcp'
    token = os.environ['AWE_DESKTOP_TOKEN']
    contexts = {}
    proxy = ProxyServer(port=0, proxy_username=os.environ['AWE_PROXY_USERNAME'], proxy_password=os.environ['AWE_PROXY_PASSWORD'])
    app.state.interception_proxy = proxy
    proxy_task = asyncio.create_task(proxy.start())
    for _ in range(200):
        if proxy_task.done():
            await proxy_task
        if proxy._ready:
            break
        await asyncio.sleep(.05)
    else:
        raise RuntimeError('Proxy startup timed out')
    proxy_port = proxy._server.sockets[0].getsockname()[1]
    settings.proxy_control_port = proxy._control.port
    settings.browser_proxy_port = proxy_port
    settings.proxy_public_port = proxy_port
    settings.proxy_certificate_path = Path(proxy._ca.root_cert_path)

    class Guard:
        def __init__(self, wrapped): self.app = wrapped
        async def __call__(self, scope, receive, send):
            if scope['type'] in ('http', 'websocket') and scope.get('path', '').startswith('/api/') and scope.get('path') != settings.api_prefix + '/mcp':
                headers = dict(scope.get('headers', []))
                if not secrets.compare_digest(headers.get(b'x-awe-desktop-token', b''), token.encode()):
                    if scope['type'] == 'websocket':
                        await send({'type': 'websocket.close', 'code': 4401})
                    else:
                        await JSONResponse({'detail': 'Desktop authentication required'}, 401)(scope, receive, send)
                    return
            await self.app(scope, receive, send)

    @app.post('/api/v1/desktop/contexts/{project_id}/{context_id}')
    async def context(project_id: str, context_id: str, mode: str = 'direct', tab_id: str = ''):
        from egress import policy
        from .routes.routing import get_traffic_routing
        store = get_project_store(settings)
        directory = store.project_dir(project_id)
        if not __import__('re').fullmatch(r'[A-Za-z0-9_-]{1,80}', context_id): raise HTTPException(422, 'Invalid browser context')
        if mode not in {'tor','direct'}: raise HTTPException(422, 'Invalid browser routing mode')
        if tab_id:
            selected = policy.validate_scope(f'browser:{tab_id}')
            with policy.lock:
                value = policy.read(directory)
                if policy.selection(value, selected)['mode'] != mode: raise HTTPException(409, 'Browser routing changed; retry opening this tab.')
                policy.proxy_url(directory, selected)
                value.setdefault('scopes', {}).setdefault(selected, {'mode':mode, 'state':'ready'})
                get_traffic_routing(settings)._save(directory, **value)
        key = (project_id, context_id, mode)
        if key not in contexts:
            connector = BrowserProxy(project_id, '127.0.0.1', proxy_port, os.environ['AWE_PROXY_USERNAME'], os.environ['AWE_PROXY_PASSWORD'], f'browser-mode:{mode}')
            port = await connector.start()
            contexts[key] = (connector, port)
        return {'port': contexts[key][1], 'ca': proxy._ca.root_cert_path}

    @app.delete('/api/v1/desktop/contexts/{project_id}/{context_id}')
    async def close_context(project_id: str, context_id: str):
        for key in list(contexts):
            if key[:2] == (project_id, context_id):
                entry = contexts.pop(key)
                await entry[0].close()
        return {'ok': True}

    @app.post('/api/v1/desktop/scope/{project_id}')
    async def scope(project_id: str, request: Request):
        store = get_project_store(settings)
        project = store.get(project_id)
        url = (await request.json()).get('url', '')
        return {'in_scope': _host_in_project_scope(url, project.target, store.get_scope(project_id))}

    static = os.environ.get('AWE_DESKTOP_FRONTEND')
    if static:
        root = Path(static).resolve()
        @app.get('/{path:path}')
        async def assets(path: str):
            candidate = (root / path).resolve()
            if not candidate.is_relative_to(root): raise HTTPException(404)
            return FileResponse(candidate if candidate.is_file() else root / 'index.html')
    server = uvicorn.Server(uvicorn.Config(Guard(app), log_level='warning', lifespan='on'))
    print(json.dumps({'event': 'ready', 'port': sock.getsockname()[1], 'proxy_port': proxy_port, 'control_port': proxy._control.port}), flush=True)
    async def parent_lifetime():
        # EOF follows parent exit on every supported OS, including an abrupt
        # Electron crash. It avoids leaving authenticated sidecars orphaned.
        import sys
        await asyncio.to_thread(sys.stdin.buffer.read, 1)
        server.should_exit = True
    parent_task = asyncio.create_task(parent_lifetime())
    try:
        await server.serve(sockets=[sock])
    finally:
        parent_task.cancel()
        await asyncio.gather(parent_task, return_exceptions=True)
        for connector, _ in contexts.values(): await connector.close()
        await proxy.stop()
        proxy_task.cancel()
        await asyncio.gather(proxy_task, return_exceptions=True)


if __name__ == '__main__':
    try:
        asyncio.run(run())
    except DesktopPortUnavailable as error:
        print(json.dumps({'event': 'startup_error', 'message': str(error)}), flush=True)
        raise SystemExit(1)
