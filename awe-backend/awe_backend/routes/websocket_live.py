"""Persistent manual WebSocket testing through the project's outbound route."""
import asyncio
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, WebSocket, WebSocketDisconnect
import websockets

from egress import policy
from ..projects import ProjectNotFoundError
from ..session_service import check_origin
from .dependencies import get_project_store
from .traffic_helpers import _host_in_project_scope

router = APIRouter()


@router.websocket("/projects/{project_id}/websockets/live")
async def live_websocket(project_id: str, websocket: WebSocket, store=Depends(get_project_store)):
    if not check_origin(websocket):
        await websocket.close(code=4403)
        return
    try:
        directory = store.project_dir(project_id)
        project, scope = store.get(project_id), store.get_scope(project_id)
    except ProjectNotFoundError:
        await websocket.close(code=4404)
        return
    await websocket.accept()
    sock, tasks, ready = None, [], False
    try:
        with policy.project(directory), policy.activity(directory):
            initial = await asyncio.wait_for(websocket.receive_json(), 10)
            url = initial.get("url", "")
            if not isinstance(url, str) or len(url) > 4096 or any(ord(char) < 32 for char in url):
                raise ValueError("Invalid WebSocket URL")
            target = urlsplit(url)
            if target.scheme not in {"ws", "wss"} or not target.hostname or target.username or target.password:
                raise ValueError("Use a ws:// or wss:// URL without embedded credentials.")
            http_url = ("https" if target.scheme == "wss" else "http") + url[url.index(":"):]
            if not _host_in_project_scope(http_url, project.target, scope):
                raise ValueError("WebSocket URL is outside the project scope")
            sock = await policy.socket_for(target.hostname, target.port or (443 if target.scheme == "wss" else 80))
            options = {"sock": sock} if sock else {}
            if int(websockets.__version__.split(".")[0]) >= 15:
                options["proxy"] = None
            async with websockets.connect(url, open_timeout=30, close_timeout=5, max_size=2_000_000, **options) as upstream:
                await websocket.send_json({"type": "ready"})
                ready = True
                async def outgoing():
                    while True:
                        message = await websocket.receive()
                        if message["type"] == "websocket.disconnect":
                            return
                        value = message.get("bytes") if message.get("bytes") is not None else message.get("text", "")
                        if len(value) > 2_000_000:
                            raise ValueError("WebSocket payload exceeds 2 MB")
                        await upstream.send(value)
                async def incoming():
                    async for value in upstream:
                        if isinstance(value, bytes):
                            await websocket.send_bytes(value)
                        else:
                            await websocket.send_text(value)
                tasks = [asyncio.create_task(outgoing()), asyncio.create_task(incoming())]
                done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                for task in tasks:
                    if task not in done:
                        task.cancel()
                for task in done:
                    task.result()
                await websocket.close(code=1000)
    except WebSocketDisconnect:
        pass
    except Exception as error:
        try:
            if not ready:
                await websocket.send_json({"type": "error", "message": str(error)[:300]})
            await websocket.close(code=1011, reason=str(error)[:100])
        except RuntimeError:
            pass
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        if sock:
            sock.close()
