"""Authenticated global Docker terminal lifecycle and binary-safe PTY streaming."""
import asyncio
import base64
from contextlib import contextmanager
from functools import lru_cache
import secrets
import sys
from urllib.parse import quote

import anyio
import docker
from fastapi import APIRouter, Depends, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, model_validator
from egress.policy import RoutingUnavailable

from ..config import Settings, get_settings
from ..docker_terminals import DockerTerminals, TerminalConflict, TerminalNotFound
from ..session_service import check_origin

router = APIRouter(prefix='/docker/terminals', tags=['docker-terminals'])


@lru_cache
def _manager(settings_json):
    return DockerTerminals(Settings.model_validate_json(settings_json))


def get_docker_terminals(settings: Settings = Depends(get_settings)):
    return _manager(settings.model_dump_json())


class TerminalCreate(BaseModel):
    project_id: str = Field(default='', pattern=r'^(?:[a-z0-9]{16})?$')
    tool_key: str = Field(default='', max_length=100)
    image: str = Field(default='', max_length=500)

    @model_validator(mode='after')
    def source(self):
        if bool(self.tool_key) == bool(self.image): raise ValueError('Choose a tool or a local image')
        return self


class TerminalRename(BaseModel):
    label: str = Field(min_length=1, max_length=160)


@contextmanager
def errors():
    try: yield
    except RoutingUnavailable as error: raise HTTPException(503, str(error)) from error
    except TerminalNotFound as error: raise HTTPException(404, str(error)) from error
    except docker.errors.ImageNotFound as error: raise HTTPException(409, 'This image is not installed. Build or pull it before opening a terminal.') from error
    except docker.errors.NotFound as error: raise HTTPException(404, 'The terminal container was removed.') from error
    except PermissionError as error: raise HTTPException(403, str(error)) from error
    except TerminalConflict as error: raise HTTPException(409, str(error)) from error
    except ValueError as error: raise HTTPException(422, str(error)) from error
    except (OSError, docker.errors.DockerException) as error: raise HTTPException(503, 'Docker terminal unavailable: ' + str(error)[:500]) from error


@router.get('')
async def list_terminals(manager: DockerTerminals = Depends(get_docker_terminals)):
    with errors():
        await manager.start()
        return [manager.public(row) for row in sorted(manager.rows.values(), key=lambda item:item['created_at'], reverse=True)]


@router.post('', status_code=201)
async def create_terminal(payload: TerminalCreate, settings: Settings = Depends(get_settings), manager: DockerTerminals = Depends(get_docker_terminals)):
    if str(settings.legacy_src_dir) not in sys.path: sys.path.insert(0, str(settings.legacy_src_dir))
    from containers.tool_registry import TOOL_REGISTRY
    if payload.project_id:
        from .dependencies import get_project_store
        from ..projects import ProjectNotFoundError
        try: get_project_store(settings).project_dir(payload.project_id)
        except ProjectNotFoundError as error: raise HTTPException(404, 'Project not found') from error
    with errors():
        if payload.tool_key:
            tool = TOOL_REGISTRY.get(payload.tool_key)
            if tool is None: raise HTTPException(404, 'Tool not found')
            image, label, key = tool.image, tool.display_name, payload.tool_key
        else:
            from ..image_readiness import canonical_reference
            matches = [tool for tool in TOOL_REGISTRY.values() if canonical_reference(tool.image) == canonical_reference(payload.image)]
            if not matches: raise HTTPException(422, 'Choose a local image belonging to a registered tool')
            image, label, key = payload.image, matches[0].display_name, ''
        return await manager.create(image=image, label=label, tool_key=key, **({'project_id':payload.project_id} if payload.project_id else {}))


@router.get('/{sid}')
async def get_terminal(sid: str, manager: DockerTerminals = Depends(get_docker_terminals)):
    with errors():
        await manager.start()
        return manager.public(manager.get(sid))


@router.patch('/{sid}')
async def rename_terminal(sid: str, payload: TerminalRename, manager: DockerTerminals = Depends(get_docker_terminals)):
    with errors():
        await manager.start()
        label = payload.label.strip()
        if not label or any(ord(char) < 32 for char in label): raise ValueError('Give the terminal a name without control characters')
        row = manager.get(sid); row['label'] = label; manager._save(row)
        return manager.public(row)


@router.post('/{sid}/stop')
async def stop_terminal(sid: str, manager: DockerTerminals = Depends(get_docker_terminals)):
    with errors():
        await manager.start()
        return await manager.stop(sid)


@router.delete('/{sid}', status_code=204)
async def delete_terminal(sid: str, manager: DockerTerminals = Depends(get_docker_terminals)):
    with errors():
        await manager.start()
        await manager.delete(sid)


@router.get('/{sid}/transcript')
async def transcript(sid: str, manager: DockerTerminals = Depends(get_docker_terminals)):
    with errors():
        await manager.start()
        row = manager.get(sid)
        def chunks():
            cursor = 0
            while True:
                page = manager.output(sid, cursor)
                if page['cursor'] == cursor: break
                cursor = page['cursor']
                for frame in page['frames']: yield base64.b64decode(frame)
        return StreamingResponse(chunks(), media_type='application/octet-stream', headers={'Content-Disposition':f"attachment; filename*=UTF-8''{quote(row['label'], safe='')}.log", 'Cache-Control':'no-store'})


@router.websocket('/{sid}/stream')
async def attach(sid: str, websocket: WebSocket, manager: DockerTerminals = Depends(get_docker_terminals)):
    if not check_origin(websocket): await websocket.close(code=4403); return
    await manager.start()
    try:
        manager.get(sid)
        cursor = max(0, int(websocket.query_params.get('after', '0')))
    except (TerminalNotFound, ValueError): await websocket.close(code=4404); return
    await websocket.accept()
    owner = secrets.token_hex(12)
    manager.writers.setdefault(sid, owner)
    send_lock = asyncio.Lock()
    async def send(value):
        async with send_lock: await websocket.send_json(value)
    async def read():
        nonlocal cursor
        last_state = None
        while True:
            manager.writers.setdefault(sid, owner)
            page = await asyncio.to_thread(manager.output, sid, cursor)
            cursor = page['cursor']
            state = (page['session']['status'], page['session'].get('message'), page['session']['label'], manager.writers.get(sid) == owner)
            if page['frames'] or state != last_state:
                await send({**page, 'writable':manager.writers.get(sid) == owner})
                last_state = state
            await asyncio.sleep(.04 if page['frames'] else .15)
    async def receive():
        while True:
            raw = await websocket.receive_text()
            if len(raw) > 32000: await send({'type':'error', 'message':'Paste smaller blocks of text.'}); continue
            try:
                import json
                message = json.loads(raw)
                if not isinstance(message, dict): raise ValueError('Invalid terminal message')
                await manager.control(sid, owner, message)
            except (ValueError, TypeError, PermissionError, TerminalNotFound, docker.errors.DockerException) as error:
                await send({'type':'error', 'message':str(error)[:500]})
    tasks = [asyncio.create_task(read()), asyncio.create_task(receive())]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done: task.result()
    except (WebSocketDisconnect, TerminalNotFound, asyncio.CancelledError): pass
    finally:
        for task in tasks: task.cancel()
        with anyio.CancelScope(shield=True):
            await asyncio.gather(*tasks, return_exceptions=True)
            if manager.writers.get(sid) == owner: manager.writers.pop(sid, None)
            try: await websocket.close()
            except (RuntimeError, WebSocketDisconnect): pass
