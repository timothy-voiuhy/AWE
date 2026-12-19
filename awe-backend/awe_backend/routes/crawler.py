"""Authenticated project crawler controls and lazily loaded crawl datasets."""
import asyncio
from pathlib import Path
import shutil
from typing import Literal

from cryptography.fernet import InvalidToken
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, Field

from ..config import Settings, get_settings
from ..crawler.manager import crawler_manager
from ..crawler.models import CrawlOptions, Action, http_url
from ..projects import ProjectNotFoundError
from .dependencies import get_project_store

router = APIRouter(prefix='/projects/{project_id}/crawler', tags=['crawler'])


def manager(settings: Settings = Depends(get_settings)): return crawler_manager(settings)


def checked(service, project_id, identifier=None):
    try:
        store = service.store(project_id)
        if identifier: store.get(identifier)
        return store
    except (KeyError, ProjectNotFoundError) as error: raise HTTPException(404, 'Crawl or project not found') from error
    except InvalidToken as error: raise HTTPException(409, 'Private crawl data uses a different AWE secret key') from error
    except ValueError as error: raise HTTPException(400, str(error)) from error


@router.get('/capabilities')
def capabilities(project_id: str, service=Depends(manager)):
    checked(service, project_id)
    binary = service.settings.crawler_browser_executable or shutil.which('chromium') or shutil.which('chromium-browser') or shutil.which('google-chrome')
    if not binary:
        try:
            import os
            root = Path(os.environ.get('PLAYWRIGHT_BROWSERS_PATH', str(Path.home()/'.cache'/'ms-playwright')))
            binary = next((str(path) for path in root.glob('chromium*/chrome-*/chrome') if path.is_file()), '')
        except OSError: binary = ''
    return {'http': True, 'browser':bool(binary), 'proxy_required':True, 'proxy_enabled':service.settings.browser_proxy_enabled,
            'browser_executable':str(binary or ''), 'message':'' if binary else 'Install Chromium or run python -m playwright install chromium for browser crawling.'}


@router.get('/runs')
def runs(project_id: str, service=Depends(manager)):
    try: return [run for run in checked(service, project_id).list() if not run.get('login_recorder')]
    except InvalidToken as error: raise HTTPException(409, 'Private crawl data uses a different AWE secret key') from error


class RecorderStart(BaseModel):
    url: str = Field(max_length=8192)
    dependency_hosts: list[str] = Field(default_factory=list,max_length=100)


class RecorderCommand(BaseModel):
    operation: Literal['pick','save','action'] = 'action'
    action: Action | None = None
    x: int = Field(default=0,ge=0,le=1100)
    y: int = Field(default=0,ge=0,le=700)


@router.post('/recorders',status_code=201)
async def record_login(project_id: str,payload: RecorderStart,service=Depends(manager)):
    await asyncio.to_thread(checked,service,project_id)
    try:return await service.record_login(project_id,http_url(payload.url),payload.dependency_hosts)
    except ValueError as error:raise HTTPException(422,str(error)) from error


@router.post('/recorders/{identifier}/command')
async def recorder_command(project_id:str,identifier:str,payload:RecorderCommand,service=Depends(manager)):
    await asyncio.to_thread(checked,service,project_id)
    try:
        recorder=service.recorder(project_id,identifier)
        command={'operation':payload.operation,'x':payload.x,'y':payload.y} if payload.operation!='action' else payload.action.model_dump() if payload.action else None
        if command is None:raise ValueError('An action is required')
        return await recorder.command(command)
    except KeyError as error:raise HTTPException(404,'Login recorder not found') from error
    except ValueError as error:raise HTTPException(422,str(error)) from error


@router.delete('/recorders/{identifier}',status_code=204)
async def close_recorder(project_id:str,identifier:str,service=Depends(manager)):
    await asyncio.to_thread(checked,service,project_id)
    try:
        recorder=service.recorder(project_id,identifier)
        await recorder.close();service.recorders.pop(identifier,None)
    except KeyError:pass


@router.post('/runs', status_code=201)
async def create(project_id: str, payload: CrawlOptions, service=Depends(manager)):
    try: return await service.create(project_id, payload)
    except ProjectNotFoundError as error: raise HTTPException(404, 'Project not found') from error
    except ValueError as error: raise HTTPException(422, str(error)) from error


@router.get('/compare')
def compare(project_id: str, left: str, right: str, service=Depends(manager)):
    checked(service, project_id, left); checked(service, project_id, right)
    return service.compare(project_id, left, right)


@router.get('/runs/{identifier}')
def get(project_id: str, identifier: str, service=Depends(manager)):
    return checked(service, project_id, identifier).get(identifier)


class Control(BaseModel):
    retry_uncertain: bool = False
    extra_requests: int = Field(default=0, ge=0, le=100000)
    extra_seconds: int = Field(default=0, ge=0, le=86400)
    extra_pages: int = Field(default=0, ge=0, le=100000)
    extra_storage_mb: int = Field(default=0, ge=0, le=4096)


@router.post('/runs/{identifier}/{action}')
async def control(project_id: str, identifier: str, action: Literal['pause','resume','cancel'], payload: Control = Control(), service=Depends(manager)):
    await asyncio.to_thread(checked, service, project_id, identifier)
    try: return await service.control(project_id, identifier, action, **payload.model_dump())
    except InvalidToken as error: raise HTTPException(409, 'Private crawl data uses a different AWE secret key') from error
    except ValueError as error: raise HTTPException(409, str(error)) from error


@router.delete('/runs/{identifier}', status_code=204)
def delete(project_id: str, identifier: str, service=Depends(manager)):
    store = checked(service, project_id, identifier)
    if any(entry['project_id'] == project_id for entry in service.active(project_id)):
        raise HTTPException(409, 'Pause or cancel active crawling before deleting saved crawl data')
    store.delete(identifier)
    for path in store.root.glob(identifier + '-*.png'): path.unlink(missing_ok=True)


@router.get('/runs/{identifier}/export')
def export(project_id: str, identifier: str, format: Literal['json','jsonl','har','urls'] = 'json', include_bodies: bool = True, service=Depends(manager)):
    checked(service, project_id, identifier)
    try: content, mime = service.export(project_id, identifier, format, include_bodies)
    except InvalidToken as error: raise HTTPException(409, 'Private crawl data uses a different AWE secret key') from error
    suffix = 'txt' if format == 'urls' else format
    return Response(content, media_type=mime, headers={'Content-Disposition':f'attachment; filename="crawl-{identifier}.{suffix}"',
                                                     'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff'})


@router.get('/runs/{identifier}/requests/{request_id}')
def request_detail(project_id: str, identifier: str, request_id: int, service=Depends(manager)):
    store = checked(service, project_id, identifier)
    try: return store.request_detail(identifier, request_id)
    except KeyError as error: raise HTTPException(404, 'Crawl request not found') from error
    except InvalidToken as error: raise HTTPException(409, 'Private crawl data uses a different AWE secret key') from error


@router.get('/runs/{identifier}/screenshots/{state_id}')
def screenshot(project_id: str, identifier: str, state_id: int, service=Depends(manager)):
    store = checked(service, project_id, identifier)
    path = store.root/f'{identifier}-{state_id}.png'
    if path.is_symlink() or not path.is_file(): raise HTTPException(404, 'Screenshot not found')
    return FileResponse(path, media_type='image/png', headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'})


@router.get('/runs/{identifier}/{dataset}')
def dataset(project_id: str, identifier: str, dataset: Literal['states','edges','requests','events','tasks'],
            offset: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=500), search: str = Query('', max_length=500),
            persona: int | None = Query(None, ge=0, le=7), service=Depends(manager)):
    store = checked(service, project_id, identifier)
    try: return store.page(identifier, dataset, offset, limit, search, persona)
    except InvalidToken as error: raise HTTPException(409, 'Private crawl data uses a different AWE secret key') from error
