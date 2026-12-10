"""SSE history, manual streams and project-owned event interception."""
import asyncio
import json
from typing import Literal

from bson import ObjectId
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from pymongo.errors import PyMongoError

from ..config import get_settings
from ..projects import ProjectNotFoundError
from ..sse_sessions import SSESessionInput, SSESessionManager
from .dependencies import get_project_store, get_repository_factory, get_proxy_control
from .traffic_helpers import _host_in_project_scope, _traffic_project_query

router = APIRouter(prefix='/projects/{project_id}/sse', tags=['sse'])


def manager(request: Request, settings=Depends(get_settings)):
    if not hasattr(request.app.state, 'sse_sessions'): request.app.state.sse_sessions = SSESessionManager(settings)
    return request.app.state.sse_sessions


def project_scope(store, project_id):
    try: return store.get(project_id), store.get_scope(project_id)
    except ProjectNotFoundError as cause: raise HTTPException(404, 'Project not found') from cause


def public(row):
    return {('id' if key == '_id' else key): str(value) if key == '_id' else value for key, value in row.items() if key != 'expires_at'}


def connection(store, factory, project_id, identifier, write=False):
    project, scope = project_scope(store, project_id)
    if not ObjectId.is_valid(identifier): raise HTTPException(404, 'SSE connection not found')
    try: row = factory.websocket_db().sse_connections.find_one({'_id': ObjectId(identifier)})
    except PyMongoError as cause: raise HTTPException(503, 'SSE capture database unavailable') from cause
    owned = row and (row.get('project_id') == project_id if row.get('project_id') else not write and _host_in_project_scope(row.get('url',''), project.target, scope))
    if not owned: raise HTTPException(404, 'SSE connection not found in this project')
    return row


@router.get('/connections')
def list_sse_connections(project_id: str, limit: int = Query(100, ge=1, le=500), store=Depends(get_project_store), factory=Depends(get_repository_factory)):
    project, scope = project_scope(store, project_id)
    try:
        rows = factory.websocket_db().sse_connections.find(_traffic_project_query(project_id, project.target, scope)).sort('opened_at', -1)
        result = []
        for row in rows:
            if row.get('project_id') == project_id or not row.get('project_id') and _host_in_project_scope(row.get('url',''), project.target, scope):
                result.append({k:v for k,v in public(row).items() if k not in {'request_headers','request_body_b64','response_headers'}})
            if len(result) >= limit: break
        return result
    except PyMongoError as cause: raise HTTPException(503, 'SSE capture database unavailable') from cause


@router.get('/connections/{connection_id}')
def get_sse_connection(project_id: str, connection_id: str, store=Depends(get_project_store), factory=Depends(get_repository_factory)):
    try: return public(connection(store, factory, project_id, connection_id))
    except PyMongoError as cause: raise HTTPException(503, 'SSE capture database unavailable') from cause


@router.get('/connections/{connection_id}/events')
def list_sse_events(project_id: str, connection_id: str, after: int = Query(0, ge=0), before: int | None = Query(None, ge=1), tail: bool = False, limit: int = Query(200, ge=1, le=500), store=Depends(get_project_store), factory=Depends(get_repository_factory)):
    try:
        connection(store, factory, project_id, connection_id)
        descending = tail or before is not None
        predicate = {'$lt': before} if before is not None else {'$gt': after}
        rows = list(factory.websocket_db().sse_events.find({'connection_id': connection_id, 'sequence': predicate}).sort('sequence', -1 if descending else 1).limit(limit + 1))
        page = rows[:limit]
        if descending: page.reverse()
        return {'items': [public(row) for row in page],
                'next_after': page[-1]['sequence'] if page and len(rows)>limit and not descending else None,
                'next_before': page[0]['sequence'] if page and len(rows)>limit and descending else None,
                'cursor': page[-1]['sequence'] if page else after}
    except PyMongoError as cause: raise HTTPException(503, 'SSE capture database unavailable') from cause


@router.get('/connections/{connection_id}/export')
def export_sse_events(project_id: str, connection_id: str, store=Depends(get_project_store), factory=Depends(get_repository_factory)):
    try:
        metadata = public(connection(store, factory, project_id, connection_id))
        rows = factory.websocket_db().sse_events.find({'connection_id': connection_id}).sort('sequence', 1).limit(10000)
        # Stream bounded NDJSON records rather than collecting a long-lived body.
        from starlette.responses import StreamingResponse
        def lines():
            yield json.dumps({'type':'connection', **metadata}, ensure_ascii=False) + '\n'
            for row in rows: yield json.dumps({'type':'event', **public(row)}, ensure_ascii=False) + '\n'
        return StreamingResponse(lines(), media_type='application/x-ndjson', headers={'Content-Disposition': f'attachment; filename="sse-{connection_id}.ndjson"', 'Cache-Control':'no-store'})
    except PyMongoError as cause: raise HTTPException(503, 'SSE capture database unavailable') from cause


@router.post('/sessions', status_code=201)
async def create_sse_session(project_id: str, payload: SSESessionInput, store=Depends(get_project_store), service=Depends(manager)):
    project, scope = project_scope(store, project_id)
    try: return service.start(project_id, store.project_dir(project_id), payload, lambda url: _host_in_project_scope(url, store.get(project_id).target, store.get_scope(project_id)))
    except PermissionError as cause: raise HTTPException(403, str(cause)) from cause
    except ValueError as cause: raise HTTPException(422, str(cause)) from cause


async def control(settings, service, project_id, identifier, operation, payload):
    try: return await service.command(identifier, project_id, operation, **payload)
    except KeyError: pass
    except ValueError as cause: raise HTTPException(409, str(cause)) from cause
    try:
        def command():
            proxy = get_proxy_control(settings)
            return proxy.command('sse', connection_id=identifier, project_id=project_id, operation=operation, payload=payload)
        return await asyncio.to_thread(command)
    except (OSError, ConnectionError, ValueError) as cause:
        if operation == 'status': return {'active': False, 'intercept_enabled': False, 'pending': None}
        raise HTTPException(409, 'SSE stream is no longer active, or the event decision expired') from cause


@router.get('/connections/{connection_id}/live')
async def sse_live_status(project_id: str, connection_id: str, store=Depends(get_project_store), factory=Depends(get_repository_factory), service=Depends(manager), settings=Depends(get_settings)):
    await asyncio.to_thread(connection, store, factory, project_id, connection_id, True)
    return await control(settings, service, project_id, connection_id, 'status', {})


class SSEIntercept(BaseModel):
    enabled: bool


@router.put('/connections/{connection_id}/intercept')
async def configure_sse_interception(project_id: str, connection_id: str, payload: SSEIntercept, store=Depends(get_project_store), factory=Depends(get_repository_factory), service=Depends(manager), settings=Depends(get_settings)):
    await asyncio.to_thread(connection, store, factory, project_id, connection_id, True)
    return await control(settings, service, project_id, connection_id, 'intercept', payload.model_dump())


class SSEDecision(BaseModel):
    decision_id: str = Field(pattern=r'^[a-f0-9]{24}$')
    decision: Literal['forward', 'drop']
    data: str | None = Field(default=None, max_length=262144)
    event: str | None = Field(default=None, max_length=4096, pattern=r'^[^\r\n\x00]*$')
    event_id: str | None = Field(default=None, max_length=4096, pattern=r'^[^\r\n\x00]*$')
    retry: int | None = Field(default=None, ge=0, le=3600000)


@router.post('/connections/{connection_id}/decisions')
async def resolve_sse_event(project_id: str, connection_id: str, payload: SSEDecision, store=Depends(get_project_store), factory=Depends(get_repository_factory), service=Depends(manager), settings=Depends(get_settings)):
    await asyncio.to_thread(connection, store, factory, project_id, connection_id, True)
    return await control(settings, service, project_id, connection_id, 'resolve', payload.model_dump(exclude_none=True))


@router.post('/connections/{connection_id}/stop')
async def stop_sse_stream(project_id: str, connection_id: str, store=Depends(get_project_store), factory=Depends(get_repository_factory), service=Depends(manager), settings=Depends(get_settings)):
    await asyncio.to_thread(connection, store, factory, project_id, connection_id, True)
    return await control(settings, service, project_id, connection_id, 'stop', {})
