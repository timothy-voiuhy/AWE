"""Project traffic routing controls, separate from generic preference saves."""
import asyncio
from functools import lru_cache
from typing import Literal

import docker
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel

from egress import policy
from egress.policy import RoutingUnavailable
from ..config import Settings, get_settings
from ..projects import ProjectNotFoundError
from ..routing import RoutingConflict, TrafficRouting
from .dependencies import get_project_store, get_proxy_control, get_docker_operation_manager, get_terminal_manager

router = APIRouter(tags=["traffic-routing"])


@lru_cache
def _service(settings_json):
    return TrafficRouting(Settings.model_validate_json(settings_json))


def get_traffic_routing(settings: Settings = Depends(get_settings)):
    return _service(settings.model_dump_json())


class RoutingChange(BaseModel):
    mode: Literal["direct", "tor", "inherit"]


def get_routing_disconnect(request: Request, settings: Settings = Depends(get_settings)):
    async def disconnect(project_id, selected_scope=''):
        if selected_scope and not selected_scope.startswith(('browser', 'crawler')):
            return
        local = getattr(request.app.state, 'interception_proxy', None)
        if local is not None:
            await local.disconnect_project(project_id, selected_scope)
        else:
            def command():
                control = get_proxy_control(settings)
                control.command('disconnect_project', project_id=project_id, **({'routing_scope':selected_scope} if selected_scope else {}))
            await asyncio.to_thread(command)
    return disconnect


def checked_scope(value):
    try: return policy.validate_scope(value)
    except ValueError as error: raise HTTPException(422, str(error)) from error


@router.get('/projects/{project_id}/routing/preferences')
async def routing_preferences(project_id: str, store=Depends(get_project_store), service=Depends(get_traffic_routing)):
    try: value = policy.read(store.project_dir(project_id))
    except ProjectNotFoundError as error: raise HTTPException(404, 'Project not found') from error
    tor = await asyncio.to_thread(service.status, store.project_dir(project_id), 'browser-mode:tor') if policy.wants_tor(value) else {'state':'off','message':''}
    states = {key:entry.get('state','ready') if isinstance(entry,dict) else 'ready' for key,entry in value.get('scopes',{}).items()}
    for key in states:
        if states[key] == 'switching' and project_id + '|' + key not in service.changes:
            states[key] = 'blocked'
    default_state = value.get('state','ready')
    if default_state == 'switching' and project_id not in service.changes: default_state = 'blocked'
    return {'mode':value['mode'], 'state':default_state,
            'scopes':{key:(entry if isinstance(entry,str) else entry['mode']) for key,entry in value.get('scopes',{}).items()},
            'scope_states':states, 'gateway_state':tor['state'], 'message':tor['message']}


@router.get("/projects/{project_id}/routing")
async def read_routing(project_id: str, scope: str = Query(default='', max_length=820), store=Depends(get_project_store), service=Depends(get_traffic_routing)):
    try:
        selected = checked_scope(scope)
        directory = store.project_dir(project_id)
        result = await asyncio.to_thread(service.status, directory, selected) if selected else await asyncio.to_thread(service.status, directory)
        if selected:
            value = policy.read(directory)
            result.update(scope=selected, inherited=selected not in value.get('scopes',{}), default_mode=value['mode'])
        return result
    except ProjectNotFoundError as error:
        raise HTTPException(404, "Project not found") from error
    except docker.errors.DockerException as error:
        raise HTTPException(503, "Docker is unavailable") from error


@router.delete('/projects/{project_id}/routing', status_code=204)
async def forget_tab_routing(project_id: str, scope: str = Query(min_length=1,max_length=820), store=Depends(get_project_store), service=Depends(get_traffic_routing)):
    selected = checked_scope(scope)
    if not selected.startswith(('browser:','repeater:')):
        raise HTTPException(422,'Only closed tab overrides can be removed here.')
    try: await service.forget(store.project_dir(project_id),selected)
    except ProjectNotFoundError as error: raise HTTPException(404,'Project not found') from error


@router.put("/projects/{project_id}/routing")
async def change_routing(project_id: str, payload: RoutingChange, store=Depends(get_project_store),
                         service=Depends(get_traffic_routing), disconnect_control=Depends(get_routing_disconnect), scope: str = Query(default='', max_length=820),
                         operations=Depends(get_docker_operation_manager), terminals=Depends(get_terminal_manager),
                         settings: Settings = Depends(get_settings)):
    try:
        directory = store.project_dir(project_id)
        selected_scope = checked_scope(scope)
        if payload.mode == 'inherit' and not selected_scope:
            raise HTTPException(422, 'Only a tab or tool can inherit the project default.')
        if payload.mode == "tor" and not settings.browser_proxy_enabled:
            raise RoutingUnavailable("Enable AWE_BROWSER_PROXY_ENABLED before using Tor mode.")
        def ensure_idle():
            def affected(item_scope): return policy.scope_affects(selected_scope, item_scope) or (selected_scope.startswith('docker:') and item_scope == 'docker')
            if any(item.status in {"queued", "running", "cancelling"} and item.result.get("project_dir") == str(directory) and affected(item.result.get('routing_scope','docker'))
                   for item in operations.recent_tool_runs(limit=10000)):
                raise RoutingConflict("Stop this project's tool runs before changing traffic routing.")
            if affected('ssh') and any(row.project_id == project_id for row in terminals.sessions.values()):
                raise RoutingConflict("Close this project's SSH sessions before changing traffic routing.")
            from ..session_service import session_service
            if any(row["project_id"] == project_id and row["status"] in {"starting", "active", "listening"} and affected(row.get('routing_scope', row.get('kind','')))
                   for row in session_service().rows.values()):
                raise RoutingConflict("Close this project's interactive sessions before changing traffic routing.")
            from .docker_terminals import get_docker_terminals
            if any(row.get("project_id") == project_id and row["status"] in {"starting", "active"} and affected(row.get('routing_scope','docker'))
                   for row in get_docker_terminals(settings).rows.values()):
                raise RoutingConflict("Stop this project's Docker terminals before changing traffic routing.")
            if not selected_scope or selected_scope.split(':')[0] in {'docker','jwt'}:
                client = service.client_factory()
                try:
                    containers = client.containers.list(filters={"label": f"awe.project_id={project_id}"})
                    if any(affected(getattr(container, 'labels', {}).get('awe.routing_scope','docker')) for container in containers):
                        raise RoutingConflict("Stop this project's running tool containers before changing traffic routing.")
                finally:
                    client.close()
        async def disconnect(project_id):
            await disconnect_control(project_id, selected_scope)
        # A dropped browser request must not abandon an in-progress mode change.
        task = asyncio.create_task(service.change(directory, payload.mode, disconnect, ensure_idle, selected_scope))
        return await asyncio.shield(task)
    except ProjectNotFoundError as error:
        raise HTTPException(404, "Project not found") from error
    except RoutingConflict as error:
        raise HTTPException(409, str(error)) from error
    except (RoutingUnavailable, docker.errors.DockerException, OSError, ConnectionError, ValueError) as error:
        raise HTTPException(503, str(error)) from error
