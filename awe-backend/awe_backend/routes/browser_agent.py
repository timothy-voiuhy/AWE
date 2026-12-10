"""Typed automation against AWE's real desktop tabs or existing visible server sessions."""
import base64
from contextlib import asynccontextmanager
from typing import Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request, Response, Query
from pydantic import BaseModel, Field, model_validator

from ..browser import BrowserUnavailable
from ..browser_agent import BrowserAgent
from ..config import get_settings
from ..projects import ProjectNotFoundError
from .dependencies import get_browser_manager, get_project_store
from .traffic_helpers import _host_in_project_scope

router=APIRouter(prefix='/projects/{project_id}/browser/agent',tags=['browser'])


def provider(request: Request, manager=Depends(get_browser_manager),settings=Depends(get_settings)):
    if not hasattr(request.app.state,'browser_agent'):
        request.app.state.browser_agent=BrowserAgent(manager,settings)
    return request.app.state.browser_agent


async def dispatch(request, agent, store, project_id, command, args):
    try:
        project=store.get(project_id)
        result=await agent.command(request,project_id,command,args)
        if isinstance(result,dict) and result.get('url','').startswith(('http:','https:')):
            result['in_scope']=_host_in_project_scope(result['url'],project.target,store.get_scope(project_id))
        return result
    except (ProjectNotFoundError,KeyError) as error: raise HTTPException(404,'Project or browser session not found') from error
    except BrowserUnavailable as error: raise HTTPException(503,str(error)) from error
    except ValueError as error: raise HTTPException(422,str(error)) from error
    except Exception as error: raise HTTPException(502,'Browser operation failed; refresh the snapshot before retrying') from error


class AgentSessionCreate(BaseModel):
    context: str = Field(default='default',pattern=r'^[A-Za-z0-9_-]{1,80}$')
    width: int = Field(default=1280,ge=640,le=2560)
    height: int = Field(default=800,ge=480,le=1600)


class AgentNavigate(BaseModel):
    url: str = Field(min_length=1,max_length=4096)


class BrowserAction(BaseModel):
    action: Literal['click','fill','type','press','select','check','uncheck','hover','scroll','back','forward','reload']
    ref: str | None = Field(default=None,pattern=r'^awe-[a-f0-9]{16}-[0-9]{1,3}$')
    selector: str | None = Field(default=None,min_length=1,max_length=1000)
    name: str | None = Field(default=None,min_length=1,max_length=500)
    value: str = Field(default='',max_length=100000)
    key: str | None = Field(default=None,max_length=40)
    expected_url: str | None = Field(default=None,max_length=4096)
    x: int = Field(default=0,ge=-10000,le=10000)
    y: int = Field(default=0,ge=-10000,le=10000)

    @model_validator(mode='after')
    def target(self):
        if self.action not in {'scroll','back','forward','reload'} and sum(bool(v) for v in (self.ref,self.selector,self.name))!=1:
            raise ValueError('Choose one snapshot ref, CSS selector, or exact accessible name')
        if self.action=='press' and not self.key: raise ValueError('A key is required')
        return self


@router.get('/capabilities')
async def agent_capabilities(request: Request, project_id: str, store=Depends(get_project_store),agent=Depends(provider)):
    try:
        store.project_dir(project_id)
        native=bool(agent.native_endpoint())
    except ProjectNotFoundError as error: raise HTTPException(404,'Project not found') from error
    except BrowserUnavailable as error: raise HTTPException(503,str(error)) from error
    return {'provider':'desktop' if native else 'server','uses_awe_browser':True,'persistent_named_contexts':native,
            'actions':['navigate','snapshot','screenshot','cookies','click','fill','type','press','select','check','uncheck','hover','scroll','back','forward','reload'],
            'scope_behavior':'Navigation can leave scope, as in the AWE UI; results identify in_scope and do not expand tool scope.'}


@router.get('/sessions')
async def agent_list_sessions(request: Request,project_id: str,store=Depends(get_project_store),agent=Depends(provider)):
    return await dispatch(request,agent,store,project_id,'list',{})


@router.post('/sessions',status_code=201)
async def agent_create_session(request: Request,project_id: str,payload: AgentSessionCreate,store=Depends(get_project_store),agent=Depends(provider)):
    if not agent.native_endpoint():
        from .browser import create_browser_session
        from ..schemas import BrowserViewport
        state=await create_browser_session(project_id,BrowserViewport(width=payload.width,height=payload.height),store,agent.manager,agent.settings)
        return {**state.model_dump(mode='json'),'provider':'server','context':state.id}
    return await dispatch(request,agent,store,project_id,'create',payload.model_dump())


@router.post('/sessions/{session_id}/navigate')
async def agent_navigate(request: Request,project_id: str,session_id: str,payload: AgentNavigate,store=Depends(get_project_store),agent=Depends(provider)):
    target=urlsplit(payload.url)
    if target.scheme not in {'http','https'} or not target.hostname or target.username or target.password: raise HTTPException(422,'Use an HTTP(S) URL without embedded credentials')
    return await dispatch(request,agent,store,project_id,'navigate',{'session_id':session_id,'url':payload.url})


@router.get('/sessions/{session_id}/snapshot')
async def agent_snapshot(request: Request,project_id: str,session_id: str,max_text: int=Query(default=30000,ge=0,le=100000),store=Depends(get_project_store),agent=Depends(provider)):
    return await dispatch(request,agent,store,project_id,'snapshot',{'session_id':session_id,'max_text':max_text})


@router.get('/sessions/{session_id}/screenshot')
async def agent_screenshot(request: Request,project_id: str,session_id: str,full_page: bool=False,store=Depends(get_project_store),agent=Depends(provider)):
    data=await dispatch(request,agent,store,project_id,'screenshot',{'session_id':session_id,'full_page':full_page})
    return Response(base64.b64decode(data['content_base64'],validate=True),media_type='image/png',headers={'Cache-Control':'no-store'})


@router.get('/sessions/{session_id}/cookies')
async def agent_cookies(request: Request,project_id: str,session_id: str,store=Depends(get_project_store),agent=Depends(provider)):
    return await dispatch(request,agent,store,project_id,'cookies',{'session_id':session_id})


@router.post('/sessions/{session_id}/action')
async def agent_action(request: Request,project_id: str,session_id: str,payload: BrowserAction,store=Depends(get_project_store),agent=Depends(provider)):
    return await dispatch(request,agent,store,project_id,'action',{'session_id':session_id,**payload.model_dump(exclude_none=True)})


@router.delete('/sessions/{session_id}')
async def agent_close_session(request: Request,project_id: str,session_id: str,store=Depends(get_project_store),agent=Depends(provider)):
    if not agent.native_endpoint():
        from .browser import close_browser
        await close_browser(project_id,session_id,store,agent.manager,agent.settings)
        agent.connections.pop(session_id,None)
        return {'closed':True}
    return await dispatch(request,agent,store,project_id,'close',{'session_id':session_id})
