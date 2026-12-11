"""Session-authenticated MCP control plane; never callable through agent tools."""
from fastapi import APIRouter, HTTPException, Request, Response, Query

from ..mcp.access import GrantInput, GrantPolicy, GrantUpdate, GrantConflict, ServerConfiguration
from ..mcp.catalog import MODULES
from ..mcp.skills import skill, bundle
from ..projects import ProjectStore, ProjectNotFoundError

router = APIRouter(prefix='/integrations/mcp',tags=['integrations'])


def integration(request):
    value = getattr(request.app.state,'mcp',None)
    if value is None: raise HTTPException(503,'MCP integration is disabled')
    return value


def owner(request):
    return getattr(request.state,'user','local')


@router.get('')
def overview(request: Request):
    value = integration(request)
    return {'available':value.settings.mcp_enabled,'configuration':value.configuration().model_dump(),'enabled':value.settings.mcp_enabled and value.configuration().enabled,'endpoint':getattr(request.app.state,'mcp_endpoint',value.settings.api_prefix+'/mcp'),
            'authentication':'provisioned-bearer','catalog':value.catalog.manifest(),
            'limits':{'request_bytes':value.settings.mcp_max_request_bytes,'inline_result_bytes':value.settings.mcp_inline_result_bytes,
                      'result_bytes':value.settings.mcp_max_result_bytes,'call_timeout_seconds':value.settings.mcp_call_timeout_seconds,
                      'concurrent_calls':value.settings.mcp_max_concurrent_calls,'result_ttl_seconds':3600,'channel_idle_seconds':300}}


@router.put('/configuration')
async def configure(payload: ServerConfiguration, request: Request):
    value = integration(request)
    if payload.enabled and not value.settings.mcp_enabled:
        raise HTTPException(409,'MCP is disabled by AWE_MCP_ENABLED; enable it in the server environment first')
    configuration = value.access.configure(payload)
    if not configuration.enabled: await value.channels.shutdown()
    return configuration


@router.get('/tokens')
def list_tokens(request: Request):
    return integration(request).access.list(owner(request))


@router.post('/tokens',status_code=201)
def create_token(payload: GrantInput, request: Request):
    value = integration(request)
    validate_grant(value,payload)
    return value.access.create(owner(request),payload)


def validate_grant(value, payload: GrantPolicy):
    if any(m != '*' and m not in MODULES for m in payload.modules): raise HTTPException(422,'Unknown module grant')
    projects = ProjectStore(value.settings.workspace_dir)
    try:
        for identifier in payload.projects:
            if identifier != '*': projects.project_dir(identifier)
    except ProjectNotFoundError as error: raise HTTPException(404,'Granted project not found') from error


@router.put('/tokens/{token_id}')
async def update_token(token_id: str, payload: GrantUpdate, request: Request):
    value = integration(request)
    validate_grant(value,payload)
    try:
        updated = value.access.update(token_id,owner(request),payload)
    except GrantConflict as error:
        raise HTTPException(409,str(error)) from error
    if updated is None:
        raise HTTPException(404,'Agent credential not found')
    await value.channels.revoke(token_id)
    return updated


@router.delete('/tokens/{token_id}',status_code=204)
async def revoke_token(token_id: str, request: Request):
    if not integration(request).access.revoke(token_id,owner(request)): raise HTTPException(404,'Agent credential not found')
    await integration(request).channels.revoke(token_id)
    return Response(status_code=204)


@router.get('/audit')
def audit(request: Request, after: int = Query(default=0,ge=0), limit: int = Query(default=100,ge=1,le=1000)):
    return integration(request).access.events(owner(request),after,limit)


@router.get('/skills.zip')
def export_skills(request: Request):
    value = integration(request)
    return Response(bundle(value.catalog),media_type='application/zip',headers={'Content-Disposition':'attachment; filename="awe-agent-skills.zip"','Cache-Control':'no-store'})


@router.get('/skills/{module}/SKILL.md')
def read_skill(module: str, request: Request):
    value = integration(request)
    try: text = skill(value.catalog,module)
    except KeyError as error: raise HTTPException(404,'Module skill not found') from error
    return Response(text,media_type='text/markdown',headers={'Cache-Control':'no-store'})
