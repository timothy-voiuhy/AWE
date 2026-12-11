"""Official-SDK MCP transport, discovery, resources, prompts and bounded execution."""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from io import BytesIO
import json
import logging
import secrets
import time
from urllib.parse import parse_qs, urlsplit

from itsdangerous import URLSafeSerializer, BadSignature
from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.transport_security import TransportSecuritySettings, TransportSecurityMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.middleware.cors import CORSMiddleware

from .access import AccessStore, ServerConfiguration
from .broker import Broker, InvocationError
from .catalog import Catalog, MODULES
from .channels import Channels
from .skills import skill, bundle

log = logging.getLogger(__name__)


def obj(properties=None, required=()):
    return {'type':'object','properties':properties or {},'required':list(required),'additionalProperties':False}


SPECIAL = {
    'awe.catalog.search': ('Search authorized module capabilities without loading every schema.',obj({'query':{'type':'string'},'module':{'type':'string'}})),
    'awe.catalog.describe': ('Get the complete current input schema and permissions for a capability.',obj({'name':{'type':'string'}},['name'])),
    'awe.catalog.projects': ('List only the projects accessible to this credential.',obj()),
    'awe.skills.export': ('Download portable SKILL.md packages for authorized AWE modules.',obj({'modules':{'type':'array','items':{'type':'string'},'maxItems':100}})),
    'awe.files.read': ('Read a private output as bounded Base64 chunks, using byte offsets.',obj({'id':{'type':'string'},'offset':{'type':'integer','minimum':0},'length':{'type':'integer','minimum':1,'maximum':65536}},['id'])),
    'awe.files.delete': ('Delete one private retained output owned by this credential.',obj({'id':{'type':'string'}},['id'])),
    'awe.channels.open': ('Open an authorized interactive endpoint. Discover names and schemas in module channels.',obj({'name':{'type':'string'},'arguments':{'type':'object'}},['name','arguments'])),
    'awe.channels.send': ('Send one text or Base64 binary frame to an owned channel.',obj({'channel_id':{'type':'string'},'text':{'type':'string','maxLength':262144},'content_base64':{'type':'string','maxLength':349528}},['channel_id'])),
    'awe.channels.receive': ('Receive a bounded batch of frames from an owned channel.',obj({'channel_id':{'type':'string'},'timeout_ms':{'type':'integer','minimum':0,'maximum':1000}},['channel_id'])),
    'awe.channels.close': ('Detach an owned channel without stopping the underlying run/session.',obj({'channel_id':{'type':'string'}},['channel_id'])),
}


def result(data):
    if not isinstance(data,dict): data = {'items':data} if isinstance(data,list) else {'data':data}
    screenshot = data.pop('image',None)
    content = [types.TextContent(type='text',text=json.dumps(data,ensure_ascii=False))]
    if screenshot: content.append(types.ImageContent(type='image',data=screenshot['data'],mime_type=screenshot['mime_type']))
    if isinstance(data,dict) and 'output' in data:
        output = data['output']
        content.append(types.ResourceLink(type='resource_link',uri=output['resource_uri'],name='AWE output manifest',mime_type='application/json',description='Read the manifest, then retrieve byte chunks with awe.files.read.'))
    return types.CallToolResult(content=content,structured_content=data)


class MCPIntegration:
    def __init__(self, app, settings):
        self.settings, self.catalog = settings, Catalog(app)
        self.access = AccessStore(settings.mcp_store_path)
        self.defaults = ServerConfiguration(allowed_hosts=settings.mcp_allowed_hosts,allowed_origins=settings.mcp_allowed_origins,call_timeout_seconds=settings.mcp_call_timeout_seconds)
        self.broker = Broker(app,settings,self.catalog,self.access)
        self.channels = Channels(self.broker)
        self.signer = URLSafeSerializer(settings.secret_key,salt='awe-mcp-discovery-v1')
        self.server = Server('awe',version='1.0.0',title='AWE',instructions=(
            'Discover authorized modules through awe.catalog.search or awe://catalog. '
            'Select a project through awe.catalog.projects and read its scope. '
            'Read module SKILL.md resources before work. Arguments use path, query and body groups. '
            'Follow revision checks, approvals, returned job IDs and private output resource manifests.'),
            on_list_tools=self.list_tools,on_call_tool=self.call_tool,on_list_resources=self.list_resources,
            on_list_resource_templates=self.list_templates,on_read_resource=self.read_resource,
            on_list_prompts=self.list_prompts,on_get_prompt=self.get_prompt)

    def configuration(self):
        return self.access.configuration(self.defaults)

    def principal(self, context):
        if context.request is None: raise PermissionError('Missing authenticated request context')
        principal = context.request.scope.get('state',{}).get('mcp_principal')
        if not principal: raise PermissionError('Missing authenticated agent credential')
        return principal

    def page(self, principal, kind, values, params, size=50):
        offset = 0
        if params and params.cursor:
            try:
                data = self.signer.loads(params.cursor)
                if data['owner'] != principal.id or data.get('grant_revision') != principal.revision or data['kind'] != kind or data['digest'] != self.catalog.digest:
                    raise ValueError('Cursor context changed')
                offset = data['offset']
                if type(offset) is not int or offset < 0: raise ValueError('Invalid offset')
            except (BadSignature,ValueError,KeyError,TypeError) as error:
                raise ValueError('Invalid or outdated discovery cursor; restart discovery') from error
        following = offset + size
        cursor = self.signer.dumps({'owner':principal.id,'grant_revision':principal.revision,'kind':kind,'digest':self.catalog.digest,'offset':following}) if following < len(values) else None
        return values[offset:following], cursor

    def tool(self, capability):
        return types.Tool(name=capability.name,description=capability.description,input_schema=capability.schema,
                          annotations=types.ToolAnnotations(read_only_hint=capability.permission=='read',
                            destructive_hint=capability.permission=='admin',idempotent_hint=capability.method=='GET',open_world_hint=capability.permission=='execute'),
                          meta={'awe':{'module':capability.module,'permission':capability.permission,'global_access_required':capability.global_only}})

    async def list_tools(self, context, params):
        principal = self.principal(context)
        tools = [types.Tool(name=n,description=d,input_schema=s,annotations=types.ToolAnnotations(read_only_hint=n in {'awe.catalog.search','awe.catalog.describe','awe.catalog.projects','awe.files.read','awe.channels.receive'},open_world_hint=n in {'awe.channels.open','awe.channels.send'})) for n,(d,s) in SPECIAL.items()]
        tools += [self.tool(c) for c in self.catalog.visible(principal)]
        page,cursor = self.page(principal,'tools',tools,params)
        return types.ListToolsResult(tools=page,next_cursor=cursor)

    async def call_tool(self, context, params):
        principal, arguments = self.principal(context), params.arguments or {}
        started,status = time.monotonic(),500
        try:
            if params.name in SPECIAL:
                from jsonschema import Draft202012Validator, ValidationError
                try: Draft202012Validator(SPECIAL[params.name][1]).validate(arguments)
                except ValidationError as error: raise InvocationError(422,'Invalid arguments for integration tool') from error
                data = await self.special(principal,params.name,arguments)
            else: data = await self.broker.invoke(principal,params.name,arguments)
            status = 200
            return result(data)
        except InvocationError as error:
            status = error.status
            return types.CallToolResult(is_error=True,structured_content={'status':error.status,'error':error.message,'request_id':error.request_id},
                                        content=[types.TextContent(type='text',text=f'{error.status}: {error.message}')])
        except (KeyError,ValueError) as error:
            status = 422
            return types.CallToolResult(is_error=True,content=[types.TextContent(type='text',text='Invalid resource, module, or arguments')])
        except Exception:
            incident = secrets.token_hex(12)
            # Exception messages can contain captured data or credentials.
            log.error('AWE MCP operation failed: incident=%s operation=%s',incident,params.name)
            return types.CallToolResult(is_error=True,content=[types.TextContent(type='text',text=f'AWE operation failed; incident {incident}. Inspect operation state before retrying a mutation.')])
        finally:
            if params.name in SPECIAL:
                self.access.audit(principal,params.name,None,status,int((time.monotonic()-started)*1000),secrets.token_hex(12))

    async def special(self, principal, name, args):
        if name == 'awe.catalog.search':
            query, module = args.get('query','').strip().casefold(), args.get('module')
            matches = [c for c in self.catalog.visible(principal)+self.catalog.visible(principal,streams=True)
                       if (not module or c.module==module)
                       and query in f'{c.name} {c.description} {MODULES[c.module][0]}'.casefold()]
            return {'catalog_version':'1.0','capabilities':[{'name':c.name,'module':c.module,'description':c.description,'permission':c.permission,'transport':c.method} for c in matches]}
        if name == 'awe.catalog.describe':
            matches = self.catalog.visible(principal)+self.catalog.visible(principal,streams=True)
            capability = next((c for c in matches if c.name==args['name']),None)
            if not capability: raise InvocationError(404,'Capability not found')
            return capability.public()
        if name == 'awe.catalog.projects':
            from ..projects import ProjectStore
            return [p.model_dump(mode='json') for p in ProjectStore(self.settings.workspace_dir).list() if '*' in principal.projects or p.id in principal.projects]
        if name == 'awe.skills.export':
            output = BytesIO(bundle(self.catalog,args.get('modules'),principal))
            return {'output':self.broker.results.save(principal,output,'application/zip')}
        if name == 'awe.files.read': return self.broker.results.read(principal,args['id'],args.get('offset',0),args.get('length',65536))
        if name == 'awe.files.delete': return self.broker.results.delete(principal,args['id'])
        if name == 'awe.channels.open': return await self.channels.open(principal,args['name'],args['arguments'])
        if name == 'awe.channels.send': return await self.channels.send(principal,args['channel_id'],args.get('text'),args.get('content_base64'))
        if name == 'awe.channels.receive': return await self.channels.receive(principal,args['channel_id'],args.get('timeout_ms',0))
        if name == 'awe.channels.close': return await self.channels.close(principal,args['channel_id'])
        raise InvocationError(404,'Unknown integration capability')

    def resources(self, principal):
        manifest = self.catalog.manifest(principal)
        entries = [types.Resource(uri='awe://catalog',name='AWE capability catalog',mime_type='application/json'),
                   types.Resource(uri='awe://skills/awe/SKILL.md',name='AWE agent skill',mime_type='text/markdown')]
        for module in manifest['modules']:
            entries += [types.Resource(uri=module['resource_uri'],name=module['title'],mime_type='application/json'),
                        types.Resource(uri=module['skill_uri'],name=f'{module["title"]} SKILL.md',mime_type='text/markdown')]
        return entries

    async def list_resources(self, context, params):
        principal = self.principal(context)
        page,cursor = self.page(principal,'resources',self.resources(principal),params)
        return types.ListResourcesResult(resources=page,next_cursor=cursor)

    async def list_templates(self, context, params):
        principal = self.principal(context)
        templates = [types.ResourceTemplate(uri_template=f'awe://data/{c.name}{{?arguments}}',name=c.name,description='Read-only API resource; arguments is a URL-encoded JSON object containing path/query groups.',mime_type='application/json') for c in self.catalog.visible(principal) if c.method=='GET']
        templates.append(types.ResourceTemplate(uri_template='awe://results/{id}',name='Private output manifest',description='Metadata for an owned retained output; retrieve bytes with awe.files.read.',mime_type='application/json'))
        page,cursor = self.page(principal,'templates',templates,params)
        return types.ListResourceTemplatesResult(resource_templates=page,next_cursor=cursor)

    async def read_resource(self, context, params):
        principal, uri = self.principal(context), str(params.uri)
        parsed = urlsplit(uri)
        if parsed.scheme != 'awe': raise ValueError('Unknown AWE resource')
        segments, mime = parsed.path.strip('/').split('/'), 'application/json'
        if uri == 'awe://catalog': data = self.catalog.summary(principal)
        elif parsed.netloc == 'modules' and len(segments)==1:
            data = next((m for m in self.catalog.manifest(principal)['modules'] if m['id']==segments[0]),None)
            if data is None: raise ValueError('Unknown module')
        elif parsed.netloc == 'skills' and len(segments)==2 and segments[1]=='SKILL.md':
            data,mime = skill(self.catalog,segments[0],principal),'text/markdown'
        elif parsed.netloc == 'results' and len(segments)==1:
            data = self.broker.results.describe(principal,segments[0])
        elif parsed.netloc == 'data' and len(segments)==1:
            capability = self.catalog.capabilities.get(segments[0])
            if not capability or capability.method!='GET': raise ValueError('Resource is not readable')
            args = json.loads(parse_qs(parsed.query).get('arguments',['{}'])[0])
            data = await self.broker.invoke(principal,capability.name,args)
        else: raise ValueError('Unknown AWE resource')
        text = data if isinstance(data,str) else json.dumps(data,ensure_ascii=False)
        return types.ReadResourceResult(contents=[types.TextResourceContents(uri=uri,mime_type=mime,text=text)])

    async def list_prompts(self, context, params):
        principal = self.principal(context)
        prompts = [types.Prompt(name=f'awe.{m["id"]}.workflow',description=m['workflow'],arguments=[types.PromptArgument(name='project_id',description='Selected project ID',required=False)]) for m in self.catalog.manifest(principal)['modules']]
        page,cursor = self.page(principal,'prompts',prompts,params)
        return types.ListPromptsResult(prompts=page,next_cursor=cursor)

    async def get_prompt(self, context, params):
        principal = self.principal(context)
        module = next((m for m in self.catalog.manifest(principal)['modules'] if f'awe.{m["id"]}.workflow'==params.name),None)
        if not module: raise ValueError('Unknown module prompt')
        project_id = (params.arguments or {}).get('project_id')
        if project_id and '*' not in principal.projects and project_id not in principal.projects: raise ValueError('Project access denied')
        text = skill(self.catalog,module['id'],principal)
        if project_id: text += f'\nSelected project ID: {project_id}\n'
        return types.GetPromptResult(description=module['title'],messages=[types.PromptMessage(role='user',content=types.TextContent(type='text',text=text))])

    def attach(self, app):
        endpoint = self.settings.api_prefix + '/mcp'
        transport = self.server.streamable_http_app(streamable_http_path=endpoint,json_response=True,stateless_http=True,
            max_request_body_size=self.settings.mcp_max_request_bytes,
            # AgentGuard applies the persisted allowlist on every request, before SDK dispatch.
            transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False))
        app.add_route(endpoint,AgentGuard(transport,self),methods=['POST','GET','DELETE','OPTIONS'],include_in_schema=False)
        previous_lifespan = app.router.lifespan_context
        @asynccontextmanager
        async def lifespan(application):
            async with previous_lifespan(application) as state:
                async with self.server.session_manager.run():
                    async def reap():
                        last_prune = 0
                        while True:
                            await asyncio.sleep(30)
                            if not self.configuration().enabled: await self.channels.shutdown()
                            else: await self.channels.reap()
                            self.broker.results.cleanup()
                            if time.monotonic()-last_prune>3600 and self.access.path.exists():
                                self.access.prune_audit(self.settings.mcp_audit_retention_days)
                                last_prune=time.monotonic()
                    worker = asyncio.create_task(reap())
                    try: yield state
                    finally:
                        worker.cancel()
                        await asyncio.gather(worker,return_exceptions=True)
                        await self.channels.shutdown()
        app.router.lifespan_context = lifespan


class AgentGuard:
    def __init__(self, app, integration):
        self.app,self.integration = app,integration

    async def __call__(self, scope, receive, send):
        configuration = self.integration.configuration()
        if not self.integration.settings.mcp_enabled or not configuration.enabled:
            await JSONResponse({'detail':'AWE MCP server is disabled'},503,headers={'Cache-Control':'no-store'})(scope,receive,send)
            return
        validation = TransportSecurityMiddleware(TransportSecuritySettings(allowed_hosts=configuration.allowed_hosts,allowed_origins=configuration.allowed_origins))
        rejection = await validation.validate_request(Request(scope),is_post=scope.get('method')=='POST')
        if rejection:
            await rejection(scope,receive,send)
            return
        headers = dict(scope.get('headers',[]))
        supplied = headers.get(b'authorization',b'').decode('ascii',errors='replace')
        try:
            if not supplied.startswith('Bearer '): raise PermissionError()
            principal = self.integration.access.verify(supplied[7:])
            if self.integration.settings.auth_enabled:
                from ..auth import AuthService
                account = AuthService(self.integration.settings).account()
                if principal.owner != (account[0] if account else None) and principal.owner != self.integration.settings.e2e_username:
                    raise PermissionError('Credential owner no longer exists')
        except PermissionError:
            await JSONResponse({'detail':'An AWE agent bearer credential is required'},401,headers={'WWW-Authenticate':'Bearer realm="AWE MCP"','Cache-Control':'no-store'})(scope,receive,send)
            return
        scope.setdefault('state',{})['mcp_principal'] = principal
        await self.app(scope,receive,send)


class MCPCORSMiddleware:
    """Let the control page's persisted origin policy govern browser MCP clients."""
    def __init__(self,app,integration): self.app,self.integration=app,integration

    async def __call__(self,scope,receive,send):
        if scope.get('type')!='http' or scope.get('path')!=self.integration.settings.api_prefix+'/mcp':
            await self.app(scope,receive,send)
            return
        configuration=self.integration.configuration()
        origin=dict(scope.get('headers',[])).get(b'origin',b'').decode('ascii',errors='replace')
        allowed=origin in configuration.allowed_origins or any(value.endswith(':*') and origin.startswith(value[:-2]+':') for value in configuration.allowed_origins)
        cors=CORSMiddleware(self.app,allow_origins=[origin] if origin and allowed else [],allow_methods=['GET','POST','DELETE','OPTIONS'],
                            allow_headers=['Authorization','Content-Type','Mcp-Protocol-Version','Mcp-Session-Id','Mcp-Method','Mcp-Name'],
                            expose_headers=['Mcp-Session-Id','Mcp-Protocol-Version'],allow_credentials=False,max_age=300)
        await cors(scope,receive,send)
