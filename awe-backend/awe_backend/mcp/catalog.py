"""Compile typed capabilities from the API contract; never accept arbitrary URLs."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import hashlib
import json
import re

from fastapi.routing import APIRoute, APIWebSocketRoute

from . import CATALOG_VERSION


# Module identity is independent of the frontend layout and API tag spelling.
MODULES = {
    'collaborator': ('Collaborator interaction inbox', 'Read project interaction status, providers and the capabilities event contract. Import normalized existing provider observations with stable external IDs; ingestion never sends target traffic or executes provider code. Correlate only by exact provider reference or an explicit analyst assignment. Preserve raw evidence and provider provenance, and do not treat interactions alone as confirmed vulnerabilities. Read current revisions before changing reviews, provider settings or correlation source links. Export a bounded filtered page or use project backup for the complete inbox. Deletion and retention pruning require admin permission.'),
    'projects': ('Projects and scope', 'Select the project and read its target and scope before working. Preserve authentication session profiles and project preferences.'),
    'testing-flow': ('Testing Flow', 'List methodology categories, read check guidance, and record status and evidence notes. Use not_tested, in_progress, tested_clean, vulnerable, or na accurately; execution success alone does not establish a finding.'),
    'notebook': ('Notes and notebooks', 'Search notes, read content and revision, then update with expected_revision. Preserve user content, links, aliases, tags, folders and templates. On conflict re-read and merge; exports include Markdown and attachments. Before deleting an attachment, read attachment_metadata for its revision and referencing notes. Deletion is permanent and requires admin permission; force=true explicitly allows broken references without changing note content or history.'),
    'models': ('System models and diagrams', 'Create and edit AWE/Excalidraw scenes. Read the current revision and supply expected_revision before updates or history changes; trash uses the revision query parameter. Preserve element IDs and scene files; use editable JSON for imports and exports.'),
    'network': ('Investigation and service graphs', 'Select an investigation or named service network and inspect entity types before editing. Service networks have independent membership and layouts; membership never expands testing scope. Create or edit host rules, mark endpoint entry points for automatic saved-traffic relationship discovery, add existing graph selections, or ingest bounded analysis batches using stable source IDs. Captured relationships and unobserved resource references are distinguished. Ingestion and graph projection are passive and do not execute tools. Preserve provenance, use expected revisions for edits, and use merge operations deliberately.'),
    'transforms': ('Transforms and pipelines', 'Discover available transforms, inspect their input types and preflight, then submit selected entity IDs. Honor requires_approval. Poll persisted job IDs, inspect outputs and cancel only the requested job.'),
    'results': ('Stored results', 'Query project or session results, inspect provenance and mark reviewed only after analysis. Delete only the requested records.'),
    'reports': ('Reports', 'Generate reports from the selected project and retrieve the returned report output.'),
    'evidence': ('Evidence and artifacts', 'Read evidence metadata and captured artifacts. Preserve provenance, distinguish observed evidence from inference, and promote selected run or traffic output when requested.'),
    'traffic': ('HTTP history and site map', 'Read scoped HTTP history and complete selected exchanges. Respect project ownership and scope when extracting results or recording evidence.'),
    'repeater': ('HTTP Repeater', 'Send explicit scoped HTTP requests with headers and body. Inspect response, timing and redirects; do not replay a non-idempotent request after a timeout without checking its effect.'),
    'intruder': ('Intruder', 'Configure bounded payload sets and positions. Prefer asynchronous jobs for longer attacks, then poll results and cancellation state.'),
    'intercept': ('Interception', 'Interception is shared proxy state even through project routes. Review the pending request and preserve original bytes and headers when forwarding; global access is required.'),
    'websockets': ('WebSocket testing', 'List captured connections and frames, or send one text message. Use channel tools for a persistent live connection; first send JSON containing the target url and wait for ready before payloads.'),
    'sse': ('Server-sent events', 'Inspect project-owned SSE connections and page events by sequence. Create an explicit HTTP stream with headers, body and resume ID; inspect live status, then stop it when finished. Auto reconnect is bounded and uses Last-Event-ID. Per-stream interception holds individual events for forward, edit or drop; disabling it releases waiting events unchanged. Read truncation and retention metadata before treating an export as complete.'),
    'proxy': ('Shared proxy console', 'Inspect shared proxy status, captures and logs. Global access is required. Changes to capture or interception affect every project.'),
    'docker': ('Docker and tool management', 'Inspect registered tools, image status and preflight before execution. Use project tool runs for scoped work; global image and container management require global access. Poll operation IDs for background tasks.'),
    'docker-terminals': ('Docker terminals', 'Create or inspect terminal sessions, attach through channel tools, and use the documented terminal JSON control messages. Detach a channel separately from stopping a container.'),
    'sessions': ('Interactive sessions', 'Create and inspect project SSH, TCP and listener sessions. Use channels for terminal control and run events for durable transcripts. Treat creating listeners and remote commands as execution.'),
    'terminal': ('SSH profiles and commands', 'Inspect configured terminal profiles before creating sessions. Keep credentials out of notes and reports; retrieve persistent run logs for command results.'),
    'runs': ('Run outputs', 'List runs, poll bounded events using after/cursor, inspect artifacts, and promote evidence. Follow returned run IDs rather than inventing local paths.'),
    'crawler': ('Crawler and login workflows', 'Inspect capabilities and scope, select the browser or HTTP engine, then start a bounded run. Poll, pause, resume, compare and export using returned run IDs. Authentication recorders are interactive channels.'),
    'static-analysis': ('Passive static analysis', 'Read the selected project scope, analysis status and coverage before interpreting observations. Query bounded findings, inspect capture-linked evidence with original captured values, and distinguish observed reflections, possible URL-taking inputs and low-confidence JavaScript flow leads from verified vulnerabilities. No target traffic or captured code execution occurs. Technology providers share a normalized name/version/url/confidence/provenance contract; inspect technology_providers and page technology_outputs before ingesting tool records. Ingestion does not launch tools. Preserve review notes. Pause/resume changes background processing; rule/body-limit changes and reanalysis restart the capture pass while retaining matching triage. Clear deletes observations and pauses processing. Exported observations and analyst notes remain project data.'),
    'browser': ('Browser sessions and automation', 'Read agent_capabilities and agent_list_sessions before creating a tab. Prefer the agent_* operations: they attach to the same native desktop tabs or visible server browser, retaining session cookies and routing. Take a snapshot, choose a returned ref, then click, fill, press keys, select or scroll; refresh snapshots after navigation. Screenshots return images and private output resources. Named contexts persist on desktop. Browsing can leave scope, as in the UI; in_scope reports this without expanding testing authorization. Close only the selected session.'),
    'vault': ('Credential vault', 'Retrieve only the requested credential or file. Never copy secrets into ordinary notes, model labels, tool descriptions or reports.'),
    'ai': ('AWE assistant', 'Read project conversations or settings and use messages only when delegating to the configured AWE model. Sending a message may access shared proxy context and requires global access.'),
    'catalog': ('Catalog organization', 'Inspect categories and assignments before moving catalog items. Preserve IDs and existing organization.'),
    'coverage': ('Transform coverage', 'Inspect supported entities, transforms and available tools to identify coverage gaps.'),
    'backups': ('Project transfer and backups', 'Inspect uploaded archives and review previews before import or restore. Database restore is administrative and may interrupt work; preserve the existing confirmation requirements.'),
    'routing': ('Traffic routing', 'Read project routing and activity before changes. Respect fail-closed Tor state, per-feature routing scopes, and active-run conflicts.'),
    'settings': ('Project settings', 'Read current preferences, change only requested fields, and preserve unrelated settings.'),
    'jwt': ('JWT analysis', 'Decode or inspect tokens before signing or scanning. Signature inspection does not verify trust. Online scans require a scoped project and permission to execute.'),
    'decoder': ('Decoder', 'Apply explicit encoding, hashing, text and compression recipes to bounded input. Use Base64 for binary output and preserve intermediate recipe steps.'),
    'comparer': ('Comparer', 'Compare text, JSON, HTTP or bytes using explicit normalization options. Report both raw equality and equivalence under the selected rules.'),
    'graphql': ('GraphQL testing', 'Send a selected operation and variables through the scoped HTTP testing service. Inspect HTTP errors separately from GraphQL errors; mutations and intensive probes need execution authorization.'),
    'system': ('Service health and database', 'Inspect service and database status. Global cleanup and database administration affect all projects.'),
    'pocs': ('Proof of concept builds', 'Register only requested PoC sources and follow returned build/run IDs. Inspect build output and readiness before executing a PoC.'),
}


def module_for(route, path: str, operation: dict) -> str:
    source = route.endpoint.__module__.rsplit('.', 1)[-1]
    if source == 'methodology': return 'testing-flow'
    if source == 'graph': return 'transforms' if any(s in path for s in ('/transforms', '/transform-')) else 'network'
    if source == 'service_networks': return 'network'
    if source == 'testing':
        for fragment, module in [('repeater','repeater'), ('intruder','intruder'), ('websockets','websockets'), ('intercept','intercept')]:
            if '/' + fragment in path: return module
        return 'settings'
    if source == 'websocket_live': return 'websockets'
    if source == 'system':
        if '/jwt/' in path: return 'jwt'
        if '/proxy/' in path: return 'proxy'
        return 'system'
    if source == 'authentication': return 'system'
    if source == 'static_analysis': return 'static-analysis'
    return {'run_outputs':'runs', 'catalog_organization':'catalog', 'imports':'results', 'docker_terminals':'docker-terminals', 'browser_agent':'browser', 'agent_utilities':operation.get('tags', ['system'])[0]}.get(source, source)


@dataclass(frozen=True)
class Capability:
    name: str
    module: str
    method: str
    path: str
    description: str
    permission: str
    schema: dict
    media_type: str | None
    global_only: bool
    operation_id: str
    stateless: bool = False

    def public(self) -> dict:
        return {'name':self.name, 'module':self.module, 'method':self.method, 'path':self.path,
                'description':self.description, 'permission':self.permission, 'input_schema':self.schema,
                'global_access_required':self.global_only, 'stateless':self.stateless, 'operation_id':self.operation_id,
                'resource_uri':f'awe://data/{self.name}' if self.method == 'GET' else None}


def schema_with_defs(value: dict, components: dict) -> dict:
    result = deepcopy(value)
    needed = {}
    def rewrite(node):
        if isinstance(node, dict):
            ref = node.get('$ref', '')
            if ref.startswith('#/components/schemas/'):
                key = ref.rsplit('/', 1)[-1]
                node['$ref'] = '#/$defs/' + key
                if key not in needed:
                    needed[key] = deepcopy(components[key])
                    rewrite(needed[key])
            for child in node.values(): rewrite(child)
        elif isinstance(node, list):
            for child in node: rewrite(child)
    rewrite(result)
    if needed: result['$defs'] = needed
    return result


FILE_SCHEMA = {'type':'object', 'properties':{'filename':{'type':'string','maxLength':255}, 'content_base64':{'type':'string'}, 'media_type':{'type':'string'}}, 'required':['filename','content_base64'], 'additionalProperties':False}


class Catalog:
    def __init__(self, app):
        spec = app.openapi()
        components = spec.get('components', {}).get('schemas', {})
        self.capabilities: dict[str, Capability] = {}
        self.excluded: list[dict] = []
        self.streams: dict[str, Capability] = {}
        # FastAPI >=0.162 retains included routers; earlier versions flatten them.
        try:
            from fastapi.routing import iter_route_contexts
            routes = list(iter_route_contexts(app.routes))
        except ImportError:
            routes = app.routes
        for route in routes:
            original = getattr(route,'original_route',route)
            if not isinstance(original, (APIRoute, APIWebSocketRoute)):
                continue
            path = route.path_format
            if '/auth/' in path or '/integrations/mcp' in path:
                self.excluded.append({'path':path, 'reason':'Account and integration administration require the authenticated control plane.'})
                continue
            if not isinstance(original, APIWebSocketRoute) and path not in spec['paths']:
                continue
            for method in (['WEBSOCKET'] if isinstance(original, APIWebSocketRoute) else sorted(route.methods or [])):
                operation = spec['paths'].get(path, {}).get(method.lower(), {})
                if method != 'WEBSOCKET' and not operation: continue
                policy = operation.get('x-awe-mcp',{})
                if policy.get('enabled') is False:
                    if not policy.get('reason'): raise ValueError('Excluded MCP capabilities require a reason')
                    self.excluded.append({'path':path,'method':method,'reason':policy['reason']})
                    continue
                module = policy.get('module') or module_for(route, path, operation)
                if module not in MODULES:
                    raise ValueError(f'Module {module!r} needs a capability description and skill workflow')
                # GET/POST aliases receive names derived from method and path, never registration order.
                base = f'awe.{module}.{route.name}'
                aliases = [r for r in routes if isinstance(getattr(r,'original_route',r), (APIRoute, APIWebSocketRoute)) and r.name == route.name and r.endpoint.__module__ == route.endpoint.__module__]
                if len(aliases) > 1:
                    base += '_' + hashlib.sha256((method + path).encode()).hexdigest()[:8]
                if len(base) > 64:
                    base = base[:55] + '_' + hashlib.sha256(base.encode()).hexdigest()[:8]
                base = policy.get('name',base)
                if not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}',base): raise ValueError('Invalid stable MCP tool name')
                props, required = {}, []
                for location in ('path', 'query'):
                    params = [p for p in operation.get('parameters', []) if p['in'] == location]
                    if method == 'WEBSOCKET':
                        fields = getattr(route.dependant, location + '_params', [])
                        params = [{'name':f.alias, 'schema':{'type':'string'}, 'required':f.field_info.is_required()} for f in fields]
                    if not params: continue
                    group = {'type':'object','properties':{p['name']:p['schema'] for p in params}, 'additionalProperties':False}
                    group_required = [p['name'] for p in params if p.get('required')]
                    if group_required:
                        group['required'] = group_required
                        required.append(location)
                    props[location] = group
                media_type = None
                body = operation.get('requestBody')
                if body:
                    content = body['content']
                    media_type = next((m for m in ('application/json','multipart/form-data','application/x-www-form-urlencoded') if m in content), next(iter(content)))
                    body_schema = deepcopy(content[media_type]['schema'])
                    if media_type == 'multipart/form-data':
                        if '$ref' in body_schema: body_schema = deepcopy(components[body_schema['$ref'].rsplit('/',1)[-1]])
                        for key, field in body_schema.get('properties', {}).items():
                            if field.get('format') == 'binary' or field.get('contentMediaType') == 'application/octet-stream':
                                body_schema['properties'][key] = deepcopy(FILE_SCHEMA)
                    props['body'] = body_schema
                    if body.get('required'): required.append('body')
                schema = schema_with_defs({'type':'object','properties':props,'required':required,'additionalProperties':False}, components)
                permission = 'read' if method == 'GET' else 'write'
                if method == 'DELETE' or module in {'backups'} and method != 'GET': permission = 'admin'
                elif method != 'GET' and module in {'browser','docker','terminal','sessions','docker-terminals','transforms','intruder','repeater','websockets','sse','crawler','jwt','graphql','pocs','ai','routing','intercept','proxy'}: permission = 'execute'
                if module == 'browser' and route.name in {'close_browser','agent_close_session'}: permission = 'execute'
                stateless = policy.get('stateless',route.endpoint.__module__.endswith('.agent_utilities') and '{project_id}' not in path)
                if type(stateless) is not bool or stateless and '{project_id}' in path:
                    raise ValueError('Project capabilities cannot bypass project grants as stateless operations')
                global_only = not stateless and ('{project_id}' not in path or module == 'intercept' or route.name in {'send_ai_message','stream_ai_message'})
                if method == 'WEBSOCKET': permission = 'execute'
                permission = policy.get('permission',permission)
                if permission not in {'read','write','execute','admin'}: raise ValueError('Invalid MCP permission')
                global_only = policy.get('global_only',global_only)
                if type(global_only) is not bool or global_only and stateless: raise ValueError('Invalid MCP data scope policy')
                description = operation.get('description') or operation.get('summary') or route.name.replace('_',' ').capitalize()
                capability = Capability(base,module,method,path,description,permission,schema,media_type,global_only,operation.get('operationId',base),stateless)
                if base in self.capabilities or base in self.streams:
                    raise ValueError(f'Duplicate stable MCP capability: {base}')
                (self.streams if method == 'WEBSOCKET' else self.capabilities)[base] = capability
        self.digest = hashlib.sha256(json.dumps([c.public() for c in self.capabilities.values()],sort_keys=True).encode()).hexdigest()

    def visible(self, principal, streams=False):
        entries = self.streams if streams else self.capabilities
        return [c for c in entries.values() if principal.allows_module(c.module,c.permission) and (not c.global_only or principal.allow_global)]

    def contract(self):
        return {'catalog_version':CATALOG_VERSION,'capabilities':[
            {'name':c.name,'module':c.module,'method':c.method,'path':c.path,'permission':c.permission,'global_only':c.global_only,'stateless':c.stateless,
             'schema_sha256':hashlib.sha256(json.dumps(c.schema,sort_keys=True).encode()).hexdigest()}
            for c in sorted(list(self.capabilities.values())+list(self.streams.values()),key=lambda c:c.name)]}

    def summary(self, principal=None):
        manifest=self.manifest(principal)
        return {'catalog_version':CATALOG_VERSION,'digest':self.digest,'modules':[
            {**{k:v for k,v in module.items() if k not in {'operations','channels'}},'operation_count':len(module['operations']),'channel_count':len(module['channels'])}
            for module in manifest['modules']], 'excluded':manifest['excluded']}

    def manifest(self, principal=None):
        capabilities = self.visible(principal) if principal else list(self.capabilities.values())
        streams = self.visible(principal, streams=True) if principal else list(self.streams.values())
        modules = sorted({c.module for c in capabilities + streams})
        return {'catalog_version':CATALOG_VERSION, 'digest':self.digest, 'modules':[
            {'id':m,'title':MODULES[m][0],'workflow':MODULES[m][1], 'skill_uri':f'awe://skills/{m}/SKILL.md',
             'resource_uri':f'awe://modules/{m}', 'operations':[c.public() for c in capabilities if c.module == m],
             'channels':[c.public() for c in streams if c.module == m]} for m in modules], 'excluded':self.excluded}
