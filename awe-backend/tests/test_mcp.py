import asyncio
import base64
from io import BytesIO
import json
from pathlib import Path
import zipfile

from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator
import pytest

from awe_backend.auth import CSRF_HEADER
from awe_backend.config import Settings
from awe_backend.main import create_app
from awe_backend.mcp.access import GrantInput
from awe_backend.mcp.cli import install_archive
from awe_backend.projects import ProjectStore
from awe_backend.routes.dependencies import get_repository_factory
from awe_backend.schemas import ProjectCreate


@pytest.fixture
def instance(tmp_path):
    settings = Settings(workspace_dir=tmp_path/'projects',auth_file=tmp_path/'auth.json',mcp_store_path=tmp_path/'mcp'/'access.sqlite3',
                        secret_key='mcp-integration-test-secret-isolated',legacy_src_dir=tmp_path/'src')
    app = create_app(settings)
    # These tests exercise real middleware/routes/protocol without starting Docker/browser workers.
    app.router.on_startup.clear(); app.router.on_shutdown.clear()
    store = ProjectStore(settings.workspace_dir)
    first,second = [store.create(ProjectCreate(name=n,target='https://example.test')) for n in ('First','Second')]
    registry = tmp_path/'resources'/'methodology'
    registry.mkdir(parents=True)
    (registry/'descriptions').mkdir()
    (registry/'descriptions'/'check.md').write_text('Inspect the response and retain evidence.')
    (registry/'registry.json').write_text(json.dumps({'categories':[{'id':'web','name':'Web','accent':'#fff','icon':'*','vulnerabilities':[{'id':'auth-check','name':'Authorization','description_file':'check.md'}]}]}))
    states = {}
    class Repository:
        def load_methodology_states(self): return dict(states)
        def save_methodology_state(self,data): states.update(data)
    app.dependency_overrides[get_repository_factory] = lambda: lambda directory: Repository()
    with TestClient(app,base_url='http://localhost') as client:
        setup = client.post('/api/v1/auth/setup',json={'username':'owner','password':'mcp-test-owner-password'})
        assert setup.status_code == 201
        csrf = setup.json()['csrf_token']
        configuration = app.state.mcp.defaults.model_copy(update={'enabled':True})
        app.state.mcp.access.configure(configuration)
        def grant(modules=['*'],permissions=['read','write','execute','admin'],projects=None,allow_global=True):
            response = client.post('/api/v1/integrations/mcp/tokens',headers={CSRF_HEADER:csrf},json={
                'name':'Test agent','modules':modules,'permissions':permissions,'projects':projects if projects is not None else [first.id],
                'allow_global':allow_global})
            assert response.status_code == 201,response.text
            return response.json()
        yield app,client,first.id,second.id,grant,csrf


def rpc(client,token,method,params=None,identifier=1):
    response = client.post('/api/v1/mcp',headers={'Authorization':'Bearer '+token,'Accept':'application/json, text/event-stream','Mcp-Protocol-Version':'2025-11-25'},
                           json={'jsonrpc':'2.0','id':identifier,'method':method,'params':params or {}})
    assert response.status_code == 200,response.text
    body = response.json()
    assert 'error' not in body,body
    return body['result']


def call(client,token,name,arguments=None):
    return rpc(client,token,'tools/call',{'name':name,'arguments':arguments or {}})


def test_catalog_covers_all_modules_and_emits_valid_stable_schemas(instance):
    app,client,first,second,grant,csrf = instance
    catalog = app.state.mcp.catalog
    assert len(catalog.capabilities)>=220 and len(catalog.streams)>=5
    assert {'notebook','models','testing-flow','transforms','repeater','websockets','sse','crawler','vault','docker'} <= {c.module for c in catalog.capabilities.values()}
    for capability in list(catalog.capabilities.values())+list(catalog.streams.values()):
        Draft202012Validator.check_schema(capability.schema)
        assert len(capability.name)<=64
        assert '/auth/' not in capability.path and '/integrations/mcp' not in capability.path
    assert app.state.mcp.catalog.digest == create_app(app.state.mcp.settings).state.mcp.catalog.digest
    contract_path=Path(__file__).parent/'fixtures'/'mcp-capabilities-v1.json'
    assert json.loads(contract_path.read_text())==catalog.contract(), 'Review capability compatibility and regenerate the catalog contract deliberately'
    credential = grant()
    initial = rpc(client,credential['token'],'initialize',{'protocolVersion':'2025-11-25','capabilities':{},'clientInfo':{'name':'test','version':'1'}})
    assert initial['serverInfo']['name']=='awe'
    names,cursor = [],None
    while True:
        page = rpc(client,credential['token'],'tools/list',{'cursor':cursor} if cursor else {})
        names.extend(t['name'] for t in page['tools'])
        cursor = page.get('nextCursor')
        if not cursor: break
    assert set(catalog.capabilities)<=set(names)
    assert len(names)==len(set(names))


def test_catalog_search_finds_module_titles_and_preserves_grants(instance):
    app,client,first,second,grant,csrf = instance
    token = grant(modules=['notebook','models'],permissions=['read'],allow_global=False)['token']
    def search(**arguments):
        result = call(client,token,'awe.catalog.search',arguments)
        assert not result.get('isError'),result
        return result['structuredContent']['capabilities']
    notes = search(query=' NOTES ')
    assert notes and {item['module'] for item in notes} == {'notebook'}
    assert 'awe.notebook.index' in {item['name'] for item in notes}
    assert all(item['permission'] == 'read' for item in notes)
    diagrams = search(query='diagrams')
    assert diagrams and {item['module'] for item in diagrams} == {'models'}
    assert not search(query='notes',module='models')
    assert not search(query='notes',module='projects')
    assert not search(query='no-matching-capability')
    assert search(query='awe.models.get')[0]['name'] == 'awe.models.get'


def test_desktop_control_advertises_fixed_backend_instead_of_frontend_origin(instance):
    app,client,first,second,grant,csrf = instance
    assert client.get('/api/v1/integrations/mcp').json()['endpoint'] == '/api/v1/mcp'
    app.state.mcp_endpoint = 'http://127.0.0.1:33153/api/v1/mcp'
    assert client.get('/api/v1/integrations/mcp').json()['endpoint'] == 'http://127.0.0.1:33153/api/v1/mcp'


def test_sse_module_advertises_skill_and_enforces_execution_grants(instance):
    app,client,first,second,grant,csrf=instance
    token=grant(modules=['sse'],permissions=['read'],allow_global=False)['token']
    tools=rpc(client,token,'tools/list')['tools']
    assert any(tool['name']=='awe.sse.list_sse_events' for tool in tools)
    assert not any(tool['name']=='awe.sse.create_sse_session' for tool in tools)
    resource=rpc(client,token,'resources/read',{'uri':'awe://skills/sse/SKILL.md'})
    assert 'Last-Event-ID' in resource['contents'][0]['text']
    denied=call(client,token,'awe.sse.create_sse_session',{'path':{'project_id':first},'body':{'url':'https://example.test/events'}})
    assert denied['structuredContent']['status']==403


def test_notebook_lifecycle_revision_conflicts_and_project_isolation(instance):
    app,client,first,second,grant,csrf = instance
    credential = grant(modules=['notebook'],allow_global=False)
    token = credential['token']
    created = call(client,token,'awe.notebook.create_note',{'path':{'project_id':first},'body':{'title':'Findings','content':'Initial evidence'}})
    assert not created.get('isError'),created
    note = created['structuredContent']['data']
    arguments = {'path':{'project_id':first,'note_id':note['id']},'body':{'title':'Findings','content':'Confirmed evidence','expected_revision':note['revision']}}
    updated = call(client,token,'awe.notebook.update_note',arguments)
    assert updated['structuredContent']['data']['content']=='Confirmed evidence'
    conflict = call(client,token,'awe.notebook.update_note',arguments)
    assert conflict['isError'] and conflict['structuredContent']['status']==409
    denied = call(client,token,'awe.notebook.get_note',{'path':{'project_id':second,'note_id':note['id']}})
    assert denied['isError'] and denied['structuredContent']['status']==403
    events = client.get('/api/v1/integrations/mcp/audit').json()
    assert [e['status'] for e in events] == [201,200,409,403]
    assert 'Confirmed evidence' not in json.dumps(events)


def test_attachment_delete_is_discoverable_only_to_admin_and_requires_current_revision(instance):
    app,client,first,second,grant,csrf = instance
    token = grant(modules=['notebook'],allow_global=False)['token']
    uploaded = call(client,token,'awe.notebook.upload_attachment',{'path':{'project_id':first},'body':{'upload':{'filename':'test.bin','content_base64':'AP+A'}}})
    attachment_id = uploaded['structuredContent']['data']['id']
    arguments = {'path':{'project_id':first,'attachment_id':attachment_id}}
    info = call(client,token,'awe.notebook.attachment_metadata',arguments)['structuredContent']['data']
    read_write = grant(modules=['notebook'],permissions=['read','write'],allow_global=False)['token']
    assert 'awe.notebook.delete_attachment' not in {t['name'] for t in rpc(client,read_write,'tools/list')['tools']}
    delete = {**arguments,'query':{'revision':info['revision']}}
    assert call(client,read_write,'awe.notebook.delete_attachment',delete)['structuredContent']['status'] == 403
    assert call(client,token,'awe.notebook.delete_attachment',{**delete,'path':{'project_id':second,'attachment_id':attachment_id}})['structuredContent']['status'] == 403
    assert call(client,token,'awe.notebook.delete_attachment',{**arguments,'query':{'revision':'0'*64}})['structuredContent']['status'] == 409
    tools = rpc(client,token,'tools/list')['tools']
    assert next(t for t in tools if t['name']=='awe.notebook.delete_attachment')['annotations']['destructiveHint']
    assert call(client,token,'awe.notebook.delete_attachment',delete)['structuredContent']['status'] == 204
    assert call(client,token,'awe.notebook.attachment_metadata',arguments)['structuredContent']['status'] == 404


def test_credential_edit_keeps_token_expiry_and_applies_new_grants(instance):
    app,client,first,second,grant,csrf = instance
    credential = grant(modules=['notebook'],permissions=['read','write'],projects=[first,second],allow_global=True)
    url = '/api/v1/integrations/mcp/tokens/'+credential['id']
    before = next(row for row in client.get('/api/v1/integrations/mcp/tokens').json() if row['id']==credential['id'])
    with app.state.mcp.access.connection() as db:
        digest = db.execute('SELECT digest FROM grants WHERE id=?',(credential['id'],)).fetchone()['digest']
    payload = {'name':'Renamed agent','modules':['notebook','models'],'projects':[second],'permissions':['read','admin'],'allow_global':False,'expected_revision':before['revision']}
    assert client.put(url,json=payload).status_code == 403
    assert client.put(url,headers={CSRF_HEADER:csrf},json={**payload,'modules':['unknown']}).status_code == 422
    assert client.put(url,headers={CSRF_HEADER:csrf},json={**payload,'projects':['missing']}).status_code == 404
    response = client.put(url,headers={CSRF_HEADER:csrf},json=payload)
    assert response.status_code == 200,response.text
    updated = response.json()
    assert updated['revision'] != before['revision']
    assert updated['expires'] == before['expires'] and updated['created'] == before['created']
    assert updated['name'] == 'Renamed agent' and updated['policy']['permissions'] == ['read','admin']
    assert 'token' not in updated and 'digest' not in updated
    with app.state.mcp.access.connection() as db:
        assert db.execute('SELECT digest FROM grants WHERE id=?',(credential['id'],)).fetchone()['digest'] == digest
    token = credential['token']
    assert call(client,token,'awe.notebook.index',{'path':{'project_id':first}})['structuredContent']['status'] == 403
    assert call(client,token,'awe.notebook.index',{'path':{'project_id':second}})['structuredContent']['status'] == 200
    assert call(client,token,'awe.models.list_models',{'path':{'project_id':second}})['structuredContent']['status'] == 200
    assert call(client,token,'awe.notebook.create_note',{'path':{'project_id':second},'body':{'title':'Denied'}})['structuredContent']['status'] == 403
    assert 'awe.notebook.delete_attachment' in {t['name'] for t in rpc(client,token,'tools/list')['tools']}
    assert not app.state.mcp.access.verify(token).allow_global
    assert client.put(url,headers={CSRF_HEADER:csrf},json=payload).status_code == 409
    assert client.put(url.replace(credential['id'],'missing'),headers={CSRF_HEADER:csrf},json=payload).status_code == 404
    # Another account's credential cannot be edited through this owner's session.
    from awe_backend.mcp.access import GrantUpdate
    assert app.state.mcp.access.update(credential['id'],'different-owner',GrantUpdate(**{**payload,'expected_revision':updated['revision']})) is None
    assert client.delete(url,headers={CSRF_HEADER:csrf}).status_code == 204
    assert client.put(url,headers={CSRF_HEADER:csrf},json={**payload,'expected_revision':updated['revision']}).status_code == 409


def test_credential_edit_invalidates_discovery_cursors_and_cannot_revive_expiry(instance):
    app,client,first,second,grant,csrf = instance
    credential = grant()
    token = credential['token']
    first_page = rpc(client,token,'tools/list')
    assert first_page.get('nextCursor')
    current = next(row for row in client.get('/api/v1/integrations/mcp/tokens').json() if row['id']==credential['id'])
    url = '/api/v1/integrations/mcp/tokens/'+credential['id']
    payload = {**current['policy'],'name':'Changed agent','expected_revision':current['revision']}
    stranger = TestClient(app,base_url='http://localhost')
    assert stranger.put(url,headers={'Authorization':'Bearer '+token},json=payload).status_code == 401
    response = client.put(url,headers={CSRF_HEADER:csrf},json=payload)
    assert response.status_code == 200
    outdated = client.post('/api/v1/mcp',headers={'Authorization':'Bearer '+token,'Accept':'application/json, text/event-stream','Mcp-Protocol-Version':'2025-11-25'},json={'jsonrpc':'2.0','id':1,'method':'tools/list','params':{'cursor':first_page['nextCursor']}})
    assert 'error' in outdated.json()
    assert rpc(client,token,'tools/list')['tools']
    with app.state.mcp.access.connection() as db:
        db.execute('UPDATE grants SET expires=0 WHERE id=?',(credential['id'],))
    assert client.put(url,headers={CSRF_HEADER:csrf},json={**payload,'expected_revision':response.json()['revision']}).status_code == 409


def test_models_and_testing_flow_are_operational_not_just_discovery(instance):
    app,client,first,second,grant,csrf = instance
    token = grant()['token']
    created = call(client,token,'awe.models.create',{'path':{'project_id':first},'body':{'title':'System','scene':{'elements':[{'id':'api','type':'rectangle','x':10,'y':20,'width':100,'height':50}]}}})
    assert not created.get('isError'),created
    model = created['structuredContent']['data']
    assert model['scene']['elements'][0]['id']=='api'
    renamed = call(client,token,'awe.models.update',{'path':{'project_id':first,'model_id':model['id']},'body':{'title':'API boundary','scene':model['scene'],'expected_revision':model['revision']}})
    assert renamed['structuredContent']['data']['title']=='API boundary'
    category = call(client,token,'awe.testing-flow.list_methodology',{'path':{'project_id':first}})
    assert category['structuredContent']['data'][0]['vulnerabilities'][0]['status']=='not_tested'
    detail = call(client,token,'awe.testing-flow.get_methodology_detail',{'path':{'project_id':first,'vuln_id':'auth-check'}})
    assert 'retain evidence' in detail['structuredContent']['data']['description']
    updated = call(client,token,'awe.testing-flow.update_methodology_status',{'path':{'project_id':first,'vuln_id':'auth-check'},'body':{'status':'in_progress','notes':'Reviewing access boundaries'}})
    assert updated['structuredContent']['data']['status']=='in_progress'


def test_authentication_revocation_permissions_and_control_plane(instance):
    app,client,first,second,grant,csrf = instance
    assert client.post('/api/v1/mcp',json={}).status_code==401
    assert client.post('/api/v1/integrations/mcp/tokens',json={}).status_code==403
    credential = grant(modules=['notebook'],permissions=['read'],allow_global=False)
    assert call(client,credential['token'],'awe.notebook.create_note',{'path':{'project_id':first},'body':{'title':'Denied'}})['structuredContent']['status']==403
    tools = rpc(client,credential['token'],'tools/list')['tools']
    assert not any(t['name']=='awe.notebook.create_note' for t in tools)
    assert call(client,credential['token'],'awe.projects.list_projects')['structuredContent']['status']==403
    assert call(client,credential['token'],'awe.catalog.projects')['structuredContent']['items'][0]['id']==first
    # Machine credentials cannot mint credentials or bypass browser CSRF.
    other = TestClient(app,base_url='http://localhost')
    assert other.get('/api/v1/integrations/mcp/tokens',headers={'Authorization':'Bearer '+credential['token']}).status_code==401
    assert client.delete('/api/v1/integrations/mcp/tokens/'+credential['id'],headers={CSRF_HEADER:csrf}).status_code==204
    assert client.post('/api/v1/mcp',headers={'Authorization':'Bearer '+credential['token']},json={}).status_code==401


def test_resources_prompts_and_portable_skills(instance,tmp_path):
    app,client,first,second,grant,csrf = instance
    token = grant(modules=['notebook','models','testing-flow'],allow_global=False)['token']
    resources = rpc(client,token,'resources/list')['resources']
    assert any(r['uri']=='awe://skills/testing-flow/SKILL.md' for r in resources)
    text = rpc(client,token,'resources/read',{'uri':'awe://skills/models/SKILL.md'})['contents'][0]['text']
    assert 'expected_revision' in text and text.startswith('---\nname: awe-models\n')
    prompts = rpc(client,token,'prompts/list')['prompts']
    assert any(p['name']=='awe.testing-flow.workflow' for p in prompts)
    prompt = rpc(client,token,'prompts/get',{'name':'awe.testing-flow.workflow','arguments':{'project_id':first}})
    assert first in prompt['messages'][0]['content']['text']
    exported = call(client,token,'awe.skills.export',{'modules':['awe','notebook','models','testing-flow']})
    identifier = exported['structuredContent']['output']['id']
    output,offset = bytearray(),0
    while True:
        page = call(client,token,'awe.files.read',{'id':identifier,'offset':offset,'length':1024})['structuredContent']
        output.extend(base64.b64decode(page['content_base64'])); offset=page['next_offset']
        if page['eof']: break
    archive = tmp_path/'skills.zip'; archive.write_bytes(output)
    installed = install_archive(archive,tmp_path/'installed')
    assert installed==['awe','awe-models','awe-notebook','awe-testing-flow']
    with pytest.raises(FileExistsError): install_archive(archive,tmp_path/'installed')
    other = grant()['token']
    assert call(client,other,'awe.files.read',{'id':identifier})['structuredContent']['status']==404


def test_imports_exports_large_output_and_untrusted_paths(instance):
    app,client,first,second,grant,csrf = instance
    token = grant()['token']
    imported = call(client,token,'awe.notebook.import_markdown',{'path':{'project_id':first},'body':{'upload':{'filename':'Finding.md','content_base64':base64.b64encode(b'# Evidence\n\nImported finding').decode(),'media_type':'text/markdown'}}})
    assert not imported.get('isError'),imported
    note=imported['structuredContent']['data']
    exported = call(client,token,'awe.notebook.export',{'path':{'project_id':first}})
    assert exported['structuredContent']['output']['mime']=='application/zip'
    rejected = call(client,token,'awe.notebook.get_note',{'path':{'project_id':first,'note_id':'../outside'}})
    assert rejected['isError'] and rejected['structuredContent']['status']==422
    wrong = call(client,token,'awe.notebook.get_note',{'path':[]})
    assert wrong['isError'] and wrong['structuredContent']['status']==422


def test_dns_rebinding_and_disabled_integration(instance):
    app,client,first,second,grant,csrf = instance
    token=grant()['token']
    response=client.post('/api/v1/mcp',headers={'Authorization':'Bearer '+token,'Host':'attacker.test','Accept':'application/json, text/event-stream'},json={'jsonrpc':'2.0','id':1,'method':'tools/list'})
    assert response.status_code==421
    response=client.post('/api/v1/mcp',headers={'Authorization':'Bearer '+token,'Origin':'https://attacker.test','Accept':'application/json, text/event-stream'},json={'jsonrpc':'2.0','id':1,'method':'tools/list'})
    assert response.status_code==403
    configuration=app.state.mcp.configuration().model_copy(update={'allowed_origins':['https://agent.example.test']})
    app.state.mcp.access.configure(configuration)
    preflight=client.options('/api/v1/mcp',headers={'Origin':'https://agent.example.test','Access-Control-Request-Method':'POST','Access-Control-Request-Headers':'authorization,content-type,mcp-protocol-version'})
    assert preflight.status_code==200
    assert preflight.headers['access-control-allow-origin']=='https://agent.example.test'


def test_server_configuration_persists_and_disables_protocol_without_locking_out_ui(instance):
    from awe_backend.mcp.access import AccessStore
    app,client,first,second,grant,csrf = instance
    token=grant()['token']
    configuration=client.get('/api/v1/integrations/mcp').json()['configuration']
    with app.state.mcp.access.connection() as db:
        assert db.execute('PRAGMA user_version').fetchone()[0]==1
    configuration.update(enabled=False,call_timeout_seconds=45)
    assert client.put('/api/v1/integrations/mcp/configuration',json=configuration).status_code==403
    assert client.put('/api/v1/integrations/mcp/configuration',json=configuration,headers={CSRF_HEADER:csrf}).status_code==200
    assert client.post('/api/v1/mcp',headers={'Authorization':'Bearer '+token},json={}).status_code==503
    assert not client.get('/api/v1/integrations/mcp').json()['enabled']
    persisted=AccessStore(app.state.mcp.settings.mcp_store_path).configuration(app.state.mcp.defaults)
    assert not persisted.enabled and persisted.call_timeout_seconds==45
    configuration['enabled']=True
    assert client.put('/api/v1/integrations/mcp/configuration',json=configuration,headers={CSRF_HEADER:csrf}).status_code==200
    assert rpc(client,token,'tools/list')['tools']


def test_persistent_websocket_channels_are_owned_and_close_on_revocation(instance,monkeypatch):
    from contextlib import asynccontextmanager
    app,client,first,second,grant,csrf=instance
    class Echo:
        def __init__(self): self.queue=asyncio.Queue()
        async def send(self,value): await self.queue.put(value)
        def __aiter__(self): return self
        async def __anext__(self): return await self.queue.get()
    @asynccontextmanager
    async def connect(*args,**kwargs): yield Echo()
    async def socket_for(*args): return None
    monkeypatch.setattr('awe_backend.routes.websocket_live.websockets.connect',connect)
    monkeypatch.setattr('awe_backend.routes.websocket_live.policy.socket_for',socket_for)
    credential=grant(modules=['websockets'],permissions=['execute'],allow_global=False)
    token=credential['token']
    opened=call(client,token,'awe.channels.open',{'name':'awe.websockets.live_websocket','arguments':{'path':{'project_id':first}}})
    assert not opened.get('isError'),opened
    identifier=opened['structuredContent']['channel_id']
    assert not call(client,token,'awe.channels.send',{'channel_id':identifier,'text':json.dumps({'url':'wss://example.test/socket'})}).get('isError')
    ready=call(client,token,'awe.channels.receive',{'channel_id':identifier,'timeout_ms':1000})
    assert json.loads(ready['structuredContent']['frames'][0]['text'])=={'type':'ready'}
    call(client,token,'awe.channels.send',{'channel_id':identifier,'text':'through-the-AWE-session'})
    echoed=call(client,token,'awe.channels.receive',{'channel_id':identifier,'timeout_ms':1000})
    assert echoed['structuredContent']['frames'][0]['text']=='through-the-AWE-session'
    other=grant()['token']
    assert call(client,other,'awe.channels.receive',{'channel_id':identifier})['structuredContent']['status']==404
    current = next(row for row in client.get('/api/v1/integrations/mcp/tokens').json() if row['id']==credential['id'])
    changed = client.put('/api/v1/integrations/mcp/tokens/'+credential['id'],headers={CSRF_HEADER:csrf},json={**current['policy'],'name':'Updated channel agent','expected_revision':current['revision']})
    assert changed.status_code == 200,changed.text
    assert not app.state.mcp.channels.rows
    assert call(client,token,'awe.channels.receive',{'channel_id':identifier})['structuredContent']['status']==404
    reopened = call(client,token,'awe.channels.open',{'name':'awe.websockets.live_websocket','arguments':{'path':{'project_id':first}}})
    assert not reopened.get('isError'),reopened
    assert client.delete('/api/v1/integrations/mcp/tokens/'+credential['id'],headers={CSRF_HEADER:csrf}).status_code==204
    assert not app.state.mcp.channels.rows


def test_local_utility_modules_and_scoped_graphql(instance,monkeypatch):
    app,client,first,second,grant,csrf=instance
    token=grant(modules=['decoder','comparer','jwt','graphql'],allow_global=False)['token']
    decoded=call(client,token,'awe.decoder.decode_recipe',{'body':{'value':'SGVsbG8=','steps':[{'operation':'base64-decode'}]}})
    assert decoded['structuredContent']['data']['text']=='Hello'
    compared=call(client,token,'awe.comparer.compare',{'body':{'left':'{"a":1,"b":2}','right':'{"b":2,"a":1}','mode':'json'}})
    assert compared['structuredContent']['data']['equivalent'] and not compared['structuredContent']['data']['raw_equal']
    signed=call(client,token,'awe.jwt.sign_token',{'body':{'claims':{'sub':'fixture'},'key':'fixture-key-that-is-at-least-thirty-two-characters'}})
    inspected=call(client,token,'awe.jwt.inspect_token',{'body':{'token':signed['structuredContent']['data']['token']}})
    assert inspected['structuredContent']['data']['claims']['sub']=='fixture'
    assert not inspected['structuredContent']['data']['signature_verified']
    rejected=call(client,token,'awe.graphql.execute_graphql',{'path':{'project_id':first},'body':{'url':'https://outside.test/graphql','query':'{ __typename }'}})
    assert rejected['structuredContent']['status']==403


def test_browser_screenshots_are_images_and_owned_downloads(instance):
    from awe_backend.routes.browser_agent import provider
    app,client,first,second,grant,csrf=instance
    token=grant(modules=['browser'],permissions=['read'],allow_global=False)['token']
    calls=[]
    class Native:
        async def command(self,request,project_id,command,args):
            calls.append((project_id,command))
            return {'content_base64':'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aOioAAAAASUVORK5CYII='}
    app.dependency_overrides[provider]=lambda:Native()
    response=call(client,token,'awe.browser.agent_screenshot',{'path':{'project_id':first,'session_id':'existing-tab'}})
    assert not response.get('isError'),response
    assert any(content['type']=='image' and content['mimeType']=='image/png' for content in response['content'])
    assert response['structuredContent']['output']['mime']=='image/png'
    assert calls==[(first,'screenshot')]
    forbidden=call(client,token,'awe.browser.agent_screenshot',{'path':{'project_id':second,'session_id':'existing-tab'}})
    assert forbidden['structuredContent']['status']==403
    assert len(calls)==1


def test_project_marker_does_not_grant_shared_interception_or_ai_delegation(instance):
    app,client,first,second,grant,csrf=instance
    token=grant(modules=['ai','intercept'],permissions=['read','execute'],allow_global=False)['token']
    denied=call(client,token,'awe.intercept.list_pending_intercepts',{'path':{'project_id':first}})
    assert denied['structuredContent']['status']==403
    denied=call(client,token,'awe.ai.send_ai_message',{'path':{'project_id':first,'conversation_id':'conversation'},'body':{'content':'Read context'}})
    assert denied['structuredContent']['status']==403
    denied=call(client,token,'awe.channels.open',{'name':'awe.ai.stream_ai_message','arguments':{'path':{'project_id':first,'conversation_id':'conversation'}}})
    assert denied['structuredContent']['status']==403
