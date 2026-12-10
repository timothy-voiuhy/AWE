"""Real origin, TCP proxy, Mongo persistence, REST controls and MCP lifecycle."""
import asyncio
import base64
import json
from pathlib import Path

import httpx
import pytest
from bson import ObjectId

from test_backups import mongo  # isolated, disposable MongoDB container fixture
from awe_backend.config import Settings
from awe_backend.main import create_app
from awe_backend.mcp.access import GrantInput
from awe_backend.projects import ProjectStore
from awe_backend.schemas import ProjectCreate
from proxy._sse import SSEStore


@pytest.mark.asyncio
async def test_real_sse_capture_event_edit_manual_session_mcp_and_project_isolation(tmp_path, monkeypatch, mongo):
    mongo_client, uri=mongo
    database=mongo_client.awe_proxy_traffic
    import proxy.server as proxy_module
    import proxy._ca as certificates
    for name,relative in [('ROOT_CERT_FILE','ca.pem'),('PRIVATE_KEY_FILE','ca.key'),('CERTIFICATE_FILE','ca.crt'),('CERT_CACHE_DIR','hosts')]:
        monkeypatch.setattr(certificates,name,str(tmp_path/relative))
    monkeypatch.setenv('AWE_WORKSPACE_DIR',str(tmp_path/'projects'))
    monkeypatch.setenv('AWE_PROXY_CONTROL_HOST','127.0.0.1');monkeypatch.setenv('AWE_PROXY_CONTROL_PORT','0')
    monkeypatch.setattr(proxy_module,'_CONTROL_PORT_FILE',tmp_path/'control')
    class Capture:
        def capture(self,*args,**kwargs):pass
        def shutdown(self):pass
        def flush(self):pass
        def stats(self):return {}
        def configure(self,*args):pass
    monkeypatch.setattr(proxy_module,'TrafficStore',Capture);monkeypatch.setattr(proxy_module,'WSStore',Capture)
    monkeypatch.setattr(proxy_module,'SSEStore',lambda:SSEStore(database=lambda:database))
    release=asyncio.Event();target_tasks=set()
    async def origin(reader,writer):
        task=asyncio.current_task();target_tasks.add(task)
        try:
            head=await reader.readuntil(b'\r\n\r\n')
            length=next((int(line.partition(b':')[2]) for line in head.split(b'\r\n') if line.lower().startswith(b'content-length:')),0)
            if length:await reader.readexactly(length)
            writer.write(b'HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\nid: 1\nevent: update\ndata: original\n\n');await writer.drain()
            await release.wait()
            writer.write(b'id: 2\ndata: second\n\n');await writer.drain()
        finally:
            target_tasks.discard(task);writer.close()
            await writer.wait_closed()
    target=await asyncio.start_server(origin,'127.0.0.1',0)
    url=f'http://127.0.0.1:{target.sockets[0].getsockname()[1]}/events'
    proxy=proxy_module.ProxyServer(port=0,http3=False)
    runner=asyncio.create_task(proxy.start())
    app=None
    try:
        async with asyncio.timeout(5):
            while not proxy._ready:
                if runner.done():await runner
                await asyncio.sleep(.01)
        settings=Settings(auth_enabled=False,workspace_dir=tmp_path/'projects',mongo_uri=uri,proxy_control_port=proxy._control.port,
                          mcp_store_path=tmp_path/'mcp.sqlite3',auth_file=tmp_path/'auth.json')
        store=ProjectStore(settings.workspace_dir)
        alpha,beta=[store.create(ProjectCreate(name=name,target=url)) for name in ('Alpha','Beta')]
        app=create_app(settings);app.router.on_startup.clear();app.router.on_shutdown.clear()
        integration=app.state.mcp
        integration.access.configure(integration.defaults.model_copy(update={'enabled':True}))
        issued=integration.access.create('local',GrantInput(name='SSE fixture',modules=['sse'],projects=[alpha.id],permissions=['read','execute']))
        async with app.router.lifespan_context(app), httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://localhost') as api:
            async def rpc(name,arguments):
                response=await api.post('/api/v1/mcp',headers={'Authorization':'Bearer '+issued['token'],'Accept':'application/json, text/event-stream','Mcp-Protocol-Version':'2025-11-25'},
                    json={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':name,'arguments':arguments}})
                assert response.status_code==200,response.text
                value=response.json()['result'];assert not value.get('isError'),value
                return value.get('structuredContent',{})
            async with httpx.AsyncClient(proxy=f'http://127.0.0.1:{proxy._port}',trust_env=False,timeout=5) as browser:
                # No event-stream Accept: discovery must use response headers.
                async with browser.stream('GET',url,headers={'X-AWE-Project-ID':alpha.id}) as response:
                    chunks=response.aiter_bytes()
                    assert b'data: original' in await asyncio.wait_for(anext(chunks),2)
                    async with asyncio.timeout(3):
                        while not proxy._sse_gate.active:await asyncio.sleep(.01)
                    identifier=next(iter(proxy._sse_gate.active))
                    await asyncio.to_thread(proxy._sse_store.flush)
                    base=f'/api/v1/projects/{alpha.id}/sse/connections/{identifier}'
                    assert (await api.get(base)).json()['project_id']==alpha.id
                    assert (await api.get(f'/api/v1/projects/{beta.id}/sse/connections/{identifier}/events')).status_code==404
                    assert (await api.put(base+'/intercept',json={'enabled':True})).status_code==200
                    release.set()
                    async with asyncio.timeout(3):
                        while not (pending:=(await api.get(base+'/live')).json()['pending']):await asyncio.sleep(.01)
                    assert pending['data']=='second'
                    edited=await api.post(base+'/decisions',json={'decision_id':pending['id'],'decision':'forward','data':'edited through AWE','event_id':'3'})
                    assert edited.status_code==200,edited.text
                    assert b'data: edited through AWE' in b''.join([chunk async for chunk in chunks])
                await asyncio.to_thread(proxy._sse_store.flush)
                records=(await api.get(base+'/events')).json()['items']
                assert [row['data'] for row in records]==['original','second']
                assert records[-1]['decision']=='edited'
                assert (await api.get(base)).json()['last_event_id']=='3'
                assert b'edited through AWE' in base64.b64decode(records[-1]['delivered_b64'])
                exported=await api.get(base+'/export')
                exported_records=[json.loads(line) for line in exported.text.splitlines()]
                assert exported.status_code==200 and exported_records[0]['type']=='connection'
                assert b'edited through AWE' in base64.b64decode(exported_records[-1]['delivered_b64'])
            # Start a real manual stream through MCP; hold its first event.
            started=await rpc('awe.sse.create_sse_session',{'path':{'project_id':alpha.id},'body':{'url':url,'intercept_events':True}})
            manual=started['data']['id']
            service=app.state.sse_sessions
            async with asyncio.timeout(3):
                while manual not in service.gate.pending:await asyncio.sleep(.01)
            await asyncio.to_thread(service.store.flush)
            status=await rpc('awe.sse.sse_live_status',{'path':{'project_id':alpha.id,'connection_id':manual}})
            assert status['data']['pending']['data']=='original'
            await rpc('awe.sse.resolve_sse_event',{'path':{'project_id':alpha.id,'connection_id':manual},'body':{'decision_id':status['data']['pending']['id'],'decision':'drop'}})
            await rpc('awe.sse.stop_sse_stream',{'path':{'project_id':alpha.id,'connection_id':manual}})
            await asyncio.to_thread(service.store.flush)
            assert database.sse_connections.find_one({'_id':ObjectId(manual)})['status']=='stopped'
            assert database.sse_events.count_documents({'connection_id':manual,'decision':'drop'})==1
    finally:
        release.set()
        if app and hasattr(app.state,'sse_sessions'):await app.state.sse_sessions.shutdown()
        await proxy.stop();runner.cancel();await asyncio.gather(runner,return_exceptions=True)
        target.close();await target.wait_closed()
        for task in list(target_tasks):task.cancel()
        await asyncio.gather(*target_tasks,return_exceptions=True)
