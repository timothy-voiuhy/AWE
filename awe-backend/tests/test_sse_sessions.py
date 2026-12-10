import asyncio
from copy import deepcopy
from types import SimpleNamespace

import httpx
import pytest

from awe_backend.sse_sessions import SSESessionInput, SSESessionManager
from egress import policy


class Store:
    def __init__(self): self.rows={}; self.events=[]
    def create(self,url,method,headers,project_id,source,**metadata):
        from bson import ObjectId
        identifier=str(ObjectId()); self.rows[identifier]={'project_id':project_id,**metadata}; return identifier
    def update(self,identifier,**fields): self.rows[identifier].update(fields)
    def append(self,identifier,frame,decision='forward',delivered=None):
        if frame['kind']!='padding': self.events.append({**deepcopy(frame),'decision':decision,'delivered':delivered})
    def close(self,identifier,status,error): self.update(identifier,status=status,error=error)
    def shutdown(self): pass


async def finished(manager):
    async with asyncio.timeout(3):
        while manager.tasks: await asyncio.sleep(.005)


@pytest.mark.asyncio
async def test_manual_post_stream_reconnects_with_id_and_stops_on_204(tmp_path):
    calls=[]; options=[]; store=Store()
    async def target(request):
        calls.append(request)
        if len(calls)==1: return httpx.Response(200,headers={'Content-Type':'text/event-stream'},content='id: 42\nretry: 250\nevent: update\ndata: 研究者\n\n'.encode())
        return httpx.Response(204)
    def client(**kwargs):
        options.append(kwargs); kwargs.pop('proxy')
        return httpx.AsyncClient(transport=httpx.MockTransport(target),**kwargs)
    manager=SSESessionManager(None,store,client)
    row=manager.start('project',tmp_path,SSESessionInput(url='https://example.test/events',method='POST',headers=[('Authorization','Bearer fixture')],body='{"stream":true}',last_event_id='41',auto_reconnect=True),lambda url:True)
    await finished(manager)
    assert len(calls)==2
    assert calls[0].method=='POST' and calls[0].content==b'{"stream":true}'
    assert calls[0].headers['last-event-id']=='41'
    assert calls[1].headers['last-event-id']=='42'
    assert all(request.headers['authorization']=='Bearer fixture' for request in calls)
    assert store.events[0]['data']=='研究者' and store.events[0]['event']=='update'
    assert store.rows[row['id']]['status']=='closed'
    assert all(option['trust_env'] is False for option in options)
    assert not manager.gate.active


@pytest.mark.asyncio
async def test_manual_interception_edits_and_stop_cancel_inflight_work(tmp_path):
    class Stream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b'id: 42\ndata: original\n\n'
            await asyncio.Event().wait()
    def client(**kwargs):
        kwargs.pop('proxy')
        return httpx.AsyncClient(transport=httpx.MockTransport(lambda request:httpx.Response(200,headers={'content-type':'text/event-stream'},stream=Stream())),**kwargs)
    store=Store(); manager=SSESessionManager(None,store,client)
    row=manager.start('project',tmp_path,SSESessionInput(url='https://example.test/events',intercept_events=True),lambda url:True)
    async with asyncio.timeout(2):
        while row['id'] not in manager.gate.pending: await asyncio.sleep(.001)
    status=await manager.command(row['id'],'project','status')
    with pytest.raises(KeyError): await manager.command(row['id'],'another-project','stop')
    await manager.command(row['id'],'project','resolve',decision_id=status['pending']['id'],decision='forward',data='edited',event_id='43')
    async with asyncio.timeout(2):
        while not store.events: await asyncio.sleep(.001)
    assert store.events[0]['decision']=='edited'
    assert store.rows[row['id']]['last_event_id']=='43'
    await manager.command(row['id'],'project','stop')
    assert store.rows[row['id']]['status']=='stopped' and not manager.tasks and not manager.gate.pending


@pytest.mark.asyncio
async def test_redirects_enforce_scope_before_target_and_strip_cross_origin_credentials(tmp_path):
    calls=[]
    async def target(request):
        calls.append(request)
        if request.url.host=='first.test': return httpx.Response(307,headers={'location':'https://second.test/events','set-cookie':'redirect-secret=private; Domain=.test; Path=/'})
        return httpx.Response(204)
    def client(**kwargs):
        kwargs.pop('proxy')
        return httpx.AsyncClient(transport=httpx.MockTransport(target),**kwargs)
    payload=SSESessionInput(url='https://first.test/events',headers=[('Authorization','Bearer private'),('Cookie','session=private')])
    store=Store(); manager=SSESessionManager(None,store,client)
    row=manager.start('project',tmp_path,payload,lambda url:True)
    await finished(manager)
    assert len(calls)==2 and 'authorization' not in calls[1].headers and 'cookie' not in calls[1].headers
    calls.clear()
    row=manager.start('project',tmp_path,payload,lambda url:'first.test' in url)
    await finished(manager)
    assert len(calls)==1 and store.rows[row['id']]['status']=='error'
    assert 'outside the project scope' in store.rows[row['id']]['error']


@pytest.mark.asyncio
async def test_blocked_tor_does_not_start_a_stream_or_fall_back(tmp_path):
    import json
    (tmp_path/policy.FILE).write_text(json.dumps({'mode':'tor','gateway_state':'blocked'}))
    store=Store(); manager=SSESessionManager(None,store,lambda **kwargs:pytest.fail('No client may be opened'))
    with pytest.raises(policy.RoutingUnavailable): manager.start('project',tmp_path,SSESessionInput(url='https://example.test/events'),lambda url:True)
    assert not store.rows and not manager.tasks
