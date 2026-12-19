import asyncio
import json
from pathlib import Path

import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI
from fastapi.testclient import TestClient

from awe_backend.auth import AuthService, hash_password
from awe_backend.auth_middleware import AuthenticationMiddleware
from awe_backend.config import Settings
from awe_backend.crawler.manager import CrawlManager
from awe_backend.crawler.models import CrawlOptions
from awe_backend.routes.crawler import router, manager
from awe_backend.schemas import ProjectCreate
from test_crawler_engine import target


def application(service, authenticated=False):
    app=FastAPI();app.include_router(router,prefix='/api/v1')
    app.dependency_overrides[manager]=lambda:service
    if authenticated: app.add_middleware(AuthenticationMiddleware,auth=AuthService(service.settings),enabled=True)
    return app


def test_api_project_isolation_pagination_and_complete_exports(tmp_path):
    settings=Settings(workspace_dir=tmp_path,secret_key='fixture-key')
    service=CrawlManager(settings)
    project=service.projects.create(ProjectCreate(name='Crawler',target='https://example.test'))
    other=service.projects.create(ProjectCreate(name='Other',target='https://other.test'))
    store=service.store(project.id)
    options=CrawlOptions(seeds=['https://example.test/?token=seed-secret'])
    run=store.create(options,{'target':project.target,'scope':{'entries':[]}})['id']
    for index in range(25):
        store.request(run,0,{'url':f'https://example.test/api/{index}?token=url-secret','method':'GET','status':200,'headers':[['set-cookie','private-cookie']],
            'request_headers':[['Authorization','Bearer private-token'],['X-AWE-Tool-Source','crawler']],'request_body':'private-body','body':'cHJpdmF0ZS1ib2R5'})
    store.edge(run,'https://example.test/?token=url-secret','https://example.test/result','form',data={'steps':[{'action':'fill','value':'private-password'}]})
    with TestClient(application(service)) as client:
        base=f'/api/v1/projects/{project.id}/crawler/runs/{run}'
        assert client.get(base+'/requests?limit=20').json()['total']==25
        assert len(client.get(base+'/requests?limit=20&offset=20').json()['items'])==5
        assert client.get(base+'/requests?search=/api/24').json()['total']==1
        assert client.get(base+'/requests?persona=1').json()['total']==0
        assert client.get(f'/api/v1/projects/{other.id}/crawler/runs/{run}').status_code==404
        assert client.get(base+'/requests/9999').status_code==404
        assert client.get(base+'/requests?limit=10000').status_code==422
        assert client.get('/api/v1/projects/0000000000000000/crawler/capabilities').status_code==404
        for format in ('json','jsonl','har','urls'):
            response=client.get(base+'/export',params={'format':format});assert response.status_code==200
            assert 'url-secret' in response.text
            assert '[redacted]' not in response.text
            if format != 'urls':
                assert all(value in response.text for value in ('private-cookie', 'private-token', 'private-body', 'X-AWE-Tool-Source'))
            if format == 'json':
                assert 'seed-secret' in response.text and 'private-password' in response.text
        complete = client.get(base+'/export').json()
        assert complete['requests'][0]['body'] == 'cHJpdmF0ZS1ib2R5'
        assert complete['requests'][0]['request_body'] == 'private-body'
        omitted = client.get(base+'/export?include_bodies=false').json()
        assert omitted['requests'][0]['body'] == omitted['requests'][0]['request_body'] == ''
        assert omitted['requests'][0]['body_omitted'] is True
        comparison=store.create(options,{'target':project.target,'scope':{'entries':[]}})['id']
        store.request(comparison,0,{'url':'https://example.test/api/24?token=url-secret','method':'GET','status':404,'body':'b2xk'})
        store.request(comparison,0,{'url':'https://example.test/api/24?token=url-secret','method':'GET','status':200,'body':'bmV3'})
        delta=client.get(f'/api/v1/projects/{project.id}/crawler/compare',params={'left':run,'right':comparison}).json()
        assert len(delta['changed'])==1
        assert delta['changed'][0]['after_status']==200
        assert delta['changed'][0]['content_changed'] is True
        store.delete(comparison)
        assert client.post(base+'/pause').status_code==409
        assert client.delete(base).status_code==204
        assert store.list()==[]


def test_crawler_api_requires_session_and_csrf(tmp_path):
    settings=Settings(workspace_dir=tmp_path,auth_file=tmp_path/'account.json',secret_key='fixture',e2e_username='tester',e2e_password_hash=hash_password('password'))
    service=CrawlManager(settings)
    project=service.projects.create(ProjectCreate(name='Crawler',target='https://example.test'))
    base=f'/api/v1/projects/{project.id}/crawler/runs'
    with TestClient(application(service,True)) as client:
        assert client.get(base).status_code==401
        token,session=AuthService(settings).login('tester','password')
        client.cookies.set('awe_session',token)
        client.cookies.set('awe_csrf',session.csrf)
        assert client.get(base).status_code==200
        assert client.post(base,json={'seeds':['https://example.test']}).status_code==403
        response=client.post(base,json={'seeds':['https://outside.test']},headers={'X-AWE-CSRF':session.csrf})
        assert response.status_code==422


def test_settings_inspection_reports_a_missing_encryption_key(tmp_path):
    service = CrawlManager(Settings(workspace_dir=tmp_path, secret_key='original-key'))
    project = service.projects.create(ProjectCreate(name='Key fixture', target='https://example.test'))
    run = service.store(project.id).create(CrawlOptions(seeds=['https://example.test']), {})['id']
    service.settings.secret_key = 'different-key'
    with TestClient(application(service)) as client:
        base = f'/api/v1/projects/{project.id}/crawler/runs'
        for path in (base, f'{base}/{run}', f'{base}/{run}/export'):
            response = client.get(path)
            assert response.status_code == 409
            assert response.json()['detail'] == 'Private crawl data uses a different AWE secret key'


@pytest_asyncio.fixture
async def interception_proxy(tmp_path,monkeypatch):
    import proxy.server as module
    import proxy._ca as ca_module
    for name,filename in [('ROOT_CERT_FILE','ca.pem'),('PRIVATE_KEY_FILE','ca.key'),('CERTIFICATE_FILE','ca.crt'),('CERT_CACHE_DIR','hosts')]:
        monkeypatch.setattr(ca_module,name,str(tmp_path/filename))
    monkeypatch.setenv('AWE_PROXY_CONTROL_HOST','127.0.0.1');monkeypatch.setenv('AWE_PROXY_CONTROL_PORT','0')
    monkeypatch.setenv('AWE_WORKSPACE_DIR',str(tmp_path))
    monkeypatch.setattr(module,'_CONTROL_PORT_FILE',tmp_path/'control')
    class Capture:
        def __init__(self): self.entries=[]
        def capture(self,*args,**kwargs): self.entries.append((args,kwargs))
        def stats(self): return {}
        def shutdown(self): pass
        def flush(self): pass
        def set_enabled(self,*args): pass
        def set_scope(self,*args): pass
    capture=Capture()
    monkeypatch.setattr(module,'TrafficStore',lambda:capture);monkeypatch.setattr(module,'WSStore',Capture)
    proxy=module.ProxyServer(port=0,http3=False,proxy_username='proxy-user',proxy_password='proxy-password')
    task=asyncio.create_task(proxy.start())
    async with asyncio.timeout(5):
        while not proxy._ready:
            if task.done():await task
            await asyncio.sleep(.01)
    try:yield proxy,capture
    finally:
        await proxy.stop();task.cancel();await asyncio.gather(task,return_exceptions=True)


@pytest.mark.asyncio
@pytest.mark.parametrize('mode',['http','browser'])
async def test_crawler_api_uses_actual_proxy_and_captures_project_traffic(tmp_path,interception_proxy,mode):
    proxy,capture=interception_proxy
    settings=Settings(workspace_dir=tmp_path,secret_key='fixture',browser_proxy_port=proxy._port,proxy_username='proxy-user',proxy_password='proxy-password')
    service=CrawlManager(settings)
    async with target() as (origin,hits):
        project=service.projects.create(ProjectCreate(name='Crawler proxy fixture',target=origin))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=application(service)),base_url='http://awe.test') as client:
            base=f'/api/v1/projects/{project.id}/crawler/runs'
            response=await client.post(base,json={'seeds':[origin+'/app'],'mode':mode,'known_files':False,'max_depth':2,'requests_per_second':100,'settle_ms':100,'infinite_scroll_steps':0})
            assert response.status_code==201,response.text
            identifier=response.json()['id']
            await asyncio.wait_for(service.tasks[identifier]['task'],60)
            result=(await client.get(base+'/'+identifier)).json()
            assert result['status']=='completed',result
            assert result['responses']>0,result
            assert capture.entries
            assert all(item[1]['project_id']==project.id and item[1]['tool_source']=='crawler' for item in capture.entries)
            assert all('x-awe-project-id' not in {key.lower() for key in hit[2]} for hit in hits)
            assert (await client.get(base+'/'+identifier+'/requests?limit=20')).json()['items']
    await service.shutdown()


@pytest.mark.asyncio
async def test_visual_login_recorder_saves_replayable_actions_and_session(tmp_path,interception_proxy):
    proxy,_=interception_proxy
    service=CrawlManager(Settings(workspace_dir=tmp_path,secret_key='fixture',browser_proxy_port=proxy._port,proxy_username='proxy-user',proxy_password='proxy-password'))
    async with target() as (origin,hits):
        project=service.projects.create(ProjectCreate(name='Login recorder',target=origin))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=application(service)),base_url='http://awe.test') as client:
            base=f'/api/v1/projects/{project.id}/crawler/recorders'
            response=await client.post(base,json={'url':origin+'/login'})
            assert response.status_code==201,response.text
            view=response.json();identifier=view['id']
            assert view['image'].startswith('data:image/jpeg;base64,')
            for action in [
                {'action':'fill','selector':'input[name=username]','value':'alice'},
                {'action':'fill','selector':'input[type=password]','value':'secret'},
                {'action':'click','selector':'button[type=submit]'},
            ]:
                result=await client.post(base+'/'+identifier+'/command',json={'action':action})
                assert result.status_code==200,result.text
            saved=await client.post(base+'/'+identifier+'/command',json={'operation':'save'})
            assert saved.status_code==200,saved.text
            persona=saved.json();assert persona['storage_state']['cookies']
            assert len(persona['steps'])==4
            persona['success_selector']='#logged-in'
            assert (await client.delete(base+'/'+identifier)).status_code==204
            assert not service.store(project.id).list()
            run=await service.create(project.id,CrawlOptions(seeds=[origin+'/private'],mode='browser',known_files=False,
                max_depth=1,settle_ms=50,infinite_scroll_steps=0,requests_per_second=100,personas=[persona]))
            await asyncio.wait_for(service.tasks[run['id']]['task'],40)
            assert service.store(project.id).get(run['id'])['status']=='completed'
            rows=service.store(project.id).page(run['id'],'requests')['items']
            assert any(row['url']==origin+'/private' and row['status']==200 for row in rows)
    await service.shutdown()


@pytest.mark.asyncio
async def test_pause_restart_and_resume_keep_frontier_and_stop_at_budgets(tmp_path,interception_proxy):
    proxy,_=interception_proxy
    settings=Settings(workspace_dir=tmp_path,secret_key='fixture',browser_proxy_port=proxy._port,proxy_username='proxy-user',proxy_password='proxy-password')
    service=CrawlManager(settings)
    async with target() as (origin,hits):
        project=service.projects.create(ProjectCreate(name='Persistent crawl',target=origin))
        run=await service.create(project.id,CrawlOptions(seeds=[origin+'/slow'],mode='http',known_files=False,requests_per_second=100,max_requests=20))
        identifier=run['id']
        async with asyncio.timeout(5):
            while not hits:await asyncio.sleep(.01)
        assert (await service.control(project.id,identifier,'pause'))['status']=='paused'
        assert not service.active(project.id)
        restarted=CrawlManager(settings)
        await restarted.recover()
        assert restarted.store(project.id).get(identifier)['tasks']['queued']==1
        await restarted.control(project.id,identifier,'resume')
        await asyncio.wait_for(restarted.tasks[identifier]['task'],10)
        assert restarted.store(project.id).get(identifier)['status']=='completed'
        assert any(hit[1]=='/after-slow' for hit in hits)
        limited=await restarted.create(project.id,CrawlOptions(seeds=[origin],mode='http',known_files=False,requests_per_second=100,max_requests=1))
        await restarted.tasks[limited['id']]['task']
        assert restarted.store(project.id).get(limited['id'])['status']=='limited'
        await restarted.control(project.id,limited['id'],'resume',extra_requests=50)
        await asyncio.wait_for(restarted.tasks[limited['id']]['task'],10)
        assert restarted.store(project.id).get(limited['id'])['status']=='completed'
        await restarted.shutdown()
    await service.shutdown()
