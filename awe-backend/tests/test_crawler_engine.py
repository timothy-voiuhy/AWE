"""Controlled targets exercise real HTTP and Chromium, without public traffic."""
import asyncio
from contextlib import asynccontextmanager
import json
from urllib.parse import parse_qs, urlsplit
from pathlib import Path
import shutil

import pytest
from awe_backend.crawler.models import CrawlOptions, Persona
from awe_backend.crawler.store import CrawlStore
from awe_backend.crawler.engine import CrawlEngine


@asynccontextmanager
async def target():
    hits, clients, token, issued, expired = [], set(), 0, set(), False
    async def handle(reader, writer):
        nonlocal token,expired
        clients.add(asyncio.current_task())
        try:
            raw = await reader.readuntil(b'\r\n\r\n')
            first, *lines = raw.decode('latin1').split('\r\n')
            method, url, _ = first.split(' ', 2)
            headers = dict(line.split(': ', 1) for line in lines if ': ' in line)
            body = (await reader.readexactly(int(headers.get('Content-Length', headers.get('content-length', 0))))).decode()
            hits.append((method, url, headers, body))
            path = urlsplit(url).path
            status, extra, mime = 200, '', 'text/html'
            if path == '/':
                content = '<a href="/plain">Plain</a><a href="/redirect">Redirect</a><a href="/excluded">Excluded</a><a href="/escape">Escape</a><a href="/app">SPA</a><a href="/openapi.json">API</a><a href="/logout">Logout</a>'
            elif path == '/app':
                content = '''<h1>SPA</h1><button id="reveal" onclick="fetch('/api/hidden').then(()=>{document.body.insertAdjacentHTML('beforeend','<a href=/secret>Secret</a><h2>Opened</h2>')})">Reveal</button><div id="shadow"></div><script>let root=document.querySelector('#shadow').attachShadow({mode:'open'});root.innerHTML='<a href=/shadow-target>Shadow</a>';</script>'''
            elif path == '/openapi.json':
                mime = 'application/json'
                content = json.dumps({'openapi':'3.1.0','paths':{'/api/generated':{'get':{}},'/api/write':{'post':{}}}})
            elif path == '/frames':content='<h1>Frames</h1><iframe src="/frame-child"></iframe>'
            elif path == '/frame-child':content='<button id="inside" onclick="fetch(\'/frame-api\').then(()=>document.body.insertAdjacentHTML(\'beforeend\',\'<a href=/frame-target>Frame target</a>\'))">Open frame content</button>'
            elif path == '/private-expiring':
                cookie='auth=yes' in headers.get('Cookie',headers.get('cookie',''))
                if not expired or not cookie:
                    expired=True;status,content=401,'<input type="password" id="logged-out">'
                else:content='<h1>Recovered</h1><a href="/recovered-child">Recovered child</a>'
            elif path == '/login':
                if method == 'POST':
                    values = parse_qs(body)
                    if values.get('username') == ['alice'] and values.get('password') == ['secret']:
                        extra = 'Set-Cookie: auth=yes; Path=/\r\n'; content = '<h1 id="logged-in">Logged in</h1>'
                    else: status, content = 401, 'Bad login'
                else:
                    token += 1
                    content = f'<form method="post" action="/login"><input name="csrf" type="hidden" value="{token}"><input name="username"><input name="password" type="password"><button type="submit">Login</button></form>'
            elif path == '/private':
                if 'auth=yes' in headers.get('Cookie', headers.get('cookie', '')): content = '<h1 id="logged-in">Private</h1><a href="/private-child">Child</a>'
                else: status, content = 401, '<input type="password" id="logged-out">'
            elif path == '/session-cookie':extra,content='Set-Cookie: auth=yes; Path=/; HttpOnly\r\n','<h1>Session established</h1>'
            elif path == '/form':
                token += 1
                issued.add(str(token))
                content = f'<form action="/submit" method="post"><input name="csrf" type="hidden" value="{token}"><input name="q" required><button type="submit">Search</button></form>'
            elif path == '/submit':
                submitted = parse_qs(body).get('csrf', [''])[0]
                if submitted in issued:
                    issued.remove(submitted); content = '<a href="/form-result">Result</a>'
                else: status, content = 403, 'stale CSRF'
            elif path == '/redirect': status, extra, content = 302, 'Location: /redirected\r\n', ''
            elif path == '/escape': status, extra, content = 302, f'Location: http://localhost:{port}/outside\r\n', ''
            elif path == '/robots.txt': mime, content = 'text/plain', 'User-agent: *\nDisallow: /excluded\nSitemap: /sitemap.xml'
            elif path == '/sitemap.xml': mime, content = 'application/xml', f'<urlset><url><loc>http://127.0.0.1:{port}/sitemap-only</loc></url></urlset>'
            elif path == '/slow': await asyncio.sleep(1); content = '<a href="/after-slow">After slow</a>'
            else: content = '<h1>' + path + '</h1>'
            payload = content.encode()
            writer.write(f'HTTP/1.1 {status} OK\r\nContent-Type: {mime}\r\nContent-Length: {len(payload)}\r\nConnection: close\r\n{extra}\r\n'.encode() + payload)
            await writer.drain()
        except (OSError, asyncio.IncompleteReadError): pass
        finally:
            clients.discard(asyncio.current_task()); writer.close()
    server = await asyncio.start_server(handle, '127.0.0.1', 0)
    port = server.sockets[0].getsockname()[1]
    try: yield f'http://127.0.0.1:{port}', hits
    finally:
        server.close()
        pending = list(clients)
        for task in pending: task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        await server.wait_closed()


async def crawl(tmp_path, base, **overrides):
    options = CrawlOptions(seeds=[base], mode='http', max_requests=100, max_pages=100, max_depth=4,
        requests_per_second=100, settle_ms=30, infinite_scroll_steps=0, max_actions_per_state=5, **overrides)
    store = CrawlStore(tmp_path, 'test-key')
    snapshot = {'target':base,'scope':{'entries':[{'value':base + '/excluded','entry_type':'url','in_scope':False}]}}
    record = store.create(options, snapshot)
    engine = CrawlEngine(store, record['id'], options, snapshot)
    await asyncio.wait_for(engine.run(), 60)
    return store, record['id'], engine


@pytest.mark.asyncio
async def test_http_discovery_scope_api_and_sitemap(tmp_path):
    async with target() as (base, hits):
        store, run, engine = await crawl(tmp_path, base)
        paths = [urlsplit(hit[1]).path for hit in hits]
        assert {'/plain','/redirected','/sitemap-only','/api/generated'} <= set(paths)
        assert not {'/outside','/logout','/excluded','/api/write'} & set(paths)
        reasons = {item['reason'] for item in store.page(run, 'edges')['items']}
        assert {'outside_scope','excluded_action','excluded_project_scope','writes_disabled'} <= reasons
        assert not store.get(run)['tasks'].get('active')


@pytest.mark.asyncio
async def test_http_authentication_and_fresh_csrf_form(tmp_path):
    async with target() as (base, hits):
        options = CrawlOptions(seeds=[base + '/private', base + '/form'], mode='http', known_files=False, forms=True,
            requests_per_second=100, max_depth=2, max_requests=30,
            personas=[Persona(name='Alice',login_url=base + '/login',username='alice',password='secret',check_url=base + '/private',check_text='Private')])
        store = CrawlStore(tmp_path, 'test-key'); snapshot={'target':base,'scope':{'entries':[]}}
        run = store.create(options, snapshot)['id']
        engine = CrawlEngine(store, run, options, snapshot)
        await asyncio.wait_for(engine.run(), 30)
        assert any(hit[1] == '/private-child' for hit in hits)
        assert any(hit[1] == '/form-result' for hit in hits)
        assert any(hit[1] == '/submit' and hit[0] == 'POST' for hit in hits)
        assert 'secret' not in str(store.get(run))


@pytest.mark.asyncio
async def test_browser_dynamic_states_shadow_dom_and_network_inventory(tmp_path):
    if not shutil.which('chromium'): pytest.skip('Chromium unavailable')
    async with target() as (base, hits):
        options = CrawlOptions(seeds=[base + '/app'], mode='hybrid', known_files=False, max_depth=3,
            max_requests=60, max_pages=40, requests_per_second=100, settle_ms=100, infinite_scroll_steps=0, max_actions_per_state=5)
        store=CrawlStore(tmp_path,'test-key'); snapshot={'target':base,'scope':{'entries':[]}}
        run=store.create(options,snapshot)['id']; engine=CrawlEngine(store,run,options,snapshot)
        await asyncio.wait_for(engine.run(),60)
        paths={urlsplit(hit[1]).path for hit in hits}
        assert {'/api/hidden','/secret','/shadow-target'} <= paths
        assert store.get(run)['states'] >= 3
        assert any(row['kind']=='fetch' for row in store.page(run,'requests')['items'])


@pytest.mark.asyncio
async def test_browser_personas_and_csrf_forms(tmp_path):
    if not shutil.which('chromium'): pytest.skip('Chromium unavailable')
    async with target() as (base,hits):
        options=CrawlOptions(seeds=[base+'/private',base+'/form'], mode='browser', known_files=False,
            forms=True, max_depth=2, max_requests=80, max_pages=30, requests_per_second=100,
            settle_ms=100, infinite_scroll_steps=0, max_actions_per_state=4,
            personas=[Persona(name='Anonymous'),Persona(name='Member',login_url=base+'/login',username='alice',password='secret',success_selector='#logged-in')])
        store=CrawlStore(tmp_path,'test-key');snapshot={'target':base,'scope':{'entries':[]}}
        run=store.create(options,snapshot)['id'];engine=CrawlEngine(store,run,options,snapshot)
        await asyncio.wait_for(engine.run(),60)
        rows=store.page(run,'requests',0,500)['items']
        private=[row for row in rows if row['url']==base+'/private']
        assert any(row['persona']==0 and row['status']==401 for row in private)
        assert any(row['persona']==1 and row['status']==200 for row in private)
        assert any(row['method']=='POST' and row['url']==base+'/submit' and row['status']==200 for row in rows)
        assert not any(row['method']=='POST' and row['url']==base+'/submit' and row['status']==403 for row in rows)
        assert store.session(run,1)['cookies']


@pytest.mark.asyncio
async def test_request_budget_and_saved_frontier_resume(tmp_path):
    async with target() as (base,hits):
        options=CrawlOptions(seeds=[base],mode='http',known_files=False,max_requests=2,max_depth=3,requests_per_second=100)
        store=CrawlStore(tmp_path,'test-key');snapshot={'target':base,'scope':{'entries':[]}}
        run=store.create(options,snapshot)['id'];engine=CrawlEngine(store,run,options,snapshot)
        await engine.run()
        assert engine.budget.reason=='request_budget'
        assert len(hits)==2
        assert store.get(run)['tasks'].get('queued')
        saved=len(hits)
        options.max_requests=100
        await CrawlEngine(CrawlStore(tmp_path,'test-key'),run,options,snapshot).run()
        assert len(hits)>saved
        assert sum(hit[1]=='/' for hit in hits)==1
        assert not store.get(run)['tasks'].get('queued')


@pytest.mark.asyncio
async def test_cancel_preserves_active_read_without_repeating_completed_tasks(tmp_path):
    async with target() as (base,hits):
        options=CrawlOptions(seeds=[base+'/slow'],mode='http',known_files=False,requests_per_second=100)
        store=CrawlStore(tmp_path,'test-key');snapshot={'target':base,'scope':{'entries':[]}}
        run=store.create(options,snapshot)['id'];engine=CrawlEngine(store,run,options,snapshot)
        task=asyncio.create_task(engine.run())
        async with asyncio.timeout(5):
            while not hits: await asyncio.sleep(.01)
        task.cancel()
        with pytest.raises(asyncio.CancelledError): await task
        assert store.get(run)['tasks'].get('queued')==1
        assert not store.get(run)['tasks'].get('active')
        await CrawlEngine(CrawlStore(tmp_path,'test-key'),run,options,snapshot).run()
        assert any(hit[1]=='/after-slow' for hit in hits)


@pytest.mark.asyncio
async def test_browser_frames_and_authentication_recovery(tmp_path):
    async with target() as (base,hits):
        options=CrawlOptions(seeds=[base+'/frames',base+'/private-expiring'],mode='browser',known_files=False,
            requests_per_second=100,max_depth=2,max_requests=60,settle_ms=100,infinite_scroll_steps=0,
            personas=[Persona(name='Member',login_url=base+'/login',username='alice',password='secret',success_selector='#logged-in',logged_out_selector='#logged-out')])
        store=CrawlStore(tmp_path,'key');snapshot={'target':base,'scope':{'entries':[]}}
        run=store.create(options,snapshot)['id'];engine=CrawlEngine(store,run,options,snapshot)
        await asyncio.wait_for(engine.run(),60)
        assert engine.reauth==1
        assert {'/frame-api','/frame-target','/recovered-child'}<={urlsplit(hit[1]).path for hit in hits}
        assert any(row['data'].get('frame')==1 for row in store.page(run,'states')['items'])


@pytest.mark.asyncio
async def test_robots_scope_refresh_and_blocked_header_imports(tmp_path):
    from awe_backend.projects import ProjectStore
    from awe_backend.schemas import ProjectCreate,ScopeConfig
    async with target() as (base,hits):
        store,run,engine=await crawl(tmp_path,base,respect_robots=True)
        assert not any(hit[1]=='/excluded' for hit in hits)
        project_store=ProjectStore(tmp_path/'projects')
        project=project_store.create(ProjectCreate(name='Scope refresh',target=base))
        journal=CrawlStore(project_store.project_dir(project.id),'key')
        options=CrawlOptions(seeds=[base],mode='http',known_files=False)
        snapshot={'target':base,'scope':{'entries':[]}}
        identifier=journal.create(options,snapshot)['id'];engine=CrawlEngine(journal,identifier,options,snapshot)
        assert await engine.enqueue({'url':base+'/plain'})
        project_store.put_scope(project.id,ScopeConfig(entries=[{'value':base+'/plain','entry_type':'url','in_scope':False}]))
        assert not await engine.enqueue({'url':base+'/plain'})
        assert not await engine.enqueue({'url':base+'/other','headers':{'X-AWE-Routing-Scope':'browser'}})
        reasons={row['reason'] for row in journal.page(identifier,'edges')['items']}
        assert {'excluded_project_scope','invalid_request_headers'}<=reasons
        from awe_backend.crawler.engine import CrawlLimit
        (journal.project/'.awe-project.json').unlink()
        with pytest.raises(CrawlLimit):await engine.enqueue({'url':base+'/another'})


@pytest.mark.asyncio
async def test_hybrid_api_cookie_updates_reach_browser_context(tmp_path):
    async with target() as (base,hits):
        options=CrawlOptions(seeds=[base+'/private'],mode='hybrid',known_files=False,settle_ms=50,requests_per_second=100,infinite_scroll_steps=0)
        store=CrawlStore(tmp_path,'key');snapshot={'target':base,'scope':{'entries':[]}}
        run=store.create(options,snapshot)['id'];engine=CrawlEngine(store,run,options,snapshot)
        try:
            await engine.start()
            await engine.fetch(0,base+'/session-cookie')
            cookies=await engine.browser.contexts[0].cookies()
            assert any(cookie['name']=='auth' and cookie['value']=='yes' for cookie in cookies)
            await engine.browser.process({'url':base+'/private','persona':0,'depth':0})
            assert any(hit[1]=='/private' and 'auth=yes' in hit[2].get('Cookie',hit[2].get('cookie','')) for hit in hits)
        finally:await engine.close()
