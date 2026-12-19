"""Chromium state exploration with a guard on every outgoing request."""
from __future__ import annotations
import asyncio
import base64
import hashlib
import hmac
import json
from pathlib import Path
import re
import shutil
import struct
import time
from urllib.parse import urlsplit, urljoin

from .discovery import dom_signature, html_document, javascript_links
from .models import Action
from .rules import canonical, DANGEROUS
from .engine import AuthenticationLost, CrawlLimit

DOM = Path(__file__).with_name('dom.js').read_text()


def totp(secret):
    key = base64.b32decode(secret.replace(' ', '').upper() + '=' * ((-len(secret.replace(' ', ''))) % 8))
    digest = hmac.new(key, struct.pack('>Q', int(time.time()) // 30), hashlib.sha1).digest()
    offset = digest[-1] & 15
    return str((struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7fffffff) % 1000000).zfill(6)


class BrowserEngine:
    def __init__(self, engine):
        self.engine = engine
        self.options = engine.options
        self.contexts, self.pages, self.login_phase, self.form_phase = [], {}, set(), set()
        self.playwright, self.browser = None, None
        self.recoveries = [0 for _ in self.options.personas]
        self.session_storage, self.protocols = {}, {}

    def spawn(self, coroutine):
        task = asyncio.create_task(coroutine)
        self.engine.callbacks.add(task)
        def finished(done):
            self.engine.callbacks.discard(done)
            if not done.cancelled(): done.exception()  # callbacks record their own diagnostics
        task.add_done_callback(finished)
        return task

    async def start(self):
        from playwright.async_api import async_playwright
        self.playwright = await async_playwright().start()
        executable = self.engine.browser_executable or shutil.which('chromium') or shutil.which('chromium-browser') or shutil.which('google-chrome')
        import os
        self.browser = await self.playwright.chromium.launch(executable_path=executable or None, headless=True,
            chromium_sandbox=not (hasattr(os, 'geteuid') and os.geteuid() == 0),
            args=['--disable-quic', '--disable-background-networking', '--disable-component-update',
                  '--disable-sync', '--proxy-bypass-list=<-loopback>', '--force-webrtc-ip-handling-policy=disable_non_proxied_udp'])
        for index, persona in enumerate(self.options.personas):
            state = await self.engine.db('session', self.engine.identifier, index) or persona.storage_state
            context = await self.browser.new_context(ignore_https_errors=True, user_agent=self.options.user_agent,
                service_workers='block', accept_downloads=False,
                proxy={'server':self.engine.proxy, 'bypass':'<-loopback>'} if self.engine.proxy else None,
                storage_state={key:value for key,value in state.items() if key in {'cookies', 'origins'}} or None)
            context.set_default_timeout(self.options.timeout_seconds * 1000)
            self.contexts.append(context)
            self.session_storage[index] = state.get('session_storage', {})
            await context.route('**/*', lambda route, request, idx=index: self.guard(idx, route))
            if hasattr(context, 'route_web_socket'):
                await context.route_web_socket('**/*', lambda route, idx=index: self.websocket(idx, route))
            context.on('response', lambda response, idx=index: self.spawn(self.response(idx, response)))
            context.on('page', lambda page, idx=index: self.spawn(self.popup(idx, page)))
            if state.get('session_storage'):
                values = json.dumps(state['session_storage'])
                await context.add_init_script(f"(() => {{ const values={values}; for(const [key,value] of Object.entries(values[location.origin]||{{}})) sessionStorage.setItem(key,value); }})()")
            if persona.login_url or persona.steps: await self.authenticate(index)

    async def close(self):
        for index, context in enumerate(self.contexts):
            try: await self.save(index)
            except Exception: pass
            await context.close()
        if self.browser: await self.browser.close()
        if self.playwright: await self.playwright.stop()

    async def save(self, index):
        context = self.contexts[index]
        state = await context.storage_state(indexed_db=True)
        session_storage = dict(self.session_storage.get(index, {}))
        for page in context.pages:
            try:
                snapshot = await page.evaluate('() => ({origin:location.origin, data:{...sessionStorage}})')
                session_storage[snapshot['origin']] = snapshot['data']
            except Exception: pass
        state['session_storage'] = session_storage
        self.session_storage[index] = session_storage
        await self.engine.db('session', self.engine.identifier, index, state)
        client = self.engine.clients[index]
        client.cookies.clear()
        for cookie in state.get('cookies', []):
            client.cookies.set(cookie['name'], cookie['value'], domain=cookie.get('domain', ''), path=cookie.get('path', '/'))

    async def guard(self, index, route):
        request = route.request
        try:
            self.engine.refresh_scope()
            navigation = request.is_navigation_request()
            try: main = request.frame.parent_frame is None
            except Exception: main = False
            reason = self.engine.scope.reason(request.url, navigation=navigation and main and index not in self.login_phase)
            if not reason and request.method not in {'GET', 'HEAD', 'OPTIONS'}:
                if not (index in self.login_phase or index in self.form_phase and self.options.forms or self.options.allow_writes): reason = 'writes_disabled'
            if reason:
                await self.engine.edge('', request.url, 'browser_request', reason, {'method':request.method})
                await route.abort(); return
            if self.options.respect_robots and index not in self.login_phase:
                parser = self.engine.robots.get(urlsplit(request.url).netloc)
                if parser and not parser.can_fetch(self.options.user_agent, request.url):
                    await self.engine.edge('', request.url, 'browser_request', 'robots_disallow'); await route.abort(); return
            await self.engine.budget.acquire()
            headers = await request.all_headers()
            if not self.engine.scope.reason(request.url):
                headers.update(self.options.personas[index].headers)
            else:
                for key in self.options.personas[index].headers: headers.pop(key.lower(), None)
            if self.engine.proxy: headers['X-Awe-Tool-Source'] = 'crawler'
            await route.continue_(headers=headers,url=self.engine.authenticated_url(index,request.url))
        except CrawlLimit:
            await route.abort()
        except Exception as error:
            await self.engine.event(f'Browser request guard: {type(error).__name__}: {error}', 'warning')
            await route.abort()

    async def websocket(self, index, route):
        url = route.url.replace('wss://', 'https://', 1).replace('ws://', 'http://', 1)
        reason = self.engine.scope.reason(url, navigation=False)
        if reason or not self.options.allow_writes:
            await self.engine.edge('', route.url, 'websocket', reason or 'websocket_inventory_only')
            await route.close(); return
        await self.engine.budget.acquire()
        server = route.connect_to_server()
        count = 0
        async def relay(message, target, direction):
            nonlocal count
            count += 1
            if count > 100: await route.close(); return
            content = message.encode() if isinstance(message, str) else message
            await self.engine.record(index, {'url':route.url, 'method':'WS', 'status':101, 'kind':'websocket_' + direction,
                'headers':[], 'request_headers':[], 'body':base64.b64encode(content[:self.options.max_response_bytes]).decode(), 'encoding':'base64'})
            target.send(message)
        route.on_message(lambda message: relay(message, server, 'sent'))
        server.on_message(lambda message: relay(message, route, 'received'))

    async def popup(self, index, page):
        await asyncio.sleep(.1)
        if page in self.pages or page.is_closed() or index in self.login_phase: return
        try:
            if page.url != 'about:blank':
                await self.engine.enqueue({'url':page.url, 'kind':'popup'}, self.pages.get(await page.opener(), {}), persona=index)
        finally: await page.close()

    async def response(self, index, response):
        try:
            request = response.request
            headers = await response.all_headers()
            body, truncated = b'', False
            mime = headers.get('content-type', '')
            if 'text/event-stream' not in mime and int(headers.get('content-length', '0') or '0') <= self.options.max_response_bytes:
                try: body = await asyncio.wait_for(response.body(), min(5, self.options.timeout_seconds))
                except Exception: pass
            else: truncated = True
            if len(body) > self.options.max_response_bytes: body = body[:self.options.max_response_bytes]; truncated = True
            protocol=self.protocols.get(response.url,'')
            protocol={'h2':'HTTP/2','h3':'HTTP/3','http/1.1':'HTTP/1.1','http/1.0':'HTTP/1.0'}.get(protocol,protocol)
            data = {'url':response.url, 'method':request.method, 'status':response.status, 'kind':request.resource_type,
                'request_headers':list((await request.all_headers()).items()), 'request_body':request.post_data or '',
                'headers':list(headers.items()), 'body':base64.b64encode(body).decode(), 'encoding':'base64', 'truncated':truncated,
                'http_version':protocol, 'elapsed_ms':max(0, int(request.timing.get('responseEnd', 0)))}
            await self.engine.record(index, data)
            if response.status in {429, 503}: self.engine.budget.backoff(headers.get('retry-after', '1'))
            try: task = self.pages.get(request.frame.page)
            except Exception: task = None
            if task and body and ('javascript' in mime or 'json' in mime or 'xml' in mime):
                await self.engine.discover({'url':response.url, 'status':response.status, 'text':body.decode('utf-8', errors='replace'), 'headers':headers}, task)
        except Exception as error:
            await self.engine.event('Browser response observation: ' + type(error).__name__, 'warning')

    def frame(self, page, action):
        if not action.get('frame'): return page.main_frame
        target = action['frame']
        if target.startswith('index:'):
            index = int(target.split(':')[1])
            if index >= len(page.frames): raise ValueError('Recorded frame is no longer present')
            return page.frames[index]
        frame = next((frame for frame in page.frames if frame.url == target or frame.name == target), None)
        if frame is None: raise ValueError('Recorded frame is no longer present')
        return frame

    async def action(self, page, action, index, *, login=False):
        kind, selector = action['action'], action.get('selector', '')
        value = action.get('value', '')
        persona = self.options.personas[index]
        for name, replacement in {'username':persona.username, 'password':persona.password, 'totp':totp(persona.totp_secret) if persona.totp_secret else ''}.items():
            value = value.replace('{{' + name + '}}', replacement)
        frame = self.frame(page, action)
        if kind == 'navigate':
            reason = self.engine.scope.reason(value, navigation=not login)
            if reason: raise ValueError('Workflow navigation blocked: ' + reason)
            await page.goto(value, wait_until='domcontentloaded')
        elif kind == 'wait': await page.wait_for_timeout(min(10000, max(0, int(value or '500'))))
        elif kind == 'scroll': await frame.evaluate('() => window.scrollTo(0,document.documentElement.scrollHeight)')
        elif kind == 'form': await self.submit_form(frame, selector)
        else:
            locator = frame.locator(selector).first
            if kind == 'fill': await locator.fill(value)
            elif kind == 'click':
                if not login and not self.options.allow_destructive:
                    label = (await locator.text_content() or '') + ' ' + (await locator.get_attribute('href') or '') + ' ' + (await locator.get_attribute('value') or '')
                    if DANGEROUS.search(label): raise ValueError('Destructive action excluded')
                await locator.click(no_wait_after=True)
            elif kind == 'select': await locator.select_option(value)
            elif kind == 'check': await locator.set_checked(value.lower() not in {'false', '0', 'off'})
            elif kind == 'press': await locator.press(value)
            elif kind == 'wait_visible': await locator.wait_for(state='visible')
            elif kind == 'upload':
                if not self.options.allow_uploads: raise ValueError('Uploads are disabled')
                await locator.set_input_files({'name':'awe-crawler.txt', 'mimeType':'text/plain', 'buffer':value.encode()})
            else: raise ValueError('Unsupported workflow action')

    async def submit_form(self, frame, selector):
        form = frame.locator(selector).first
        fields = form.locator('input,textarea,select')
        for offset in range(min(await fields.count(), 200)):
            field = fields.nth(offset)
            kind = (await field.get_attribute('type') or 'text').lower()
            if kind in {'hidden', 'submit', 'button', 'reset', 'checkbox', 'radio'} or not await field.is_visible() or not await field.is_enabled(): continue
            name = await field.get_attribute('name') or ''
            if kind == 'password': raise ValueError('A password form needs an authentication workflow')
            if kind == 'file':
                if self.options.allow_uploads: await field.set_input_files({'name':'awe-crawler.txt','mimeType':'text/plain','buffer':b'AWE crawler test file'})
                continue
            tag = await field.evaluate('(element) => element.tagName.toLowerCase()')
            if tag == 'select':
                options = await field.locator('option').evaluate_all('(options) => options.filter(o=>!o.disabled).map(o=>o.value)')
                if options: await field.select_option(self.options.field_values.get(name, options[0]))
                continue
            value = self.options.field_values.get(name)
            if value is None and not await field.input_value() and await field.get_attribute('required') is not None:
                value = {'email':'crawler@example.invalid','number':'1','tel':'5550100','url':'https://example.invalid','date':'2026-01-01'}.get(kind, 'awe')
            if value is not None: await field.fill(value)
        await form.evaluate('(form) => form.requestSubmit ? form.requestSubmit() : form.submit()')

    async def authenticate(self, index):
        persona, context = self.options.personas[index], self.contexts[index]
        async with self.engine.auth_locks[index]:
            self.login_phase.add(index)
            page = await context.new_page()
            self.pages[page] = {'url':persona.login_url or self.options.seeds[0], 'persona':index, 'depth':0}
            try:
                if persona.steps:
                    for action in persona.steps: await self.action(page, action.model_dump(), index, login=True)
                else:
                    await page.goto(persona.login_url, wait_until='domcontentloaded')
                    await page.locator(persona.username_selector).first.fill(persona.username)
                    await page.locator(persona.password_selector).first.fill(persona.password)
                    await page.locator(persona.submit_selector).first.click()
                await page.wait_for_timeout(self.options.settle_ms)
                if persona.success_selector: await page.locator(persona.success_selector).first.wait_for(state='visible')
                elif await page.locator('input[type=password]').count(): raise AuthenticationLost('Login still shows a password form; add a success assertion')
                if persona.check_url:
                    await page.goto(persona.check_url, wait_until='domcontentloaded')
                    if persona.check_text and persona.check_text not in await page.content(): raise AuthenticationLost('Authentication status check failed')
                await self.save(index)
                await self.engine.event(f'Browser authentication established for persona {index + 1}')
            except Exception as error:
                raise AuthenticationLost(self.engine.diagnostic_message('Authentication failed: ' + str(error))) from None
            finally:
                self.login_phase.discard(index)
                self.pages.pop(page, None)
                await page.close()

    async def process(self, task):
        index, context = task['persona'], self.contexts[task['persona']]
        persona = self.options.personas[index]
        page = await context.new_page()
        self.pages[page] = task
        values = json.dumps(self.session_storage.get(index, {}))
        await page.add_init_script(f"(() => {{ const values={values}; for(const [key,value] of Object.entries(values[location.origin]||{{}})) sessionStorage.setItem(key,value); }})()")
        cdp = await context.new_cdp_session(page)
        await cdp.send('Network.enable')
        cdp.on('Network.responseReceived', lambda event: self.protocols.update({event['response']['url']:event['response'].get('protocol','')}))
        page.on('dialog', lambda dialog: dialog.dismiss())
        page.on('download', lambda download: download.cancel())
        try:
            start = task.get('start_url', task['url'])
            await page.goto(start, wait_until='domcontentloaded')
            if task.get('steps'):
                for action in task['steps']:
                    if action['action'] == 'form': self.form_phase.add(index)
                    await self.action(page, action, index)
                    await page.wait_for_timeout(self.options.settle_ms)
                    self.form_phase.discard(index)
            await page.wait_for_timeout(self.options.settle_ms)
            if self.options.wait_for_network_idle:
                try:await page.wait_for_load_state('networkidle',timeout=min(3000,self.options.timeout_seconds*1000))
                except Exception:pass
            if persona.logged_out_selector and await page.locator(persona.logged_out_selector).count():
                if self.recoveries[index] >= self.options.max_reauth: raise AuthenticationLost('Authentication recovery budget exhausted')
                self.recoveries[index] += 1; self.engine.reauth += 1
                await self.authenticate(index)
                raise AuthenticationLost('Session refreshed; retrying the read path')
            for _ in range(self.options.infinite_scroll_steps):
                await page.evaluate('() => window.scrollTo(0,document.documentElement.scrollHeight)')
                await page.wait_for_timeout(min(500, self.options.settle_ms))
            for frame_index, frame in enumerate(page.frames):
                if frame.is_detached(): continue
                frame_url = frame.url if frame.url.startswith(('http:', 'https:')) else page.url
                if self.engine.scope.reason(frame_url): continue
                try:
                    await frame.evaluate('(selectors) => { window.__aweClickSelectors = selectors; }', ','.join(self.options.click_selectors))
                    snapshot = await frame.evaluate(DOM)
                except Exception: continue
                url = page.url if frame_index == 0 else frame_url
                signature = dom_signature(snapshot['html'] + snapshot.get('shadow',''), self.options.volatile_parameters)
                state = await self.engine.db('state', self.engine.identifier, index, canonical(url, volatile=self.options.volatile_parameters, keep_fragment=True),
                    signature, snapshot['title'], {'steps':task.get('steps', []), 'start_url':start, 'forms':snapshot['forms'], 'mode':'browser', 'frame':frame_index}, self.options.max_states_per_url)
                if not state: continue
                await self.engine.discover({'url':url,'text':snapshot['html'],'headers':{'content-type':'text/html'},'status':200}, task)
                for link in snapshot['links']: await self.engine.enqueue({**link, 'source':url}, task)
                actions = []
                if self.options.explore_clicks:
                    for action in snapshot['actions']:
                        # Dedicated form actions fill fresh fields and submit once.
                        if action['type'] in {'submit', 'reset'}: continue
                        if not self.options.allow_destructive and DANGEROUS.search(action['label'] + ' ' + action['href']):
                            await self.engine.edge(url, action['href'] or url, 'click', 'excluded_action', action); continue
                        actions.append({'action':'click', 'selector':action['selector'], 'label':action['label']})
                if self.options.forms:
                    actions += [{'action':'form','selector':form['selector'],'label':form['label']} for form in snapshot['forms']]
                for action in actions[:self.options.max_actions_per_state]:
                    action['frame'] = f'index:{frame_index}' if frame_index else ''
                    await self.engine.enqueue({'url':url, 'kind':'dom_action', 'start_url':start,
                        'steps':task.get('steps', []) + [action], 'label':action.get('label', '')}, task)
                if self.options.screenshots and frame_index == 0:
                    path = self.engine.store.root / f'{self.engine.identifier}-{state}.png'
                    await page.screenshot(path=path, full_page=False)
                    self.engine.screenshot_bytes += path.stat().st_size
                    self.engine.check_storage()
            await self.save(index)
        finally:
            self.form_phase.discard(index)
            self.pages.pop(page, None)
            await page.close()
