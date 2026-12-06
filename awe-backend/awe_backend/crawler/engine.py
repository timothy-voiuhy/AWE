"""Bounded crawl execution shared by HTTP and browser workers."""
from __future__ import annotations
import asyncio
import base64
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import email.utils
import json
import re
import time
from urllib.parse import urljoin, urlsplit, urlencode, parse_qsl, urlunsplit
from urllib.robotparser import RobotFileParser
import httpx

from egress import policy
from .models import CrawlOptions
from .rules import CrawlScope, STATIC, DANGEROUS, canonical, path_pattern
from .discovery import html_document, javascript_links, xml_links, robots_links, api_operations, graphql_operations, GRAPHQL_INTROSPECTION, dom_signature
from .store import now


class CrawlLimit(Exception): pass
class AuthenticationLost(Exception): pass


class Budget:
    def __init__(self, options, metadata):
        self.options, self.lock = options, asyncio.Lock()
        self.started = time.monotonic()
        self.previous = metadata.get('elapsed_seconds', 0)
        self.sent = metadata.get('requests_sent', 0)
        self.next_request = 0
        self.stopped, self.reason = False, ''

    def elapsed(self): return self.previous + time.monotonic() - self.started

    def check(self):
        if self.stopped: raise CrawlLimit(self.reason or 'stopped')
        if self.elapsed() >= self.options.max_seconds:
            self.reason = 'time_budget'; self.stopped = True; raise CrawlLimit(self.reason)

    async def acquire(self):
        async with self.lock:
            self.check()
            if self.sent >= self.options.max_requests:
                self.reason = 'request_budget'; self.stopped = True; raise CrawlLimit(self.reason)
            delay = max(0, self.next_request - time.monotonic())
            if delay: await asyncio.sleep(delay)
            self.check()
            self.sent += 1
            self.next_request = time.monotonic() + 1 / self.options.requests_per_second

    def backoff(self, value):
        try: seconds = float(value)
        except (ValueError, TypeError):
            try: seconds = email.utils.parsedate_to_datetime(value).timestamp() - time.time()
            except (ValueError, TypeError, AttributeError): seconds = 1
        self.next_request = max(self.next_request, time.monotonic() + min(120, max(0, seconds)))


class CrawlEngine:
    def __init__(self, store, identifier, options, snapshot, *, proxy=None, browser_executable='', publish=None):
        self.store, self.identifier, self.options = store, identifier, options
        self.scope = CrawlScope(snapshot['target'], snapshot['scope'], options)
        self.proxy, self.browser_executable, self.publish = proxy, browser_executable, publish
        self.budget = Budget(options, store.get(identifier))
        self.clients, self.robots, self.variants = [], {}, {}
        self.active, self.reauth = 0, 0
        self.auth_locks = [asyncio.Lock() for _ in options.personas]
        self.persona_locks = [asyncio.Lock() for _ in options.personas]
        self.browser = None
        self._scope_stamp = None
        self.refresh_scope()
        self.callbacks = set()
        self.screenshot_bytes=sum(path.stat().st_size for path in store.root.glob('*.png') if path.is_file())

    def refresh_scope(self):
        project = self.store.project / '.awe-project.json'
        scope = self.store.project / '.awe-scope.json'
        if not project.is_file():
            if self._scope_stamp is not None:
                self.budget.stopped,self.budget.reason=True,'scope_unavailable'
                raise CrawlLimit('Project metadata was removed')
            return  # standalone engines may use explicit snapshots
        stamp = (project.stat().st_mtime_ns, scope.stat().st_mtime_ns if scope.exists() else 0)
        if stamp == self._scope_stamp: return
        try:
            self.scope = CrawlScope(json.loads(project.read_text())['target'], json.loads(scope.read_text()) if scope.exists() else {'entries':[]}, self.options)
            self._scope_stamp = stamp
        except (ValueError, OSError, KeyError):
            self.budget.stopped, self.budget.reason = True, 'scope_unavailable'
            raise CrawlLimit('Project scope could not be read')

    async def db(self, method, *args, **kwargs):
        return await asyncio.to_thread(getattr(self.store, method), *args, **kwargs)

    def redact(self, message):
        text = str(message)
        for persona in self.options.personas:
            values = [persona.password, persona.totp_secret, *persona.headers.values(), *persona.params.values()]
            values += [step.value for step in persona.steps if step.action == 'fill']
            for value in values:
                if value and len(value) > 2: text = text.replace(value, '[redacted]')
        return re.sub(r'(https?://[^\s?]+)\?[^\s]+', r'\1?[redacted]', text)[:2000]

    async def event(self, message, level='info'):
        await self.db('event', self.identifier, self.redact(message), level)

    async def edge(self, source, target, kind, reason='', data=None):
        await self.db('edge', self.identifier, source, target, kind, reason, data)

    async def enqueue(self, candidate, parent=None, *, persona=None):
        self.refresh_scope()
        candidate = dict(candidate)
        parent = parent or {}
        source = candidate.get('source', parent.get('url', ''))
        method = candidate.get('method', 'GET').upper()
        try: url = canonical(candidate['url'], source, keep_fragment=True)
        except (ValueError, UnicodeError):
            await self.edge(source, str(candidate.get('url', ''))[:8192], candidate.get('kind', 'link'), 'unsupported_url')
            return False
        kind = candidate.get('kind', 'page')
        reason = self.scope.reason(url, action=candidate.get('label', ''))
        if not reason and candidate.get('depth', parent.get('depth', -1) + 1) > self.options.max_depth: reason = 'depth_budget'
        if not reason and method not in {'GET', 'HEAD', 'OPTIONS'} and not self.options.allow_writes and candidate.get('safety') not in {'graphql_introspection', 'graphql_query'} and not (kind == 'form' and self.options.forms):
            reason = 'writes_disabled'
        if not reason and STATIC.search(url): reason = 'binary_resource'
        if not reason and kind == 'form' and not self.options.forms: reason = 'forms_disabled'
        if not reason and kind == 'graphql_mutation' and not self.options.allow_writes: reason = 'mutation_inventory_only'
        try:
            from .models import Persona
            Persona.headers_valid(candidate.get('headers', {}))
        except ValueError: reason = reason or 'invalid_request_headers'
        if reason:
            await self.edge(source, url, kind, reason, {'method': method})
            return False
        normalized = canonical(url, volatile=self.options.volatile_parameters, keep_fragment=True)
        pattern = path_pattern(normalized)
        if not await self.db('variant', self.identifier, pattern, normalized, self.options.max_variants_per_path):
            await self.edge(source, url, kind, 'variant_budget'); return False
        index = parent.get('persona', 0) if persona is None else persona
        payload = {**candidate, 'url':url, 'identity_url':normalized, 'persona':index, 'method':method,
                   'depth':candidate.get('depth', parent.get('depth', -1) + 1), 'source':source}
        # Preserve the URL used on the wire, but deduplicate volatile query values.
        payload['unsafe'] = method not in {'GET', 'HEAD', 'OPTIONS'} and candidate.get('safety') not in {'graphql_query','graphql_introspection'} or bool(payload.get('steps') and (self.options.forms or self.options.allow_writes))
        await self.edge(source, url, kind, data={'persona':index, 'method':method, 'steps':candidate.get('steps', [])})
        queued = await self.db('enqueue', self.identifier, payload, self.options.max_frontier)
        if not queued:
            await self.edge(source, url, kind, 'duplicate_or_frontier_budget')
        return queued

    async def start(self):
        for index, persona in enumerate(self.options.personas):
            client = httpx.AsyncClient(proxy=self.proxy, verify=False, follow_redirects=False, trust_env=False, http2=True,
                timeout=httpx.Timeout(self.options.timeout_seconds), limits=httpx.Limits(max_connections=self.options.concurrency * 2))
            session = await self.db('session', self.identifier, index) or persona.storage_state
            for cookie in session.get('cookies', []):
                client.cookies.set(cookie['name'], cookie['value'], domain=cookie.get('domain', ''), path=cookie.get('path', '/'))
            self.clients.append(client)
        if self.options.mode != 'http':
            from .browser_engine import BrowserEngine
            self.browser = BrowserEngine(self)
            await self.browser.start()
        for index in range(len(self.options.personas)):
            if not self.browser: await self.authenticate_http(index)
            if self.options.respect_robots:
                for url in self.options.seeds:
                    origin = urlsplit(url)
                    await self.fetch(index, f'{origin.scheme}://{origin.netloc}/robots.txt', kind='robots', ignore_robots=True)
            for seed in self.options.seeds:
                await self.enqueue({'url':seed, 'kind':'page', 'depth':0}, persona=index)
                if self.options.known_files:
                    origin = urlsplit(seed)
                    for path in ('/robots.txt', '/sitemap.xml', '/.well-known/security.txt'):
                        await self.enqueue({'url':f'{origin.scheme}://{origin.netloc}{path}', 'kind':'known', 'depth':0}, persona=index)
            for definition in self.options.definitions:
                for operation in api_operations(definition.get('document', definition), definition.get('base_url') or self.options.seeds[0]):
                    await self.enqueue({**operation, 'depth':0}, persona=index)

    async def close(self):
        if self.browser: await self.browser.close()
        for index, client in enumerate(self.clients):
            if not self.browser:
                cookies = [{'name':cookie.name,'value':cookie.value,'domain':cookie.domain,'path':cookie.path} for cookie in client.cookies.jar]
                await self.db('session', self.identifier, index, {'cookies': cookies})
            await client.aclose()
        pending = list(self.callbacks)
        for task in pending: task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)

    async def record(self, persona, data):
        data={**data,'timestamp':now()}
        if not self.options.record_bodies:
            data = {**data, 'body':'', 'request_body':'', 'body_omitted':True}
        await self.db('request', self.identifier, persona, data)
        if self.publish: await self.publish(persona, data)
        self.check_storage()

    def check_storage(self):
        if self.store.path.stat().st_size + self.screenshot_bytes > self.options.max_storage_bytes:
            self.budget.stopped, self.budget.reason = True, 'storage_budget'

    def authenticated_url(self, index, url):
        params=self.options.personas[index].params
        if not params or self.scope.reason(url):return url
        parsed=urlsplit(url)
        pairs=parse_qsl(parsed.query,keep_blank_values=True)
        keys={key for key,_ in pairs}
        pairs.extend((key,value) for key,value in params.items() if key not in keys)
        return urlunsplit(parsed._replace(query=urlencode(pairs)))

    async def fetch(self, persona, url, *, method='GET', headers=None, body='', kind='http', ignore_robots=False):
        self.refresh_scope()
        url=self.authenticated_url(persona,url)
        reason = self.scope.reason(url, navigation=True)
        if method not in {'GET', 'HEAD', 'OPTIONS'} and not self.options.allow_writes and kind not in {'authentication', 'graphql_introspection', 'graphql_query'} and not (kind == 'form' and self.options.forms):
            reason = reason or 'writes_disabled'
        if reason:
            await self.edge('', url, kind, reason); return None
        if not ignore_robots and self.options.respect_robots:
            parser = self.robots.get(urlsplit(url).netloc)
            if parser and not parser.can_fetch(self.options.user_agent, url):
                await self.edge('', url, kind, 'robots_disallow'); return None
        await self.budget.acquire()
        custom = self.options.personas[persona].headers
        outgoing = {'user-agent':self.options.user_agent, **custom, **(headers or {}), **({'X-Awe-Tool-Source':'crawler'} if self.proxy else {})}
        started = time.monotonic()
        async with self.clients[persona].stream(method, url, headers=outgoing, content=body.encode() if isinstance(body, str) else body) as response:
            content, truncated = bytearray(), False
            async for chunk in response.aiter_bytes():
                room = self.options.max_response_bytes - len(content)
                content.extend(chunk[:max(0, room)])
                if len(chunk) > room: truncated = True; break
            if response.status_code in {429, 503}: self.budget.backoff(response.headers.get('retry-after', '1'))
            data = {'url':str(response.url), 'method':method, 'status':response.status_code, 'headers':list(response.headers.multi_items()),
                    'request_headers':list(response.request.headers.multi_items()), 'request_body':body if isinstance(body, str) else base64.b64encode(body).decode(),
                    'body':base64.b64encode(content).decode(), 'encoding':'base64', 'http_version':response.http_version,
                    'elapsed_ms':int((time.monotonic() - started) * 1000), 'truncated':truncated, 'kind':kind}
            await self.record(persona, data)
            if self.browser and response.headers.get_list('set-cookie'):
                # API requests and rendered pages share a persona's cookie jar.
                context=self.browser.contexts[persona]
                from http.cookies import SimpleCookie
                for header in response.headers.get_list('set-cookie'):
                    parsed_cookie=SimpleCookie()
                    try:parsed_cookie.load(header)
                    except Exception:continue
                    for name in parsed_cookie:
                        await context.clear_cookies(name=name,domain=parsed_cookie[name]['domain'] or urlsplit(url).hostname)
                cookies=[]
                for cookie in self.clients[persona].cookies.jar:
                    cookies.append({'name':cookie.name,'value':cookie.value,'domain':cookie.domain or urlsplit(url).hostname,
                        'path':cookie.path or '/','secure':cookie.secure,'expires':cookie.expires or -1,
                        'httpOnly':any(key.lower()=='httponly' for key in cookie._rest),'sameSite':'Lax'})
                if cookies:await context.add_cookies(cookies)
            text = content.decode(response.encoding or 'utf-8', errors='replace')
            if urlsplit(url).path == '/robots.txt':
                parser = RobotFileParser(); parser.parse(text.splitlines()); self.robots[urlsplit(url).netloc] = parser
            return {'url':str(response.url), 'status':response.status_code, 'headers':dict(response.headers), 'text':text, 'bytes':bytes(content)}

    async def authenticate_http(self, index):
        persona = self.options.personas[index]
        if persona.steps:
            raise ValueError('Recorded browser actions require browser or hybrid mode')
        if not persona.login_url: return
        first = await self.fetch(index, persona.login_url, kind='authentication')
        if not first: raise AuthenticationLost('Login URL is outside the configured scope')
        forms = html_document(first['text'], persona.login_url)['forms']
        login = next((form for form in forms if any(field['type'] == 'password' for field in form['fields'])), None)
        if not login: raise AuthenticationLost('No password form was found at the login URL')
        pairs = []
        for field in login['fields']:
            value = field['value']
            if field['type'] == 'password': value = persona.password
            elif field['type'] == 'email' or re.search('user|email|login', field['name'], re.I): value = persona.username
            pairs.append((field['name'], value))
        headers = {'content-type':'application/x-www-form-urlencoded'}
        response = await self.fetch(index, login['url'], method=login['method'], headers=headers, body=urlencode(pairs), kind='authentication')
        if not response or response['status'] in {401, 403}: raise AuthenticationLost('Login failed')
        if persona.check_url:
            check = await self.fetch(index, persona.check_url, kind='authentication_check')
            if not check or check['status'] in {401, 403} or (persona.check_text and persona.check_text not in check['text']):
                raise AuthenticationLost('Authentication status check failed')
        await self.event(f'Authentication established for persona {index + 1}')

    async def discover(self, response, task):
        url, text, headers = response['url'], response['text'], response['headers']
        if 300 <= response['status'] < 400 and headers.get('location'):
            await self.enqueue({'url':urljoin(url, headers['location']), 'kind':'redirect'}, task)
        content_type = headers.get('content-type', '').lower()
        path = urlsplit(url).path.lower()
        links, forms, title = [], [], ''
        if 'html' in content_type or '<html' in text[:1000].lower() or '<form' in text[:1000].lower():
            parsed = html_document(text, url)
            links, forms, title = parsed['links'], parsed['forms'], parsed['title']
            if self.options.forms and not self.browser:
                for form in forms:
                    await self.enqueue({**form, 'kind':'form', 'form_source':url}, task)
            elif not self.options.forms:
                for form in forms: await self.edge(url, form['url'], 'form', 'forms_disabled', {'method':form['method'], 'fields':form['fields']})
        elif 'javascript' in content_type or path.endswith(('.js', '.mjs')):
            if self.options.javascript: links += javascript_links(text, url)
        elif path.endswith('robots.txt'):
            if not self.options.respect_robots: links += robots_links(text, url)
            else: links += [item for item in robots_links(text, url) if item['kind'] == 'sitemap' or urlsplit(item['url']).path.endswith('.xml')]
        elif 'xml' in content_type or path.endswith('.xml'):
            try: links += xml_links(text, url)
            except Exception: pass
        if self.options.api_discovery and ('json' in content_type or 'yaml' in content_type or path.endswith(('.json', '.yaml', '.yml', '.wsdl'))):
            try:
                for operation in api_operations(text, url): await self.enqueue(operation, task)
            except (ValueError, TypeError, KeyError, RecursionError):
                await self.event('An API definition could not be parsed', 'warning')
            try:
                value = json.loads(text)
                for operation in graphql_operations(value, url):
                    await self.enqueue(operation, task)
                def walk(item, depth=0):
                    if depth > 8: return
                    if isinstance(item, str) and (item.startswith(('http://', 'https://', '/'))): links.append({'url':urljoin(url, item), 'kind':'api_response'})
                    elif isinstance(item, dict):
                        for v in list(item.values())[:500]: walk(v, depth + 1)
                    elif isinstance(item, list):
                        for v in item[:500]: walk(v, depth + 1)
                walk(value)
            except (ValueError, TypeError): pass
        for link in links[:5000]: await self.enqueue(link, {**task, 'url':url})
        if self.options.graphql_introspection and ('graphql' in path or headers.get('x-powered-by', '').lower() == 'graphql') and task.get('kind') != 'graphql_introspection':
            await self.enqueue({'url':url, 'method':'POST', 'headers':{'content-type':'application/json'},
                'body':json.dumps({'query':GRAPHQL_INTROSPECTION}), 'kind':'graphql_introspection', 'safety':'graphql_introspection'}, task)
        for link in re.findall(r'<([^>]+)>;\s*rel=[\'"]?(?:next|alternate)', headers.get('link', ''), re.I):
            await self.enqueue({'url':urljoin(url, link), 'kind':'header_link'}, task)
        return title, forms

    async def process_http(self, task):
        index, url = task['persona'], task['url']
        method, body, headers = task.get('method', 'GET'), task.get('body', ''), task.get('headers', {})
        if task.get('kind') == 'form':
            source = await self.fetch(index, task['form_source'], kind='form_refresh')
            if not source: return
            forms = html_document(source['text'], source['url'])['forms']
            if task['index'] >= len(forms): raise ValueError('Form changed before submission')
            form = forms[task['index']]
            url, method = form['url'], form['method']
            values = []
            for field in form['fields']:
                if field['type'] in {'password', 'file'}: raise ValueError('Password/upload forms require a configured browser workflow')
                value = self.options.field_values.get(field['name'], field['value'])
                if not value and field['required']: value = 'crawler@example.invalid' if field['type'] == 'email' else '1' if field['type'] == 'number' else 'awe'
                values.append((field['name'], value))
            if method == 'GET': url += ('&' if '?' in url else '?') + urlencode(values)
            else:
                body = urlencode(values); headers = {'content-type':'application/x-www-form-urlencoded'}
        response = await self.fetch(index, url, method=method, headers=headers, body=body, kind=task.get('kind', 'http'))
        if response is None: return
        if response['status'] in {401, 403} and self.options.personas[index].login_url and task['attempts'] <= self.options.max_reauth:
            await self.authenticate_http(index); self.reauth += 1
            raise AuthenticationLost('Session refreshed; retrying the read request')
        if response['status'] in {429, 502, 503, 504} and method in {'GET', 'HEAD', 'OPTIONS'}:
            raise OSError(f'Transient HTTP {response["status"]}')
        title, forms = await self.discover(response, task)
        await self.db('state', self.identifier, index, canonical(response['url'], volatile=self.options.volatile_parameters, keep_fragment=True),
            dom_signature(response['text'], self.options.volatile_parameters), title,
            {'steps':[], 'status':response['status'], 'forms':forms, 'mode':'http'}, self.options.max_states_per_url)

    async def worker(self):
        while not self.budget.stopped:
            self.budget.check()
            task = await self.db('claim', self.identifier)
            if task is None:
                await asyncio.sleep(.1); continue
            self.active += 1
            try:
                # One persona's stateful actions must not race each other.
                async with self.persona_locks[task['persona']]:
                    if self.browser and task.get('kind') in {'page', 'dom_action', 'dom_form', 'dom', 'link', 'popup', 'redirect', 'refresh'} and task.get('method', 'GET') == 'GET':
                        await self.browser.process(task)
                    else:
                        await self.process_http(task)
                await self.db('complete', task)
            except asyncio.CancelledError:
                await self.db('complete', task, 'uncertain' if task.get('unsafe') else 'queued', 'Interrupted during execution')
                raise
            except CrawlLimit:
                await self.db('complete', task, 'uncertain' if task.get('unsafe') else 'queued')
            except Exception as error:
                retry = not task.get('unsafe') and task['attempts'] <= self.options.max_retries and isinstance(error, (OSError, httpx.TransportError, AuthenticationLost))
                await self.db('complete', task, 'queued' if retry else 'failed', self.redact(error), min(30, 2 ** task['attempts']) if retry else 0)
                await self.event(f'{task.get("kind", "page")} task {task["id"]}: {type(error).__name__}: {error}', 'warning')
            finally: self.active -= 1

    async def run(self):
        workers = []
        try:
            await self.start()
            workers = [asyncio.create_task(self.worker()) for _ in range(self.options.concurrency)]
            while not self.budget.stopped:
                self.budget.check()
                metadata = await self.db('get', self.identifier)
                if metadata['states'] >= self.options.max_pages:
                    self.budget.reason, self.budget.stopped = 'page_budget', True; break
                await self.db('update', self.identifier, requests_sent=self.budget.sent,
                              elapsed_seconds=round(self.budget.elapsed(), 2), auth_recoveries=self.reauth)
                if not metadata['tasks'].get('queued', 0) and not metadata['tasks'].get('active', 0):
                    if self.callbacks:
                        await asyncio.wait(list(self.callbacks), timeout=.5)
                        continue
                    break
                for worker in workers:
                    if worker.done() and worker.exception(): raise worker.exception()
                await asyncio.sleep(.2)
        except CrawlLimit:
            pass
        finally:
            self.budget.stopped = True
            for worker in workers: worker.cancel()
            await asyncio.gather(*workers, return_exceptions=True)
            await self.close()
            await self.db('update', self.identifier, requests_sent=self.budget.sent, elapsed_seconds=round(self.budget.elapsed(), 2), auth_recoveries=self.reauth)
