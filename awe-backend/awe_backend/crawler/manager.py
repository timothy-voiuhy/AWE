"""Application lifecycle and project integration for durable crawls."""
from __future__ import annotations
import asyncio
import base64
from contextlib import ExitStack
from functools import lru_cache
import json
import hashlib
import re
from pathlib import Path
import shutil
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

from egress import policy
from ..config import Settings
from ..projects import ProjectStore
from ..run_outputs import RunOutputs
from .processes import stop_orphan
from .subprocess import CrawlProcess
from .models import CrawlOptions
from .rules import CrawlScope
from .store import ACTIVE, CrawlStore

SENSITIVE = {'authorization','proxy-authorization','cookie','set-cookie','x-api-key','api-key','x-auth-token'}


def redact_url(value):
    try:
        parsed = urlsplit(value)
        query = [(key, '[redacted]' if any(word in key.lower() for word in ('token','secret','password','key','session','csrf','auth')) else item) for key,item in parse_qsl(parsed.query, keep_blank_values=True)]
        return urlunsplit((parsed.scheme, parsed.netloc.rsplit('@', 1)[-1], parsed.path, urlencode(query), parsed.fragment))
    except ValueError: return '[invalid URL]'


def export_request(record, include_bodies=False, sensitive_headers=()):
    value = dict(record)
    value['url'] = redact_url(value['url'])
    for key in ('headers','request_headers'):
        value[key] = [[name, '[redacted]' if name.lower() in SENSITIVE or name.lower() in sensitive_headers or re.search('token|secret|csrf|session|api.?key',name,re.I) else redact_url(item) if name.lower() in {'location','referer','content-location'} else item] for name,item in value.get(key, []) if not name.lower().startswith('x-awe-')]
    if not include_bodies:
        value['body'], value['request_body'] = '', ''
        value['body_omitted'] = True
    return value


class CrawlManager:
    def __init__(self, settings):
        self.settings = settings
        self.projects = ProjectStore(settings.workspace_dir)
        self.tasks, self.workers, self.requested = {}, {}, {}
        self.mutations = asyncio.Lock()
        self.recorders = {}

    def store(self, project_id): return CrawlStore(self.projects.project_dir(project_id), self.settings.secret_key)

    async def recover(self):
        for project in self.projects.list():
            path = self.projects.project_dir(project.id) / '.awe-crawler' / 'crawls.sqlite3'
            if path.is_file():
                store=await asyncio.to_thread(self.store,project.id)
                runs=await asyncio.to_thread(store.list)
                for run in runs:
                    await asyncio.to_thread(stop_orphan,run.get('worker',{}),run['id'])
                await asyncio.to_thread(store.recover_all)
                for run in runs:
                    if run['status'] in ACTIVE:
                        await asyncio.to_thread(RunOutputs(store.project,run['id']).update,
                            kind='crawler',status='interrupted',message='Backend stopped. Resume to continue the saved frontier.')
                    if run.get('login_recorder'):await asyncio.to_thread(store.delete,run['id'])

    async def record_login(self, project_id, url, dependency_hosts):
        from .recorder import LoginRecorder
        async with self.mutations:
            if self.active(project_id) or len(self.active())>=self.settings.crawler_max_workers:raise ValueError('Pause active crawling before recording a login')
            if not self.settings.browser_proxy_enabled:raise ValueError('Enable the AWE proxy before recording a login')
            directory=self.projects.project_dir(project_id)
            with policy.project(directory),policy.scope('crawler'):policy.proxy_url()
            snapshot={'target':self.projects.get(project_id).target,'scope':self.projects.get_scope(project_id).model_dump()}
            options=CrawlOptions(seeds=[url],name='Login recorder',mode='browser',known_files=False,
                dependency_hosts=dependency_hosts,max_requests=300,max_seconds=600,settle_ms=200)
            if reason:=CrawlScope(snapshot['target'],snapshot['scope'],options).reason(url):raise ValueError('Login start URL blocked: '+reason)
            store=await asyncio.to_thread(self.store,project_id)
            identifier=(await asyncio.to_thread(store.create,options,snapshot))['id']
            await asyncio.to_thread(store.update,identifier,status='recording',login_recorder=True)
            recorder=LoginRecorder(self,project_id,store,identifier,options,snapshot)
            self.recorders[identifier]=recorder
            recorder.task.add_done_callback(lambda _:self.recorders.pop(identifier,None))
            self.tasks[identifier]={'project_id':project_id,'task':recorder.task}
        try:return {'id':identifier,**await asyncio.wait_for(asyncio.shield(recorder.ready),40)}
        except BaseException:
            await recorder.close();self.recorders.pop(identifier,None);raise

    def recorder(self, project_id, identifier):
        recorder=self.recorders.get(identifier)
        if not recorder or recorder.project_id!=project_id or recorder.task.done():raise KeyError('Login recorder not found')
        return recorder

    def active(self, project_id=None):
        return [item for item in list(self.tasks.values()) if not item['task'].done() and (not project_id or item['project_id'] == project_id)]

    async def create(self, project_id, options):
        async with self.mutations:
            return await self._create(project_id, options)

    async def _create(self, project_id, options):
        directory = self.projects.project_dir(project_id)
        scope = self.projects.get_scope(project_id).model_dump()
        target = self.projects.get(project_id).target
        policy_scope = 'crawler'
        with policy.project(directory), policy.scope(policy_scope): policy.proxy_url()
        guard = CrawlScope(target, scope, options)
        for seed in options.seeds:
            if reason := guard.reason(seed): raise ValueError('Start URL is blocked by scope: ' + reason)
        if self.active(project_id): raise ValueError('Pause or cancel the active crawl before starting another in this project')
        if len(self.active()) >= self.settings.crawler_max_workers: raise ValueError(f'The maximum of {self.settings.crawler_max_workers} active crawl workers has been reached')
        if not self.settings.browser_proxy_enabled:
            raise ValueError('Enable the AWE interception proxy before crawling')
        if any(persona.session_id for persona in options.personas):
            from ..repositories import LegacyRepositoryFactory
            repository = LegacyRepositoryFactory(self.settings.legacy_src_dir, self.settings.mongo_uri)(directory)
            for persona in options.personas:
                if persona.session_id:
                    session = await asyncio.to_thread(repository.get_auth_session, persona.session_id)
                    if not session: raise ValueError('Selected authentication session was not found')
                    persona.headers = {**dict(session.get('headers', [])), **persona.headers}
                    persona.params = {**dict(session.get('params', [])), **persona.params}
            options = CrawlOptions.model_validate(options.model_dump())
        store = await asyncio.to_thread(self.store, project_id)
        record = await asyncio.to_thread(store.create, options, {'target':target, 'scope':scope})
        self.launch(project_id, record['id'], store)
        return record

    def launch(self, project_id, identifier, store):
        if identifier in self.tasks and not self.tasks[identifier]['task'].done(): raise ValueError('Crawl is already active')
        entry = {'project_id':project_id, 'started':asyncio.Event()}
        self.tasks[identifier] = entry
        entry['task'] = asyncio.create_task(self.execute(project_id, identifier, store))

    async def execute(self, project_id, identifier, store):
        output = RunOutputs(store.project, identifier)
        worker = CrawlProcess(self.settings, project_id, identifier)
        self.workers[identifier] = worker
        lease = ExitStack()
        self.tasks[identifier]['started'].set()
        try:
            metadata = await asyncio.to_thread(store.get, identifier)
            await asyncio.to_thread(store.update, identifier, status='starting', message='Starting background crawl', stop_reason='', last_error='', worker={})
            await asyncio.to_thread(output.update, kind='crawler', tool_key='crawler', label=metadata['name'], status='running', parameters={'mode':metadata['options']['mode'],'seeds':metadata['options']['seeds']})
            # The API process keeps the routing lease until the entire worker
            # tree has stopped. Process-local egress locks are not shared.
            lease.enter_context(policy.project(store.project))
            lease.enter_context(policy.scope(f'crawler:{identifier}'))
            lease.enter_context(policy.activity())
            await worker.start()
            result = await worker.wait()
            status, message = result['status'], result['message']
            if status == 'failed': await asyncio.to_thread(store.recover, identifier)
            await asyncio.to_thread(store.update, identifier, status=status, message=message, **({'last_error':message} if status == 'failed' else {}))
            await asyncio.to_thread(output.update, status=status, message=message)
        except asyncio.CancelledError:
            status = self.requested.pop(identifier, 'interrupted')
            await worker.stop(status)
            await asyncio.to_thread(store.recover, identifier)
            await asyncio.to_thread(store.update, identifier, status=status, message='Crawl ' + status)
            await asyncio.to_thread(output.update, status=status, message='Crawl ' + status)
        except Exception as error:
            await worker.stop()
            await asyncio.to_thread(store.recover, identifier)
            message = str(error) if isinstance(error, RuntimeError) else type(error).__name__ + ': crawler worker could not start'
            await asyncio.to_thread(store.update, identifier, status='failed', message=message, last_error=message)
            await asyncio.to_thread(store.event, identifier, message, 'error')
            await asyncio.to_thread(output.update, status='failed', message=message)
        finally:
            try: await worker.close()
            finally:
                lease.close()
                self.workers.pop(identifier, None)

    async def control(self, project_id, identifier, action, *, retry_uncertain=False, extra_requests=0, extra_seconds=0, extra_pages=0, extra_storage_mb=0):
        async with self.mutations:
            return await self._control(project_id, identifier, action, retry_uncertain=retry_uncertain, extra_requests=extra_requests, extra_seconds=extra_seconds, extra_pages=extra_pages, extra_storage_mb=extra_storage_mb)

    async def _control(self, project_id, identifier, action, *, retry_uncertain=False, extra_requests=0, extra_seconds=0, extra_pages=0, extra_storage_mb=0):
        store = await asyncio.to_thread(self.store, project_id)
        record = await asyncio.to_thread(store.get, identifier)
        active = self.tasks.get(identifier)
        if action in {'pause','cancel'}:
            if not active or active['project_id'] != project_id or active['task'].done(): raise ValueError('Crawl is not running')
            self.requested[identifier] = 'paused' if action == 'pause' else 'cancelled'
            await self.cancel_task(active)
            await asyncio.wait_for(asyncio.shield(active['task']), self.settings.crawler_worker_shutdown_seconds + 15)
        elif action == 'resume':
            if record['status'] not in {'paused','interrupted','limited','failed'}: raise ValueError('This crawl cannot be resumed')
            if self.active(project_id): raise ValueError('Pause or cancel the active crawl first')
            if len(self.active()) >= self.settings.crawler_max_workers: raise ValueError(f'The maximum of {self.settings.crawler_max_workers} active crawl workers has been reached')
            options, snapshot = await asyncio.to_thread(store.private, identifier)
            value = options.model_dump()
            value['max_requests'] += extra_requests
            value['max_seconds'] += extra_seconds
            value['max_pages'] += extra_pages
            value['max_storage_bytes'] += extra_storage_mb * 1024 * 1024
            options = CrawlOptions.model_validate(value)
            await asyncio.to_thread(store.reconfigure, identifier, options)
            await asyncio.to_thread(store.recover, identifier, retry_uncertain)
            self.launch(project_id, identifier, store)
        else: raise ValueError('Unknown crawl action')
        return await asyncio.to_thread(store.get, identifier)

    async def shutdown(self):
        active = list(self.tasks.items())
        for identifier, entry in active:
            if not entry['task'].done():
                self.requested[identifier] = 'interrupted'
                await self.cancel_task(entry)
        await asyncio.gather(*(entry['task'] for _,entry in active), return_exceptions=True)

    async def cancel_task(self, entry):
        started = entry.get('started')
        if started and not started.is_set() and not entry['task'].done():
            waiter = asyncio.create_task(started.wait())
            try: await asyncio.wait([waiter, entry['task']], return_when=asyncio.FIRST_COMPLETED)
            finally:
                waiter.cancel()
                await asyncio.gather(waiter, return_exceptions=True)
        if not entry['task'].done(): entry['task'].cancel()

    def export(self, project_id, identifier, format='json', include_bodies=False):
        store = self.store(project_id)
        metadata = store.get(identifier)
        options,_=store.private(identifier)
        private_headers={key.lower() for persona in options.personas for key in persona.headers}
        records = []
        for page in range(0, metadata['responses'], 500):
            for item in store.page(identifier, 'requests', page, 500)['items']:
                records.append(export_request(store.request_detail(identifier, item['id'])['data'], include_bodies,private_headers))
        if format == 'jsonl': return '\n'.join(json.dumps(item) for item in records), 'application/x-ndjson'
        if format == 'urls': return '\n'.join(sorted({item['url'] for item in records})), 'text/plain'
        if format == 'har':
            entries = []
            for item in records:
                size=len(base64.b64decode(item.get('body',''))) if item.get('body') else 0
                entries.append({'startedDateTime':item.get('timestamp',metadata['created_at']),'time':item.get('elapsed_ms', 0),
                    'request':{'method':item['method'],'url':item['url'],'httpVersion':item.get('http_version',''),
                               'headers':[{'name':k,'value':v} for k,v in item.get('request_headers',[])], 'queryString':[], 'cookies':[], 'headersSize':-1,'bodySize':-1,
                               'postData':{'mimeType':dict(item.get('request_headers',[])).get('content-type',''), 'text':item.get('request_body','')}},
                    'response':{'status':item['status'],'statusText':'','httpVersion':item.get('http_version',''),
                                'headers':[{'name':k,'value':v} for k,v in item.get('headers',[])], 'cookies':[], 'headersSize':-1, 'bodySize':-1,
                                'redirectURL':redact_url(dict(item.get('headers',[])).get('location','')), 'content':{'size':size, 'mimeType':dict(item.get('headers',[])).get('content-type',''),
                                'text':item.get('body',''),'encoding':'base64'}}, 'cache':{},'timings':{'send':0,'wait':item.get('elapsed_ms',0),'receive':0}})
            return json.dumps({'log':{'version':'1.2','creator':{'name':'AWE Crawler','version':'1.0'},'entries':entries}}), 'application/json'
        graph = {}
        for table in ('states', 'edges'):
            graph[table] = []
            offset = 0
            while True:
                items = store.page(identifier, table, offset, 500)['items']
                if not items: break
                for item in items:
                    for field in ('url', 'source', 'target'):
                        if field in item: item[field] = redact_url(item[field])
                    # Replay steps and form values can contain credentials.
                    item.pop('data', None)
                graph[table].extend(items); offset += 500
        metadata = json.loads(json.dumps(metadata))
        metadata['options']['seeds'] = [redact_url(url) for url in metadata['options']['seeds']]
        for persona in metadata['options']['personas']:
            persona['login_url']=redact_url(persona.get('login_url',''))
        return json.dumps({'crawl':metadata, 'requests':records, **graph}), 'application/json'

    def compare(self, project_id, left, right):
        store = self.store(project_id)
        def values(identifier):
            record = store.get(identifier)
            result = {}
            for offset in range(0, record['responses'], 500):
                for row in store.page(identifier, 'requests', offset, 500)['items']:
                    detail=store.request_detail(identifier,row['id'])['data']
                    result.setdefault((row['persona'], row['method'], redact_url(row['url'])),(row['status'],hashlib.sha256(detail.get('body','').encode()).hexdigest()))
            return result
        a, b = values(left), values(right)
        entry = lambda key: {'persona':key[0], 'method':key[1], 'url':key[2], 'before_status':a[key][0] if key in a else None, 'after_status':b[key][0] if key in b else None,
                             'content_changed':key in a and key in b and a[key][1]!=b[key][1]}
        return {'added':[entry(key) for key in b.keys() - a.keys()], 'removed':[entry(key) for key in a.keys() - b.keys()],
                'changed':[entry(key) for key in a.keys() & b.keys() if a[key] != b[key]]}


@lru_cache
def _manager(settings_json): return CrawlManager(Settings.model_validate_json(settings_json))
def crawler_manager(settings): return _manager(settings.model_dump_json())
