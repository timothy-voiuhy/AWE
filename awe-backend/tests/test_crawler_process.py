"""Real worker processes, incremental API reads, resource policy and recovery."""
import asyncio
from contextlib import asynccontextmanager
import json
import multiprocessing
import os
from pathlib import Path
import signal
import sys

import httpx
import psutil
import pytest

from awe_backend.config import Settings
from awe_backend.crawler.engine import CrawlEngine
from awe_backend.crawler.manager import CrawlManager
from awe_backend.crawler.models import CrawlOptions
from awe_backend.crawler.processes import ProcessTree
from awe_backend.crawler.store import CrawlStore
from awe_backend.schemas import ProjectCreate
from egress import policy
from test_crawler_api import application, interception_proxy


async def eventually(predicate, seconds=20):
    async with asyncio.timeout(seconds):
        while True:
            value = predicate()
            if asyncio.iscoroutine(value): value = await value
            if value: return value
            await asyncio.sleep(.025)


def alive(process):
    try: return process.is_running() and process.status() != psutil.STATUS_ZOMBIE
    except psutil.Error: return False


@asynccontextmanager
async def held_target():
    release, entered = asyncio.Event(), asyncio.Event()
    connections, hits = set(), []
    async def handle(reader, writer):
        task = asyncio.current_task(); connections.add(task)
        try:
            line = await reader.readuntil(b'\r\n\r\n')
            method, url, _ = line.decode().split('\r\n')[0].split(' ', 2)
            hits.append((method, url))
            if url.endswith(('/hold', '/write')):
                entered.set(); await release.wait()
            body = b'<h1>Fixture</h1><a href="/fast">Fast</a><a href="/hold">Hold</a>' if url.endswith('/') else b'<h1>Saved result</h1>'
            writer.write(b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\nContent-Length: ' + str(len(body)).encode() + b'\r\n\r\n' + body)
            await writer.drain()
        except (OSError, asyncio.IncompleteReadError): pass
        finally:
            connections.discard(task); writer.close()
    server = await asyncio.start_server(handle, '127.0.0.1', 0)
    try: yield f'http://127.0.0.1:{server.sockets[0].getsockname()[1]}', entered, release, hits
    finally:
        release.set(); server.close()
        for task in list(connections): task.cancel()
        await asyncio.gather(*connections, return_exceptions=True)
        await server.wait_closed()


def service_for(tmp_path, proxy, **values):
    return CrawlManager(Settings(workspace_dir=tmp_path, secret_key='private-worker-fixture',
        browser_proxy_port=proxy._port, proxy_username='proxy-user', proxy_password='proxy-password',
        crawler_worker_shutdown_seconds=3, **values))


def options(url, **values):
    return CrawlOptions(**{'seeds':[url], 'mode':'http', 'known_files':False, 'javascript':False,
        'max_depth':2, 'timeout_seconds':30, 'requests_per_second':100, **values})


@pytest.mark.asyncio
async def test_worker_is_separate_and_partial_results_remain_available(tmp_path, interception_proxy, monkeypatch):
    proxy, _ = interception_proxy
    service = service_for(tmp_path, proxy)
    def in_process_engine(*_): raise AssertionError('Crawl execution must leave the API process')
    monkeypatch.setattr(CrawlEngine, 'run', in_process_engine)
    parent = psutil.Process()
    original_affinity = parent.cpu_affinity() if hasattr(parent, 'cpu_affinity') else None
    async with held_target() as (origin, entered, release, _):
        project = service.projects.create(ProjectCreate(name='Background worker', target=origin))
        try:
            run = await service.create(project.id, options(origin))
            await asyncio.wait_for(entered.wait(), 15)
            worker = service.workers[run['id']]
            assert worker.process.pid != os.getpid()
            command = psutil.Process(worker.process.pid).cmdline()
            assert 'awe_backend.crawler.worker' in command
            assert not any('private-worker-fixture' in part or 'proxy-password' in part for part in command)
            lease = (service.projects.project_dir(project.id), 'crawler:' + run['id'])
            assert policy.active_scopes[lease] == 1
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=application(service)), base_url='http://awe.test') as client:
                root = f'/api/v1/projects/{project.id}/crawler/runs/{run["id"]}'
                response = await asyncio.wait_for(client.get(root), 1)
                metadata = response.json()
                assert metadata['status'] == 'running'
                assert metadata['responses'] > 0
                if sys.platform.startswith('linux'):
                    assert metadata['worker']['resources']['cpu_affinity'] == sorted(original_affinity)[-1:]
                    assert psutil.Process(worker.process.pid).nice() >= 10
                    assert parent.cpu_affinity() == original_affinity
                rows = (await client.get(root + '/requests')).json()['items']
                detail = (await client.get(root + f'/requests/{rows[0]["id"]}')).json()
                assert detail['data']['status'] == 200
                assert (await service.control(project.id, run['id'], 'pause'))['status'] == 'paused'
                assert lease not in policy.active_scopes
                assert not alive(worker.tree.root)
                assert (await client.get(root + '/requests')).json()['items']
        finally:
            release.set(); await service.shutdown()


@pytest.mark.asyncio
async def test_immediate_cancellation_shutdown_and_worker_limit(tmp_path, interception_proxy):
    service = service_for(tmp_path, interception_proxy[0], crawler_max_workers=1)
    async with held_target() as (origin, entered, release, _):
        project = service.projects.create(ProjectCreate(name='Immediate cancel', target=origin))
        other = service.projects.create(ProjectCreate(name='Worker limit', target=origin))
        try:
            run = await service.create(project.id, options(origin + '/hold'))
            assert (await service.control(project.id, run['id'], 'cancel'))['status'] == 'cancelled'
            assert not service.active()
            second = await service.create(project.id, options(origin + '/hold'))
            with pytest.raises(ValueError, match='maximum of 1'):
                await service.create(other.id, options(origin))
            await service.shutdown()
            assert service.store(project.id).get(second['id'])['status'] == 'interrupted'
            assert not service.workers
        finally:
            release.set(); await service.shutdown()


@pytest.mark.asyncio
async def test_crashed_browser_worker_keeps_data_and_cleans_descendants(tmp_path, interception_proxy):
    service = service_for(tmp_path, interception_proxy[0])
    async with held_target() as (origin, entered, release, _):
        project = service.projects.create(ProjectCreate(name='Browser crash', target=origin))
        try:
            run = await service.create(project.id, options(origin, mode='browser', settle_ms=20, infinite_scroll_steps=0))
            await asyncio.wait_for(entered.wait(), 20)
            worker = service.workers[run['id']]
            await asyncio.to_thread(worker.tree.capture)
            children = list(worker.tree.children.values())
            assert children
            if sys.platform.startswith('linux'):
                assert all(p.cpu_affinity() == worker.tree.root.cpu_affinity() for p in children if alive(p))
            worker.process.kill()
            await asyncio.wait_for(service.tasks[run['id']]['task'], 20)
            record = service.store(project.id).get(run['id'])
            assert record['status'] == 'failed'
            assert record['responses'] > 0
            assert 'exited unexpectedly' in record['last_error']
            await eventually(lambda: not any(alive(p) for p in children))
        finally:
            release.set(); await service.shutdown()


@pytest.mark.asyncio
async def test_interrupted_writes_require_explicit_retry(tmp_path, interception_proxy):
    service = service_for(tmp_path, interception_proxy[0])
    async with held_target() as (origin, entered, release, hits):
        project = service.projects.create(ProjectCreate(name='Uncertain write', target=origin))
        definition = {'document': {'item': [{'request': {'url': origin + '/write', 'method': 'POST'}}]}}
        try:
            run = await service.create(project.id, options(origin + '/fast', allow_writes=True, definitions=[definition]))
            await asyncio.wait_for(entered.wait(), 15)
            service.workers[run['id']].process.kill()
            await asyncio.wait_for(service.tasks[run['id']]['task'], 20)
            assert service.store(project.id).get(run['id'])['tasks']['uncertain'] == 1
            release.set()
            await service.control(project.id, run['id'], 'resume')
            await asyncio.wait_for(service.tasks[run['id']]['task'], 15)
            assert service.store(project.id).get(run['id'])['status'] == 'paused'
            assert sum(method == 'POST' for method, _ in hits) == 1
            await service.control(project.id, run['id'], 'resume', retry_uncertain=True)
            await asyncio.wait_for(service.tasks[run['id']]['task'], 15)
            assert service.store(project.id).get(run['id'])['status'] == 'completed'
            assert sum(method == 'POST' for method, _ in hits) == 2
        finally:
            release.set(); await service.shutdown()


@pytest.mark.asyncio
async def test_lost_parent_pipe_stops_the_worker(tmp_path, interception_proxy):
    service = service_for(tmp_path, interception_proxy[0])
    async with held_target() as (origin, entered, release, _):
        project = service.projects.create(ProjectCreate(name='Parent pipe lost', target=origin))
        try:
            run = await service.create(project.id, options(origin + '/hold'))
            await asyncio.wait_for(entered.wait(), 15)
            worker = service.workers[run['id']]
            worker.process.stdin.close()
            await asyncio.wait_for(service.tasks[run['id']]['task'], 15)
            assert service.store(project.id).get(run['id'])['status'] == 'interrupted'
            assert not alive(worker.tree.root)
        finally:
            release.set(); await service.shutdown()


@pytest.mark.asyncio
async def test_failed_browser_startup_is_reported_without_leaking_credentials(tmp_path, interception_proxy):
    service = service_for(tmp_path, interception_proxy[0], crawler_browser_executable=str(tmp_path / 'missing-browser'))
    async with held_target() as (origin, _, release, _):
        project = service.projects.create(ProjectCreate(name='Startup failure', target=origin))
        try:
            run = await service.create(project.id, options(origin, mode='browser'))
            await asyncio.wait_for(service.tasks[run['id']]['task'], 20)
            record = service.store(project.id).get(run['id'])
            assert record['status'] == 'failed'
            assert record['last_error']
            assert 'proxy-password' not in str(record) and 'private-worker-fixture' not in str(record)
            assert not service.workers
        finally:
            release.set(); await service.shutdown()


PARENT_HARNESS = '''
import asyncio,json,sys
from awe_backend.config import Settings
from awe_backend.crawler.manager import CrawlManager
from awe_backend.crawler.models import CrawlOptions
async def main():
    config=json.loads(sys.stdin.readline())
    service=CrawlManager(Settings(**config['settings']))
    run=await service.create(config['project'],CrawlOptions(seeds=[config['origin']+'/hold'],mode='browser',known_files=False,timeout_seconds=30))
    while True:
        row=await asyncio.to_thread(service.store(config['project']).get,run['id'])
        if row.get('worker'):
            print(json.dumps({'id':run['id'],**row['worker']}),flush=True)
            break
        if row['status']=='failed':raise RuntimeError(row['last_error'])
        await asyncio.sleep(.05)
    await asyncio.Event().wait()
asyncio.run(main())
'''


@pytest.mark.asyncio
async def test_backend_death_stops_worker_and_chromium(tmp_path, interception_proxy):
    service = service_for(tmp_path, interception_proxy[0])
    process = tree = None
    async with held_target() as (origin, entered, release, _):
        project = service.projects.create(ProjectCreate(name='Backend killed', target=origin))
        try:
            process = await asyncio.create_subprocess_exec(sys.executable, '-u', '-c', PARENT_HARNESS,
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
            process.stdin.write((json.dumps({'settings':service.settings.model_dump(mode='json'),'project':project.id,'origin':origin})+'\n').encode())
            await process.stdin.drain()
            line = await asyncio.wait_for(process.stdout.readline(), 20)
            assert line, 'Backend harness exited before launching its worker'
            runtime = json.loads(line)
            tree = ProcessTree(runtime['pid'])
            await asyncio.wait_for(entered.wait(), 20)
            tree.capture()
            assert tree.children
            process.kill(); await process.wait()
            await eventually(lambda: not alive(tree.root) and not any(alive(p) for p in tree.children.values()), seconds=15)
            assert service.store(project.id).get(runtime['id'])['status'] == 'interrupted'
            await service.recover()
            assert service.store(project.id).get(runtime['id'])['tasks']['queued'] >= 1
        finally:
            release.set()
            if process and process.returncode is None: process.kill(); await process.wait()
            if tree: await asyncio.to_thread(tree.terminate, True)


@pytest.mark.asyncio
@pytest.mark.skipif(os.name != 'posix', reason='POSIX process suspension')
async def test_unresponsive_worker_is_force_stopped(tmp_path, interception_proxy):
    service = service_for(tmp_path, interception_proxy[0])
    async with held_target() as (origin, entered, release, _):
        project = service.projects.create(ProjectCreate(name='Unresponsive worker', target=origin))
        try:
            run = await service.create(project.id, options(origin + '/hold'))
            await asyncio.wait_for(entered.wait(), 15)
            worker = service.workers[run['id']]
            os.kill(worker.process.pid, signal.SIGSTOP)
            result = await asyncio.wait_for(service.control(project.id, run['id'], 'cancel'), 20)
            assert result['status'] == 'cancelled'
            assert not alive(worker.tree.root)
        finally:
            release.set(); await service.shutdown()


def store_writer(directory, identifier, prefix):
    store = CrawlStore(Path(directory), 'store-key')
    for index in range(20):
        store.update(identifier, **{f'{prefix}_{index}': index})
        store.enqueue(identifier, {'url': f'https://example.test/{prefix}/{index}'}, 10)


def test_cross_process_metadata_updates_and_frontier_limits(tmp_path):
    store = CrawlStore(tmp_path, 'store-key')
    identifier = store.create(CrawlOptions(seeds=['https://example.test']), {})['id']
    # Simulate an existing pre-worker journal; both children race to migrate it.
    with store.connect(write=True) as db:
        db.execute('ALTER TABLE requests DROP COLUMN protocol')
        db.execute('DROP TABLE sessions')
        db.execute('PRAGMA user_version=0')
    context = multiprocessing.get_context('spawn')
    processes = [context.Process(target=store_writer, args=(str(tmp_path), identifier, prefix)) for prefix in ('left', 'right')]
    try:
        for process in processes: process.start()
        for process in processes:
            process.join(20)
            assert process.exitcode == 0
        metadata = store.get(identifier)
        assert all(metadata[f'{prefix}_{index}'] == index for prefix in ('left', 'right') for index in range(20))
        assert store.page(identifier, 'tasks')['total'] == 10
        assert store.private(identifier)[0].seeds == ['https://example.test']
        assert store.session(identifier, 0) is None
    finally:
        for process in processes:
            if process.is_alive(): process.kill(); process.join()
