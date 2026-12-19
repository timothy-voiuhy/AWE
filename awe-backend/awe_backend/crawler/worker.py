"""Private stdio worker entry point for crawls and interactive login recording."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import signal
import sys
import threading
from types import SimpleNamespace

from .processes import ProcessTree, resource_policy

INPUT_LIMIT = 1024 * 1024


class Input:
    """Read the private pipe without a buffered-stdio lock at interpreter exit."""
    def __init__(self): self.pending = bytearray()

    def readline(self):
        while b'\n' not in self.pending:
            chunk = os.read(sys.stdin.fileno(), 65536)
            if not chunk: return b''
            self.pending.extend(chunk)
            if len(self.pending) > INPUT_LIMIT and b'\n' not in self.pending: raise ValueError('Oversize worker command')
        line, _, remaining = self.pending.partition(b'\n')
        self.pending = bytearray(remaining)
        if len(line) > INPUT_LIMIT: raise ValueError('Oversize worker command')
        return bytes(line)


INPUT = Input()


def emit(kind, **data):
    print(json.dumps({'awe_worker': 1, 'type': kind, **data}, separators=(',', ':')), flush=True)


async def crawl(settings, project_id, identifier, state):
    from egress import policy
    from ..browser_proxy import BrowserProxy
    from ..projects import ProjectStore
    from ..run_outputs import RunOutputs
    from .engine import CrawlEngine
    from .store import CrawlStore
    store = await asyncio.to_thread(CrawlStore, ProjectStore(settings.workspace_dir).project_dir(project_id), settings.secret_key)
    output = RunOutputs(store.project, identifier)
    engine = connector = None
    status, message = 'failed', 'Crawler worker could not start'
    try:
        options, snapshot = await asyncio.to_thread(store.private, identifier)
        await asyncio.to_thread(store.update, identifier, worker=state['runtime'])
        with policy.project(store.project), policy.scope(f'crawler:{identifier}'), policy.activity():
            connector = BrowserProxy(project_id, settings.browser_proxy_host, settings.browser_proxy_port,
                                     settings.proxy_username, settings.proxy_password, f'crawler:{identifier}')
            port = await connector.start()
            _, probe = await asyncio.wait_for(asyncio.open_connection(settings.browser_proxy_host, settings.browser_proxy_port), 5)
            probe.close(); await probe.wait_closed()
            engine = CrawlEngine(store, identifier, options, snapshot, proxy=f'http://127.0.0.1:{port}',
                                 browser_executable=settings.crawler_browser_executable)
            state['engine'] = engine
            await asyncio.to_thread(store.update, identifier, status='running', message='Crawling in background')
            emit('started', runtime=state['runtime'])
            await engine.run()
            metadata = await asyncio.to_thread(store.get, identifier)
            if engine.budget.reason:
                status, message = 'limited', 'Stopped at ' + engine.budget.reason.replace('_', ' ')
            elif metadata['tasks'].get('uncertain'):
                status, message = 'paused', 'Some interrupted write actions need an explicit retry decision'
            else:
                status = 'completed'
                message = 'Crawl complete' if not metadata['tasks'].get('failed') else 'Crawl complete with failed tasks; review diagnostics'
    except asyncio.CancelledError:
        status = state.get('stop_status', 'interrupted')
        message = 'Crawl ' + status
        await asyncio.to_thread(store.recover, identifier)
    except Exception as error:
        message = engine.diagnostic_message(error) if engine else type(error).__name__ + ': crawler runtime could not start'
        await asyncio.to_thread(store.event, identifier, message, 'error')
    finally:
        if connector: await connector.close()
        patch = {'status': status, 'message': message, 'stop_reason': engine.budget.reason if engine else ''}
        if status == 'failed': patch['last_error'] = message
        await asyncio.to_thread(store.update, identifier, **patch)
        await asyncio.to_thread(output.update, status=status, message=message)
    emit('finished', status=status, message=message)


async def record(settings, project_id, identifier, state):
    from ..projects import ProjectStore
    from .recorder import LoginRecorderRuntime
    from .store import CrawlStore
    store = await asyncio.to_thread(CrawlStore, ProjectStore(settings.workspace_dir).project_dir(project_id), settings.secret_key)
    options, snapshot = await asyncio.to_thread(store.private, identifier)
    await asyncio.to_thread(store.update, identifier, worker=state['runtime'])
    recorder = LoginRecorderRuntime(SimpleNamespace(settings=settings), project_id, store, identifier, options, snapshot)
    state['recorder'] = recorder
    try:
        emit('started', runtime=state['runtime'])
        emit('ready', data=await recorder.ready)
        await recorder.task
        emit('finished', status='completed', message='Login recorder closed')
    except asyncio.CancelledError:
        await recorder.close()
        emit('finished', status=state.get('stop_status', 'interrupted'), message='Login recorder closed')
    except Exception as error:
        await recorder.close()
        emit('finished', status='failed', message=type(error).__name__ + ': login recorder could not start')


async def run(arguments, config):
    from pathlib import Path
    settings = SimpleNamespace(**config)
    settings.workspace_dir = Path(settings.workspace_dir)
    resources = resource_policy(settings.crawler_worker_cpu_cores, settings.crawler_worker_nice)
    tree = ProcessTree(os.getpid())
    state = {'runtime': {'pid': os.getpid(), 'created': tree.created, 'role': arguments.role, 'resources': resources}}
    commands = asyncio.Queue()
    loop = asyncio.get_running_loop()
    watchdog_lock = threading.Lock()

    def arm_watchdog():
        # Also runs from the pipe reader: parent death must remain bounded even
        # while parsing blocks the worker's asyncio loop or executor shutdown.
        def terminate():
            tree.terminate()
            os._exit(2)
        with watchdog_lock:
            if state.get('watchdog'): return
            timer = threading.Timer(settings.crawler_worker_shutdown_seconds, terminate)
            timer.daemon = True
            state['watchdog'] = timer
            timer.start()

    def receive():
        try:
            while line := INPUT.readline():
                try: command = json.loads(line)
                except (ValueError, UnicodeError): break
                if isinstance(command, dict):
                    if command.get('type') == 'stop': arm_watchdog()
                    loop.call_soon_threadsafe(dispatch, command)
        except (OSError, RuntimeError, ValueError):
            pass
        finally:
            arm_watchdog()
            try: loop.call_soon_threadsafe(dispatch, {'type': 'stop', 'status': 'interrupted'})
            except RuntimeError: pass

    operation = asyncio.create_task((record if arguments.role == 'recorder' else crawl)(settings, arguments.project, arguments.run, state))

    def dispatch(command):
        if command.get('type') == 'stop':
            if 'stop_status' in state: return
            status = command.get('status', 'interrupted')
            state['stop_status'] = status if status in {'paused', 'cancelled', 'interrupted'} else 'interrupted'
            arm_watchdog()
            operation.cancel()
        else:
            commands.put_nowait(command)

    async def control():
        while True:
            command = await commands.get()
            if command.get('type') == 'command':
                try:
                    recorder = state.get('recorder')
                    if not recorder: raise ValueError('Login recorder is not ready')
                    result = await recorder.command(command['action'])
                    emit('result', id=command['id'], data=result)
                except Exception as error:
                    emit('result', id=command.get('id'), error=str(error) if isinstance(error, ValueError) else type(error).__name__)

    async def progress():
        while True:
            tree.capture()
            engine = state.get('engine')
            emit('progress', requests_sent=engine.budget.sent if engine else 0)
            await asyncio.sleep(.5)

    thread = threading.Thread(target=receive, name='crawl-control', daemon=True)
    thread.start()
    for signum in (signal.SIGTERM, signal.SIGINT):
        try: loop.add_signal_handler(signum, dispatch, {'type': 'stop', 'status': 'interrupted'})
        except (NotImplementedError, RuntimeError): pass
    tasks = [asyncio.create_task(control()), asyncio.create_task(progress())]
    try:
        await operation
    finally:
        for task in tasks:
            if task: task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await asyncio.to_thread(tree.terminate)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--project', required=True)
    parser.add_argument('--run', required=True)
    parser.add_argument('--role', choices=['crawl', 'recorder'], default='crawl')
    arguments = parser.parse_args()
    try:
        line = INPUT.readline()
        if not line: return
        bootstrap = json.loads(line)
        if bootstrap.get('type') != 'configure': return
        asyncio.run(run(arguments, bootstrap['config']))
    except Exception as error:
        emit('finished', status='failed', message=type(error).__name__ + ': crawler worker could not start')
        raise SystemExit(1) from None


if __name__ == '__main__': main()
