"""Async supervisor; crawl payloads stay in the journal, off the API loop."""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import subprocess
import sys
import psutil

from .processes import ProcessTree

PROTOCOL_LIMIT = 16 * 1024 * 1024  # recorder screenshots/session replies only


class CrawlProcess:
    def __init__(self, settings, project_id, identifier, *, role='crawl', on_event=None):
        self.settings, self.project_id, self.identifier = settings, project_id, identifier
        self.role, self.on_event = role, on_event
        self.process = self.tree = self.wait_task = None
        self.readers = []
        self.result = None
        self.pending = {}
        self.sequence = 0
        self.write_lock = asyncio.Lock()
        self.ready = asyncio.get_running_loop().create_future() if role == 'recorder' else None
        self.bootstrapped = False

    async def start(self):
        environment = dict(os.environ)
        roots = [str(Path(__file__).resolve().parents[2]), str(self.settings.legacy_src_dir.resolve())]
        environment['PYTHONPATH'] = os.pathsep.join([*roots, environment.get('PYTHONPATH', '')])
        flags = {'start_new_session': True} if os.name != 'nt' else {'creationflags': subprocess.CREATE_NEW_PROCESS_GROUP}
        spawn = asyncio.create_task(asyncio.create_subprocess_exec(
            sys.executable, '-u', '-m', 'awe_backend.crawler.worker',
            '--project', self.project_id, '--run', self.identifier, '--role', self.role,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            env=environment, limit=PROTOCOL_LIMIT, **flags))
        cancelled = False
        try: self.process = await asyncio.shield(spawn)
        except asyncio.CancelledError:
            self.process = await spawn
            cancelled = True
        try: self.tree = ProcessTree(self.process.pid)
        except psutil.NoSuchProcess: pass
        self.readers = [asyncio.create_task(self._stdout()), asyncio.create_task(self._stderr()), asyncio.create_task(self._watch_tree())]
        self.wait_task = asyncio.create_task(self._wait())
        if cancelled: raise asyncio.CancelledError
        # Credentials never appear in command arguments, process metadata, or
        # temporary configuration files. The worker loads crawl options itself.
        keys = ('secret_key', 'browser_proxy_host', 'browser_proxy_port', 'proxy_username', 'proxy_password',
                'crawler_browser_executable', 'crawler_worker_cpu_cores', 'crawler_worker_nice', 'crawler_worker_shutdown_seconds')
        config = {key: getattr(self.settings, key) for key in keys}
        config['workspace_dir'] = str(self.settings.workspace_dir.resolve())
        await self.send({'type': 'configure', 'config': config})
        self.bootstrapped = True

    async def send(self, message):
        async with self.write_lock:
            self.process.stdin.write((json.dumps(message, separators=(',', ':')) + '\n').encode())
            await self.process.stdin.drain()

    async def command(self, action):
        self.sequence += 1
        identifier = self.sequence
        future = asyncio.get_running_loop().create_future()
        self.pending[identifier] = future
        try:
            await self.send({'type': 'command', 'id': identifier, 'action': action})
            return await asyncio.wait_for(asyncio.shield(future), 40)
        finally:
            self.pending.pop(identifier, None)
            if not future.done(): future.cancel()

    async def _stdout(self):
        while line := await self.process.stdout.readline():
            try: event = json.loads(line)
            except (ValueError, UnicodeError): continue
            if not isinstance(event, dict) or event.get('awe_worker') != 1: continue
            kind = event.get('type')
            if kind == 'finished': self.result = event
            elif kind == 'ready' and self.ready is not None and not self.ready.done(): self.ready.set_result(event['data'])
            elif kind == 'result':
                future = self.pending.get(event.get('id'))
                if future is not None and not future.done():
                    if event.get('error'): future.set_exception(ValueError(event['error']))
                    else: future.set_result(event.get('data'))
            if self.on_event: await self.on_event(event)

    async def _stderr(self):
        # Drain continuously, without exposing library output containing private
        # request data. Safe diagnostics arrive over the structured protocol.
        while await self.process.stderr.read(65536): pass

    async def _watch_tree(self):
        while self.process.returncode is None:
            if any(reader.done() and not reader.cancelled() and reader.exception() for reader in self.readers[:2]):
                if self.tree: await asyncio.to_thread(self.tree.terminate, True)
                elif self.process.returncode is None: self.process.kill()
                break
            if self.tree: await asyncio.to_thread(self.tree.capture)
            await asyncio.sleep(.2)
        if self.tree: await asyncio.to_thread(self.tree.terminate)

    async def _wait(self):
        try:
            code = await self.process.wait()
            results = await asyncio.gather(*self.readers, return_exceptions=True)
            for result in results:
                if isinstance(result, Exception): raise RuntimeError('Crawler worker communication failed') from result
            if not self.result:
                raise RuntimeError(f'Crawler worker exited unexpectedly (exit {code}). Saved results can be resumed.')
            if code and self.result.get('status') != 'failed':
                raise RuntimeError(f'Crawler worker exited unexpectedly (exit {code}). Saved results can be resumed.')
            return self.result
        finally:
            error = ValueError('Crawler worker stopped')
            if self.ready is not None and not self.ready.done(): self.ready.set_exception(error)
            for future in self.pending.values():
                if not future.done(): future.set_exception(error)

    async def wait(self):
        return await asyncio.shield(self.wait_task)

    async def stop(self, status='interrupted'):
        if self.process is None: return
        if self.process.returncode is None:
            try:
                if self.bootstrapped: await self.send({'type': 'stop', 'status': status})
                else: self.process.stdin.close()
            except (OSError, ConnectionError): pass
        try:
            return await asyncio.wait_for(self.wait(), self.settings.crawler_worker_shutdown_seconds + 2)
        except (TimeoutError, RuntimeError):
            if self.tree: await asyncio.to_thread(self.tree.terminate, True)
            elif self.process.returncode is None: self.process.kill()
            await self.process.wait()
            return None

    async def close(self):
        if self.process is None: return
        if self.process.returncode is None: await self.stop()
        if self.tree: await asyncio.to_thread(self.tree.terminate)
        if self.process.stdin: self.process.stdin.close()
        if self.wait_task:
            try: await self.wait_task
            except (RuntimeError, ValueError): pass
