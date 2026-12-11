"""Bounded, credential-owned leases for AWE's existing interactive endpoints."""
from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
import json
import secrets
import time
from urllib.parse import unquote, urlencode

from .broker import InvocationError, render_path


@dataclass
class Channel:
    owner: str
    revision: str
    project_id: str | None
    capability: str
    incoming: asyncio.Queue
    outgoing: asyncio.Queue
    task: asyncio.Task | None
    touched: float


class Channels:
    def __init__(self, broker):
        self.broker, self.rows = broker, {}

    async def reap(self):
        for identifier, row in list(self.rows.items()):
            if time.monotonic() - row.touched > 300 or not self.broker.access.active(row.owner,row.revision):
                await self._close(identifier)

    async def revoke(self, credential_id):
        for identifier,row in list(self.rows.items()):
            if row.owner == credential_id: await self._close(identifier)

    async def shutdown(self):
        for identifier in list(self.rows): await self._close(identifier)

    async def _close(self, identifier):
        row = self.rows.pop(identifier,None)
        if row and row.task:
            try: row.incoming.put_nowait({'type':'websocket.disconnect','code':1000})
            except asyncio.QueueFull: pass
            row.task.cancel()
            await asyncio.gather(row.task,return_exceptions=True)

    def get(self, principal, identifier):
        row = self.rows.get(identifier)
        if not row or row.owner != principal.id or row.revision != principal.revision or time.monotonic() - row.touched > 300:
            raise InvocationError(404,'Channel not found or lease expired')
        capability = self.broker.catalog.streams[row.capability]
        # The grant is re-verified by the HTTP guard on every channel call.
        if not principal.allows(capability.module,capability.permission,row.project_id,capability.global_only):
            raise InvocationError(403,'Channel access denied')
        row.touched = time.monotonic()
        return row

    async def open(self, principal, name, arguments):
        await self.reap()
        capability = self.broker.catalog.streams.get(name)
        if not capability: raise InvocationError(404,'Unknown interactive capability')
        project_id = self.broker.authorize(principal,capability,arguments)
        if len(self.rows) >= 16 or sum(r.owner == principal.id for r in self.rows.values()) >= 4:
            raise InvocationError(429,'Interactive channel capacity reached; close unused channels')
        identifier = secrets.token_hex(24)
        row = Channel(principal.id,principal.revision,project_id,name,asyncio.Queue(16),asyncio.Queue(16),None,time.monotonic())
        self.rows[identifier] = row
        path, accepted = render_path(capability,arguments), asyncio.get_running_loop().create_future()
        scope = {'type':'websocket','asgi':{'version':'3.0','spec_version':'2.3'},'http_version':'1.1',
                 'scheme':'ws','path':unquote(path),'raw_path':path.encode(),'query_string':urlencode(arguments.get('query',{})).encode(),
                 'headers':self.broker.headers(principal),'client':('127.0.0.1',0),'server':('awe.internal',80),'root_path':'','subprotocols':[]}
        await row.incoming.put({'type':'websocket.connect'})
        async def send(message):
            if message['type'] == 'websocket.accept':
                if not accepted.done(): accepted.set_result(True)
                return
            if message['type'] == 'websocket.close':
                if not accepted.done(): accepted.set_exception(InvocationError(403,'Interactive endpoint refused the connection'))
                await row.outgoing.put({'type':'closed','code':message.get('code',1000),'reason':message.get('reason','')})
            elif message['type'] == 'websocket.send':
                raw = message.get('bytes')
                text = message.get('text')
                if len(raw if raw is not None else (text or '').encode()) > 256 * 1024:
                    raise InvocationError(413,'Interactive frame exceeds the 256 KiB agent channel limit')
                await row.outgoing.put({'type':'binary','content_base64':base64.b64encode(raw).decode()} if raw is not None else {'type':'text','text':text})
        async def run():
            try: await self.broker.app(scope,row.incoming.get,send)
            except asyncio.CancelledError: raise
            except Exception:
                if not accepted.done(): accepted.set_exception(InvocationError(502,'Interactive endpoint failed'))
                try: row.outgoing.put_nowait({'type':'closed','code':1011,'reason':'Interactive endpoint failed'})
                except asyncio.QueueFull: pass
            finally:
                if not accepted.done(): accepted.set_exception(InvocationError(502,'Interactive endpoint closed before accepting'))
        row.task = asyncio.create_task(run())
        try:
            await asyncio.wait_for(accepted,10)
            if not self.broker.access.active(principal.id,principal.revision):
                raise InvocationError(403,'Credential changed while opening the channel; reconnect with its current grants')
        except BaseException:
            await self._close(identifier)
            raise
        self.broker.access.audit(principal,name,project_id,101,0,secrets.token_hex(12))
        return {'channel_id':identifier,'idle_timeout_seconds':300,'capability':name,'receive_tool':'awe.channels.receive'}

    async def send(self, principal, identifier, text=None, content_base64=None):
        row = self.get(principal,identifier)
        if row.task.done(): raise InvocationError(409,'Channel has closed; receive remaining output and close the lease')
        if (text is None) == (content_base64 is None): raise InvocationError(422,'Supply exactly one of text or content_base64')
        try: raw = base64.b64decode(content_base64,validate=True) if content_base64 is not None else None
        except ValueError as error: raise InvocationError(422,'Invalid frame Base64') from error
        if len(raw if raw is not None else text.encode()) > 256*1024: raise InvocationError(413,'Interactive frame limit is 256 KiB')
        try: row.incoming.put_nowait({'type':'websocket.receive', 'bytes':raw,'text':text})
        except asyncio.QueueFull as error: raise InvocationError(429,'Channel input queue is full') from error
        self.broker.access.audit(principal,'awe.channels.send',None,200,0,secrets.token_hex(12))
        return {'sent':True}

    async def receive(self, principal, identifier, timeout_ms=0):
        row = self.get(principal,identifier)
        if type(timeout_ms) is not int or not 0 <= timeout_ms <= 1000: raise InvocationError(422,'timeout_ms must be from 0 through 1000')
        frames, size = [], 0
        if row.outgoing.empty() and timeout_ms and not row.task.done():
            try: frames.append(await asyncio.wait_for(row.outgoing.get(),timeout_ms/1000))
            except TimeoutError: pass
        while not row.outgoing.empty() and len(frames) < 8 and size < 128*1024:
            frame = row.outgoing.get_nowait(); frames.append(frame); size += len(json.dumps(frame))
        return {'channel_id':identifier,'frames':frames,'closed':row.task.done() and row.outgoing.empty()}

    async def close(self, principal, identifier):
        self.get(principal,identifier)
        await self._close(identifier)
        return {'closed':True}
