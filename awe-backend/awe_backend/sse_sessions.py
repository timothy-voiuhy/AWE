"""Project-scoped manual SSE streams with explicit reconnect and stop controls."""
from __future__ import annotations

import asyncio
import base64
from urllib.parse import urljoin, urlsplit

import httpx
from pydantic import BaseModel, Field, field_validator

from egress import policy
from proxy._sse import SSEGate, SSEParser, SSEStore


class SSESessionInput(BaseModel):
    url: str = Field(min_length=1, max_length=4096)
    method: str = Field(default='GET', pattern=r'^(GET|POST|PUT|PATCH|DELETE|OPTIONS)$')
    headers: list[tuple[str, str]] = Field(default_factory=list, max_length=100)
    body: str = Field(default='', max_length=1024 * 1024)
    last_event_id: str = Field(default='', max_length=4096)
    auto_reconnect: bool = False
    retry_ms: int = Field(default=3000, ge=250, le=60000)
    max_reconnects: int = Field(default=10, ge=0, le=100)
    verify_tls: bool = True
    intercept_events: bool = False

    @field_validator('url')
    @classmethod
    def valid_url(cls, value):
        parsed = urlsplit(value)
        if parsed.scheme not in {'http', 'https'} or not parsed.hostname or parsed.username or parsed.password or parsed.fragment or any(ord(c)<32 for c in value):
            raise ValueError('Use an HTTP(S) URL without embedded credentials or a fragment')
        _ = parsed.port
        return value

    @field_validator('headers')
    @classmethod
    def valid_headers(cls, pairs):
        import re
        if any(len(name)>256 or len(value)>8192 or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name) or any(c in value for c in '\r\n\0') for name, value in pairs):
            raise ValueError('Invalid HTTP header name or value')
        return pairs

    @field_validator('last_event_id')
    @classmethod
    def valid_id(cls, value):
        if any(c in value for c in '\r\n\0'): raise ValueError('Last-Event-ID must be a single line')
        return value


class SSESessionManager:
    def __init__(self, settings, store=None, client_factory=httpx.AsyncClient):
        if store is None:
            from .repositories import LegacyRepositoryFactory
            factory = LegacyRepositoryFactory(settings.legacy_src_dir, settings.mongo_uri)
            store = SSEStore(database=factory.websocket_db)
        self.store, self.gate, self.client_factory = store, SSEGate(store), client_factory
        self.tasks, self.projects = {}, {}

    def start(self, project_id, directory, payload, allow_url):
        if len(self.tasks) >= 32 or sum(owner == project_id for owner in self.projects.values()) >= 8:
            raise ValueError('Maximum active SSE sessions reached; stop an existing stream first')
        if not allow_url(payload.url): raise PermissionError('SSE URL is outside the project scope')
        # Resolve the route before accepting work; blocked Tor never falls back.
        with policy.project(directory), policy.scope('sse'):
            policy.proxy_url()
        identifier = self.store.create(payload.url, payload.method, payload.headers, project_id, 'manual',
                                       request_body_b64=base64.b64encode(payload.body.encode()).decode(),
                                       auto_reconnect=payload.auto_reconnect, last_event_id=payload.last_event_id)
        if not identifier: raise ValueError('SSE capture is unavailable')
        self.projects[identifier] = project_id
        self.tasks[identifier] = asyncio.create_task(self._run(identifier, project_id, directory, payload, allow_url))
        return {'id': identifier, 'project_id': project_id, 'url': payload.url, 'status': 'connecting'}

    async def _run(self, identifier, project_id, directory, payload, allow_url):
        parser = SSEParser(payload.last_event_id)
        effective = SSEParser(payload.last_event_id)
        status, error = 'closed', ''
        self.gate.register(identifier, project_id)
        self.gate.active[identifier]['enabled'] = payload.intercept_events
        self.store.update(identifier, intercept_enabled=payload.intercept_events)
        try:
            with policy.project(directory), policy.scope('sse'), policy.activity(directory):
                for attempt in range(payload.max_reconnects + 1):
                    try:
                        timeout = httpx.Timeout(connect=30, read=None, write=30, pool=30)
                        async with self.client_factory(proxy=policy.proxy_url(), trust_env=False, verify=payload.verify_tls,
                                                       follow_redirects=False, timeout=timeout) as client:
                            request_url, method, body = payload.url, payload.method, payload.body.encode()
                            headers = [(name, value) for name, value in payload.headers if name.lower() not in {'accept', 'last-event-id', 'content-length', 'accept-encoding'}]
                            headers += [('Accept', 'text/event-stream'), ('Accept-Encoding', 'identity')]
                            if len(effective.last_event_id.encode('utf-8')) > 8192: raise ValueError('Resume event ID exceeds the HTTP header limit')
                            if effective.last_event_id: headers.append(('Last-Event-ID', effective.last_event_id.encode('utf-8')))
                            for redirect in range(11):
                                if not allow_url(request_url): raise PermissionError('SSE redirect is outside the project scope')
                                async with client.stream(method, request_url, headers=headers, content=body) as response:
                                    if response.status_code in {301, 302, 303, 307, 308}:
                                        if redirect == 10 or not response.headers.get('location'): raise ValueError('SSE redirect limit reached or Location is missing')
                                        target = urljoin(request_url, response.headers['location'])
                                        SSESessionInput.valid_url(target)
                                        if urlsplit(target).netloc != urlsplit(request_url).netloc or urlsplit(target).scheme != urlsplit(request_url).scheme:
                                            headers = [(k, v) for k, v in headers if k.lower() not in {'authorization', 'cookie', 'host'}]
                                            client.cookies.clear()
                                        if response.status_code == 303 or response.status_code in {301,302} and method == 'POST': method, body = 'GET', b''
                                        request_url = target
                                        continue
                                    self.store.update(identifier, response_status=response.status_code, response_headers=list(response.headers.multi_items()),
                                                      http_version=response.http_version, final_url=request_url, reconnect_count=attempt)
                                    if response.status_code == 204: return
                                    if response.status_code != 200 or response.headers.get('content-type','').split(';')[0].strip().lower() != 'text/event-stream':
                                        raise ValueError('Target did not return HTTP 200 with Content-Type text/event-stream')
                                    self.store.update(identifier, status='connected', error='')
                                    error = ''
                                    # Each HTTP response starts a new UTF-8/SSE parser,
                                    # while its reconnection ID and delay carry over.
                                    last_id, last_retry = effective.last_event_id, effective.retry
                                    parser, effective = SSEParser(last_id), SSEParser(last_id)
                                    parser.retry = effective.retry = last_retry
                                    async for chunk in response.aiter_bytes():
                                        for frame in parser.feed(chunk):
                                            effective.feed(await self.gate.handle(identifier, frame))
                                        self.store.update(identifier, last_event_id=effective.last_event_id[:4096])
                                    if partial := parser.finish(): self.store.append(identifier, partial)
                                    break
                    except (PermissionError, policy.RoutingUnavailable):
                        raise
                    except (httpx.HTTPError, OSError) as cause:
                        error = f'SSE connection failed ({type(cause).__name__})'
                        self.store.update(identifier, error=error)
                    if not payload.auto_reconnect or attempt >= payload.max_reconnects: break
                    delay = max(250, min(effective.retry if effective.retry is not None else payload.retry_ms, 60000))
                    self.store.update(identifier, status='reconnecting', retry_ms=delay)
                    await asyncio.sleep(delay / 1000)
        except asyncio.CancelledError:
            status = 'stopped'
        except Exception as cause:
            status, error = 'error', str(cause)[:300] if isinstance(cause, (ValueError, PermissionError, policy.RoutingUnavailable)) else f'SSE session failed ({type(cause).__name__})'
        finally:
            if error and status == 'closed': status = 'error'
            self.gate.unregister(identifier)
            self.store.close(identifier, status, error)
            self.tasks.pop(identifier, None); self.projects.pop(identifier, None)

    async def command(self, identifier, project_id, action, **payload):
        if self.projects.get(identifier) != project_id: raise KeyError(identifier)
        if action == 'stop':
            task = self.tasks[identifier]
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            return {'ok': True}
        return self.gate.command(identifier, project_id, action, **payload)

    async def shutdown(self):
        tasks = list(self.tasks.values())
        for task in tasks: task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await asyncio.to_thread(self.store.shutdown)
