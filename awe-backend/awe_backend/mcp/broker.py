"""Invoke registered routes through AWE middleware and retain large results privately."""
from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import secrets
import tempfile
import time
from urllib.parse import quote, unquote, urlencode

from jsonschema import Draft202012Validator, ValidationError

from ..auth import AuthService, SESSION_COOKIE, CSRF_COOKIE, CSRF_HEADER


class InvocationError(Exception):
    def __init__(self, status: int, message: str, request_id: str = ''):
        self.status, self.message, self.request_id = status, message, request_id
        super().__init__(message)


def render_path(capability, arguments):
    path = capability.path
    for key, value in arguments.get('path', {}).items():
        text = str(value)
        if text in {'.','..'} or any(c in text for c in '/\\\x00\r\n?#'):
            raise InvocationError(422, 'Path parameters must be single path segments')
        path = path.replace('{' + key + '}', quote(text, safe=''))
    if '{' in path: raise InvocationError(422, 'Missing path parameters')
    return path


class ResultStore:
    def __init__(self, access):
        self.access = access
        self.directory = access.path.parent / 'results'

    def _prepare(self):
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        with self.access.connection() as db:
            db.execute('CREATE TABLE IF NOT EXISTS results (id TEXT PRIMARY KEY, grant_id TEXT NOT NULL, mime TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL, expires REAL NOT NULL)')
            expired = db.execute('SELECT id FROM results WHERE expires<?', (time.time(),)).fetchall()
            for row in expired:
                (self.directory / row['id']).unlink(missing_ok=True)
            db.execute('DELETE FROM results WHERE expires<?', (time.time(),))

    def save(self, principal, source, mime):
        self._prepare()
        identifier = secrets.token_hex(24)
        source.seek(0)
        digest, size = hashlib.sha256(), 0
        path = self.directory / identifier
        try:
            with path.open('xb') as target:
                os.chmod(path, 0o600)
                while chunk := source.read(65536):
                    target.write(chunk); digest.update(chunk); size += len(chunk)
            with self.access.connection() as db:
                # Bound retained output per credential as well as each response.
                db.execute('BEGIN IMMEDIATE')
                used = db.execute('SELECT COALESCE(SUM(size),0) FROM results WHERE grant_id=?', (principal.id,)).fetchone()[0]
                if used + size > 256 * 1024 * 1024:
                    raise InvocationError(507, 'Credential output quota reached; delete retained results or wait for expiry')
                db.execute('INSERT INTO results VALUES(?,?,?,?,?,?)', (identifier,principal.id,mime,size,digest.hexdigest(),time.time()+3600))
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        return self.describe(principal, identifier)

    def cleanup(self):
        if self.directory.exists(): self._prepare()

    def describe(self, principal, identifier):
        if not isinstance(identifier,str) or len(identifier) != 48 or any(c not in '0123456789abcdef' for c in identifier):
            raise InvocationError(404, 'Output resource not found')
        self._prepare()
        with self.access.connection() as db:
            row = db.execute('SELECT * FROM results WHERE id=? AND grant_id=? AND expires>?', (identifier,principal.id,time.time())).fetchone()
        if not row: raise InvocationError(404, 'Output resource not found')
        return {**dict(row), 'resource_uri':f'awe://results/{identifier}', 'read_tool':'awe.files.read', 'encoding':'base64'}

    def read(self, principal, identifier, offset=0, length=65536):
        row = self.describe(principal,identifier)
        if type(offset) is not int or offset < 0 or type(length) is not int or not 1 <= length <= 65536:
            raise InvocationError(422, 'Use a non-negative byte offset and length from 1 through 65536')
        with (self.directory / identifier).open('rb') as source:
            source.seek(offset); chunk = source.read(length)
        return {**row,'offset':offset,'next_offset':offset+len(chunk),'eof':offset+len(chunk)>=row['size'],'content_base64':base64.b64encode(chunk).decode()}

    def delete(self, principal, identifier):
        self.describe(principal,identifier)
        with self.access.connection() as db:
            db.execute('DELETE FROM results WHERE id=? AND grant_id=?',(identifier,principal.id))
        (self.directory / identifier).unlink(missing_ok=True)
        return {'deleted':True}


class Broker:
    def __init__(self, app, settings, catalog, access):
        self.app, self.settings, self.catalog, self.access = app, settings, catalog, access
        self.results = ResultStore(access)
        self.semaphore = asyncio.Semaphore(settings.mcp_max_concurrent_calls)

    def headers(self, principal):
        headers = [(b'host', b'awe.internal'), (b'origin', b'http://awe.internal')]
        if self.settings.auth_enabled:
            token, session = AuthService(self.settings).issue_session(principal.owner)
            headers.extend([(b'cookie',f'{SESSION_COOKIE}={token}; {CSRF_COOKIE}={session.csrf}'.encode()),
                            (CSRF_HEADER.encode(),session.csrf.encode())])
        return headers

    def authorize(self, principal, capability, arguments):
        try:
            Draft202012Validator(capability.schema).validate(arguments)
        except ValidationError as error:
            # Do not include error.instance: it can contain credentials or full documents.
            location = '/'.join(str(p) for p in error.absolute_path)
            raise InvocationError(422,f'Invalid arguments at {location or "root"}: {error.validator} constraint failed') from error
        project_id = arguments.get('path',{}).get('project_id')
        allowed = principal.allows_module(capability.module,capability.permission) if capability.stateless else principal.allows(capability.module,capability.permission,project_id,capability.global_only)
        if not allowed:
            raise InvocationError(403,'Credential does not grant this module, permission, or project')
        return project_id

    async def invoke(self, principal, name, arguments):
        if not isinstance(arguments,dict): raise InvocationError(422,'Capability arguments must be an object')
        request_id, started, status = secrets.token_hex(12), time.monotonic(), 500
        capability = self.catalog.capabilities.get(name)
        if not capability: raise InvocationError(404,'Unknown capability')
        project_id = arguments.get('path',{}).get('project_id') if isinstance(arguments.get('path',{}),dict) else None
        try:
            self.authorize(principal,capability,arguments)
            if self.semaphore.locked(): raise InvocationError(429,'AWE agent call capacity reached; retry later')
            async with self.semaphore:
                configuration = self.access.configuration(self.app.state.mcp.defaults)
                async with asyncio.timeout(configuration.call_timeout_seconds):
                    result, status = await self._request(principal,capability,arguments)
                    result['request_id'] = request_id
                    return result
        except InvocationError as error:
            status = error.status; error.request_id = request_id
            raise
        except TimeoutError as error:
            status = 504
            raise InvocationError(504,'Operation timed out. Inspect job/state before retrying a mutation.',request_id) from error
        finally:
            self.access.audit(principal,name,project_id,status,int((time.monotonic()-started)*1000),request_id)

    async def _request(self, principal, capability, arguments):
        headers, body = self.headers(principal), b''
        if 'body' in arguments:
            payload = arguments['body']
            if capability.media_type in {'multipart/form-data','application/x-www-form-urlencoded'}:
                import httpx
                files, data = {}, {}
                for key,value in payload.items():
                    if isinstance(value,dict) and 'content_base64' in value:
                        try: raw = base64.b64decode(value['content_base64'],validate=True)
                        except (ValueError,binascii.Error) as error: raise InvocationError(422,'Invalid upload Base64') from error
                        filename = value['filename']
                        if any(c in filename for c in '/\\\r\n\x00') or filename in {'.','..'}:
                            raise InvocationError(422,'Upload filename must be a plain filename')
                        mime=value.get('media_type','application/octet-stream')
                        if len(mime)>255 or any(ord(char)<32 or ord(char)==127 for char in mime): raise InvocationError(422,'Invalid upload media type')
                        files[key] = (filename,raw,mime)
                    else: data[key] = json.dumps(value) if not isinstance(value,str) else value
                request = httpx.Request(capability.method,'http://awe.internal',data=data,files=files or None)
                body = request.read()
                headers.extend([(b'content-type',request.headers['content-type'].encode())])
            else:
                body = json.dumps(payload,ensure_ascii=False,allow_nan=False).encode()
                headers.append((b'content-type',b'application/json'))
        if len(body) > self.settings.mcp_max_request_bytes: raise InvocationError(413,'Agent request exceeds the configured size limit')
        headers.append((b'content-length',str(len(body)).encode()))
        path = render_path(capability,arguments)
        query = {key: ('true' if value else 'false') if isinstance(value,bool) else value for key,value in arguments.get('query',{}).items() if value is not None}
        scope = {'type':'http','asgi':{'version':'3.0','spec_version':'2.3'},'http_version':'1.1',
                 'method':capability.method,'scheme':'http','path':unquote(path),'raw_path':path.encode(),
                 'query_string':urlencode(query,doseq=True).encode(),'headers':headers,'client':('127.0.0.1',0),
                 'server':('awe.internal',80),'root_path':''}
        complete, sent, status, response_headers, size = asyncio.Event(), False, 500, {}, 0
        with tempfile.SpooledTemporaryFile(max_size=self.settings.mcp_inline_result_bytes) as output:
            async def receive():
                nonlocal sent
                if not sent:
                    sent = True
                    return {'type':'http.request','body':body,'more_body':False}
                await complete.wait()
                return {'type':'http.disconnect'}
            async def send(message):
                nonlocal status, response_headers, size
                if message['type'] == 'http.response.start':
                    status = message['status']
                    response_headers = {k.decode().lower():v.decode() for k,v in message.get('headers',[])}
                elif message['type'] == 'http.response.body':
                    chunk = message.get('body',b''); size += len(chunk)
                    if size > self.settings.mcp_max_result_bytes:
                        raise InvocationError(413,'Operation output exceeds the configured result limit; narrow the query or use a smaller export')
                    output.write(chunk)
                    if not message.get('more_body'): complete.set()
            await self.app(scope,receive,send)
            mime = response_headers.get('content-type','application/octet-stream').split(';')[0]
            if status >= 400:
                # API details may include submitted passwords or raw validation input.
                output.seek(0)
                message = f'AWE operation returned HTTP {status}'
                if status != 422 and mime == 'application/json' and size <= 4096:
                    try:
                        detail = json.load(output).get('detail')
                        if isinstance(detail,str): message += ': ' + detail[:500]
                    except (ValueError,AttributeError): pass
                raise InvocationError(status,message)
            if size > self.settings.mcp_inline_result_bytes or mime not in {'application/json','text/plain','text/markdown'}:
                result = {'status':status,'output':self.results.save(principal,output,mime)}
                if mime in {'image/png','image/jpeg'} and size <= 1024*1024:
                    output.seek(0)
                    result['image'] = {'mime_type':mime,'data':base64.b64encode(output.read()).decode()}
                return result, status
            output.seek(0); raw = output.read()
            data = json.loads(raw) if raw and mime == 'application/json' else raw.decode('utf-8',errors='replace') if raw else None
            return {'status':status,'data':data}, status
