"""Real loopback TCP/TLS/UDP tests; no public endpoints or database required."""
import asyncio
import base64
from contextlib import asynccontextmanager
import gzip
import json
from pathlib import Path
import ssl
from types import SimpleNamespace

import httpx
import pytest
import pytest_asyncio
from aioquic.asyncio import QuicConnectionProtocol, connect, serve
from aioquic.h3.connection import H3Connection, H3_ALPN
from aioquic.h3.events import HeadersReceived, DataReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated, ConnectionTerminated
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import RequestReceived, DataReceived as H2Data, StreamEnded, WindowUpdated

from egress import policy
from proxy._ca import CertificateAuthority
from proxy._rules import RulesEngine
from proxy._upstream import UpstreamClient
from test_sse import MemorySSEStore


class Capture:
    def __init__(self):
        self.entries = []
        self._queue = asyncio.Queue()
        self.enabled = True
    def capture(self, *args, **kwargs):
        if self.enabled:
            self.entries.append((args, kwargs))
    def stats(self): return {}
    def shutdown(self): pass
    def flush(self): pass
    def set_scope(self, value): pass
    def set_enabled(self, value): self.enabled = value
    def configure(self, *args): pass
    def create_connection(self, *args, **kwargs): return ''


@pytest.fixture
def ca(monkeypatch, tmp_path):
    import proxy._ca as module
    monkeypatch.setattr(module, 'ROOT_CERT_FILE', str(tmp_path / 'ca.pem'))
    monkeypatch.setattr(module, 'PRIVATE_KEY_FILE', str(tmp_path / 'ca.key'))
    monkeypatch.setattr(module, 'CERTIFICATE_FILE', str(tmp_path / 'ca.crt'))
    monkeypatch.setattr(module, 'CERT_CACHE_DIR', str(tmp_path / 'hosts'))
    return CertificateAuthority()


@pytest_asyncio.fixture
async def proxy(ca, monkeypatch, tmp_path):
    import proxy.server as module
    monkeypatch.setenv('AWE_PROXY_CONTROL_HOST', '127.0.0.1')
    monkeypatch.setenv('AWE_PROXY_CONTROL_PORT', '0')
    monkeypatch.setenv('AWE_PROXY_HTTP3_HOSTNAME', 'localhost')
    monkeypatch.setattr(module, '_CONTROL_PORT_FILE', tmp_path / 'control')
    monkeypatch.setattr(module, 'CertificateAuthority', lambda: ca)
    capture = Capture()
    monkeypatch.setattr(module, 'TrafficStore', lambda: capture)
    monkeypatch.setattr(module, 'WSStore', Capture)
    monkeypatch.setattr(module, 'SSEStore', MemorySSEStore)
    server = module.ProxyServer(port=0, http3=True, proxy_username='tester', proxy_password='secret')
    # Fast fallback during tests of deliberately TCP-only origins.
    server._upstream._http3.connect_timeout = .15
    runner = asyncio.create_task(server.start())
    try:
        async with asyncio.timeout(5):
            while server._quic_server is None:
                if runner.done(): await runner
                await asyncio.sleep(.01)
        server.capture = capture
        yield server
    finally:
        await server.stop()
        runner.cancel()
        await asyncio.gather(runner, return_exceptions=True)


def origin_response(headers, body):
    path = next((v for k, v in headers if k in {b':path', b'path'}), b'/')
    if path == b'/browser':
        return 200, [(b'content-type', b'text/html')], b'<title>AWE protocol browser test</title><h1>Browser proxy works</h1>'
    if path == b'/large':
        data = b'0123456789abcdef' * 65536
    elif path == b'/compressed':
        return 200, [(b'content-encoding', b'gzip')], gzip.compress(b'decoded response' * 100)
    elif path == b'/empty':
        return 204, [], b''
    elif path == b'/not-modified':
        return 304, [], b''
    else:
        data = json.dumps({'headers': [(k.decode(), v.decode()) for k, v in headers],
                           'body': base64.b64encode(body).decode()}).encode()
    return 200, [(b'content-type', b'application/json'), (b'set-cookie', b'a=1'),
                 (b'set-cookie', b'b=2'), (b'alt-svc', b'h3=":443"')], data


class OriginH3(QuicConnectionProtocol):
    def __init__(self, *args, hits, release, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)
        self.messages, self.hits = {}, hits
        self.release, self.tasks = release, set()
    def quic_event_received(self, event):
        if isinstance(event, ConnectionTerminated):
            for task in self.tasks: task.cancel()
        for item in self.http.handle_event(event):
            if isinstance(item, HeadersReceived):
                self.messages[item.stream_id] = [item.headers, bytearray()]
            elif isinstance(item, DataReceived):
                self.messages[item.stream_id][1].extend(item.data)
            else:
                continue
            if item.stream_ended:
                headers, body = self.messages.pop(item.stream_id)
                self.hits.append(('h3', headers, bytes(body)))
                if (b':path', b'/events') in headers:
                    self.http.send_headers(item.stream_id, [(b':status', b'200'), (b'content-type', b'text/event-stream')])
                    self.http.send_data(item.stream_id, b'data: first\n\n', end_stream=False)
                    self.transmit()
                    async def finish(sid):
                        await self.release.wait()
                        self.http.send_data(sid, b'data: second\n\n', end_stream=True)
                        self.transmit()
                    task = asyncio.create_task(finish(item.stream_id))
                    self.tasks.add(task)
                    task.add_done_callback(self.tasks.discard)
                    continue
                if (b':path', b'/disconnect') in headers:
                    self.close(error_code=1)
                    return
                status, rh, rb = origin_response(headers, body)
                method = dict(headers)[b':method']
                self.http.send_headers(item.stream_id, [(b':status', str(status).encode()),
                    (b'content-length', str(123 if status == 304 else len(rb)).encode())] + rh)
                self.http.send_data(item.stream_id, b'' if method == b'HEAD' else rb, end_stream=True)
                self.transmit()


@asynccontextmanager
async def origin(ca, protocol, alt_port=None):
    hits = []
    release = asyncio.Event()
    clients = set()
    async def tcp(reader, writer):
        task = asyncio.current_task()
        clients.add(task)
        try:
            tls = writer.get_extra_info('ssl_object')
            if tls and tls.selected_alpn_protocol() == 'h2':
                h2 = H2Connection(config=H2Configuration(client_side=False))
                h2.initiate_connection()
                writer.write(h2.data_to_send())
                messages, pending = {}, {}
                while data := await reader.read(65536):
                    for event in h2.receive_data(data):
                        if isinstance(event, RequestReceived):
                            messages[event.stream_id] = [event.headers, bytearray()]
                        elif isinstance(event, H2Data):
                            h2.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                            messages[event.stream_id][1].extend(event.data)
                        elif isinstance(event, StreamEnded):
                            headers, body = messages.pop(event.stream_id)
                            hits.append(('h2', headers, bytes(body)))
                            status, rh, rb = origin_response(headers, body)
                            if alt_port:
                                rh = [(k, v) for k, v in rh if k != b'alt-svc'] + [(b'alt-svc', f'h3=":{alt_port}"; ma=60'.encode())]
                            h2.send_headers(event.stream_id, [(b':status', str(status).encode()),
                                (b'content-length', str(len(rb)).encode())] + rh)
                            pending[event.stream_id] = b'' if dict(headers)[b':method'] == b'HEAD' else rb
                    for sid, body in list(pending.items()):
                        while body and h2.local_flow_control_window(sid) > 0:
                            size = min(h2.local_flow_control_window(sid), h2.max_outbound_frame_size, len(body))
                            h2.send_data(sid, body[:size])
                            body = body[size:]
                        if not body:
                            h2.end_stream(sid)
                            pending.pop(sid)
                        else:
                            pending[sid] = body
                    writer.write(h2.data_to_send())
                    await writer.drain()
            else:
                while True:
                    raw = await reader.readuntil(b'\r\n\r\n')
                    first, *lines = raw.split(b'\r\n')
                    method, path, _ = first.split(b' ', 2)
                    headers = [(b':method', method), (b':path', path)] + [tuple(line.lower().split(b': ', 1)) for line in lines if b': ' in line]
                    body = await reader.readexactly(int(dict(headers).get(b'content-length', b'0')))
                    hits.append(('h1', headers, body))
                    status, rh, rb = origin_response(headers, body)
                    writer.write(b'HTTP/1.1 ' + str(status).encode() + b' OK\r\nContent-Length: ' + str(len(rb)).encode() + b'\r\n' +
                                 b''.join(k + b': ' + v + b'\r\n' for k, v in rh) + b'\r\n' + (b'' if method == b'HEAD' else rb))
                    await writer.drain()
        except (asyncio.IncompleteReadError, OSError):
            pass
        finally:
            clients.discard(task)
            writer.transport.abort()
    ctx = ca._build_context('localhost')
    ctx.set_alpn_protocols(['h2', 'http/1.1'] if protocol == 'h2' else ['http/1.1'])
    server = await asyncio.start_server(tcp, '::', 0, ssl=ctx)
    port = server.sockets[0].getsockname()[1]
    quic = None
    if protocol == 'h3':
        quic = await serve('::', port, configuration=ca.quic_configuration('localhost'),
                           create_protocol=lambda *args, **kwargs: OriginH3(*args, hits=hits, release=release, **kwargs))
    try:
        yield SimpleNamespace(port=port, url=f'https://localhost:{port}', hits=hits, release=release)
    finally:
        release.set()
        server.close()
        if quic: quic.close()
        remaining = list(clients)
        for task in remaining: task.cancel()
        await asyncio.gather(*remaining, return_exceptions=True)
        await server.wait_closed()


def browser_client(proxy, ca, http2):
    return httpx.AsyncClient(http2=http2, verify=ssl.create_default_context(cafile=ca.root_cert_path),
        proxy=f'http://tester:secret@127.0.0.1:{proxy._port}', trust_env=False, timeout=10)


class TestH3Client(QuicConnectionProtocol):
    __test__ = False
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)
        self.pending = {}
        self.received = asyncio.Queue()
    def quic_event_received(self, event):
        for item in self.http.handle_event(event):
            if not isinstance(item, (HeadersReceived, DataReceived)) or item.stream_id not in self.pending: continue
            future, headers, body = self.pending[item.stream_id]
            if isinstance(item, HeadersReceived): headers.extend(item.headers)
            else:
                body.extend(item.data)
                self.received.put_nowait(item.data)
            if item.stream_ended and not future.done():
                future.set_result((int(dict(headers)[b':status']), headers, bytes(body)))
    async def request(self, url, method='GET', body=b'', extra=(), auth=True):
        from urllib.parse import urlsplit
        parsed = urlsplit(url)
        sid = self._quic.get_next_available_stream_id()
        future = asyncio.get_running_loop().create_future()
        self.pending[sid] = (future, [], bytearray())
        headers = [(b':method', method.encode()), (b':scheme', parsed.scheme.encode()),
                   (b':authority', parsed.netloc.encode()), (b':path', (parsed.path or '/').encode())]
        if auth: headers.append((b'proxy-authorization', b'Basic ' + base64.b64encode(b'tester:secret')))
        headers.extend(extra)
        self.http.send_headers(sid, headers, end_stream=not body)
        if body: self.http.send_data(sid, body, end_stream=True)
        self.transmit()
        try:
            return await asyncio.wait_for(future, 10)
        finally:
            self.pending.pop(sid, None)


@asynccontextmanager
async def native_client(proxy, ca):
    config = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name='localhost')
    config.load_verify_locations(cafile=ca.root_cert_path)
    async with connect('127.0.0.1', proxy._port, configuration=config, create_protocol=TestH3Client) as client:
        yield client


@pytest.mark.parametrize('downstream', ['h1', 'h2', 'h3'])
@pytest.mark.parametrize('upstream', ['h1', 'h2', 'h3'])
async def test_protocol_matrix(proxy, ca, downstream, upstream):
    async with origin(ca, upstream) as target:
        body = b'\x00\xffbinary payload' * 200
        if downstream == 'h3':
            async with native_client(proxy, ca) as client:
                status, headers, data = await client.request(target.url + '/echo', 'POST', body,
                    extra=[(b'x-awe-tool', b'probe')])
                assert status == 200
                assert [v for k, v in headers if k == b'set-cookie'] == [b'a=1', b'b=2']
        else:
            async with browser_client(proxy, ca, downstream == 'h2') as client:
                response = await client.post(target.url + '/echo', content=body)
                assert response.status_code == 200
                assert response.http_version == ('HTTP/2' if downstream == 'h2' else 'HTTP/1.1')
                assert response.headers.get_list('set-cookie') == ['a=1', 'b=2']
                data = response.content
        payload = json.loads(data)
        assert base64.b64decode(payload['body']) == body
        assert len(target.hits) == 1 and target.hits[0][0] == upstream
        assert all(k.lower() not in {'proxy-authorization', 'x-awe-project-id', 'x-awe-routing-scope'} for k, v in payload['headers'])
        captured = proxy.capture.entries[-1][0]
        assert captured[5].http_version == {'h1': 'HTTP/1.1', 'h2': 'HTTP/2', 'h3': 'HTTP/3'}[upstream]
        assert captured[4] == body


@pytest.mark.parametrize('downstream', ['h2', 'h3'])
async def test_large_concurrent_responses_and_decoding(proxy, ca, downstream):
    async with origin(ca, 'h3') as target:
        if downstream == 'h3':
            async with native_client(proxy, ca) as client:
                results = await asyncio.gather(*(client.request(target.url + path) for path in ['/large', '/echo', '/compressed', '/large']))
                bodies = [r[2] for r in results]
        else:
            async with browser_client(proxy, ca, True) as client:
                results = await asyncio.gather(*(client.get(target.url + path) for path in ['/large', '/echo', '/compressed', '/large']))
                assert all(r.http_version == 'HTTP/2' for r in results)
                bodies = [r.content for r in results]
        assert bodies[0] == bodies[3] == b'0123456789abcdef' * 65536
        assert bodies[2] == b'decoded response' * 100
        assert len(target.hits) == 4


async def test_native_auth_intercept_rewrite_capture_pause(proxy, ca):
    async with origin(ca, 'h3') as target, native_client(proxy, ca) as client:
        assert (await client.request(target.url, auth=False))[0] == 407
        assert not target.hits
        proxy._rules.set_rules([{'id':'1', 'enabled':True, 'match_in':'request_body', 'pattern':'before', 'replacement':'after'},
                               {'id':'2', 'enabled':True, 'match_in':'response_body', 'pattern':'YWZ0ZXI=', 'replacement':'ZWRpdGVk'}])
        proxy._intercept.set_enabled(True)
        task = asyncio.create_task(client.request(target.url, 'POST', b'before'))
        async with asyncio.timeout(2):
            while not proxy._intercept.list_pending(): await asyncio.sleep(.01)
        pending = proxy._intercept.list_pending()[0]
        assert base64.b64decode(pending['body_b64']) == b'after'
        assert not target.hits
        proxy._intercept.resolve(pending['id'], {'action':'drop'})
        assert (await task)[0] == 403
        proxy._intercept.set_enabled(False)
        status, _, data = await client.request(target.url, 'POST', b'before')
        assert status == 200
        assert target.hits[-1][2] == b'after'
        assert base64.b64decode(json.loads(data)['body']) == b'edited'
        await proxy.update_settings({'paused': True})
        assert (await client.request(target.url))[0] == 503
        await proxy.update_settings({'paused': False})
        assert (await client.request(target.url))[0] == 200


async def test_no_replay_after_quic_request_failure(proxy, ca):
    async with origin(ca, 'h3') as target:
        async with browser_client(proxy, ca, True) as client:
            response = await client.post(target.url + '/disconnect', content=b'charge once')
        assert response.status_code == 502
        assert len(target.hits) == 1 and target.hits[0][0] == 'h3'


async def test_tor_and_upstream_proxy_never_open_quic(monkeypatch, tmp_path):
    directory = tmp_path / 'abcdefghijklmnop'
    directory.mkdir()
    (directory / policy.FILE).write_text(json.dumps({'mode':'tor', 'proxy_url':'socks5://127.0.0.1:1', 'gateway_state':'ready'}))
    client = UpstreamClient(http3=True, connect_timeout=.1)
    async def forbidden(*args): pytest.fail('UDP was opened for routed traffic')
    monkeypatch.setattr(client._http3, 'request', forbidden)
    try:
        with policy.project(directory):
            response = await client.request('GET', 'https://localhost:9/', [], b'')
            assert response.status_code == 502
        client._upstream_proxy = 'http://127.0.0.1:1'
        response = await client.request('GET', 'https://localhost:9/', [], b'')
        assert response.status_code == 502
    finally:
        await client.aclose()


@pytest.mark.parametrize('downstream', ['h1', 'h2', 'h3'])
@pytest.mark.parametrize('accept', [True, False])
async def test_sse_delivers_before_origin_finishes(proxy, ca, downstream, accept):
    async with origin(ca, 'h3') as target:
        if downstream == 'h3':
            async with native_client(proxy, ca) as client:
                task = asyncio.create_task(client.request(target.url + '/events', extra=[(b'accept', b'text/event-stream')] if accept else []))
                try:
                    first = await asyncio.wait_for(client.received.get(), 2)
                    assert first == b'data: first\n\n'
                    assert not task.done()
                    target.release.set()
                    assert (await task)[2] == b'data: first\n\ndata: second\n\n'
                finally:
                    target.release.set()
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
        else:
            async with browser_client(proxy, ca, downstream == 'h2') as client:
                async with client.stream('GET', target.url + '/events', headers={'accept': 'text/event-stream'} if accept else {}) as response:
                    chunks = response.aiter_bytes()
                    first = await asyncio.wait_for(anext(chunks), 2)
                    assert first == b'data: first\n\n'
                    target.release.set()
                    assert b''.join([chunk async for chunk in chunks]) == b'data: second\n\n'
        async with asyncio.timeout(2):
            while not proxy.capture.entries: await asyncio.sleep(.01)
        assert proxy.capture.entries[-1][0][5].body == b'[SSE stream]'
        assert proxy.capture.entries[-1][0][5].http_version == 'HTTP/3'
        assert [event['data'] for event in proxy._sse_store.events if event['kind']=='event'] == ['first', 'second']


@pytest.mark.parametrize('downstream', ['h1', 'h2', 'h3'])
async def test_head_and_no_content(proxy, ca, downstream):
    async with origin(ca, 'h3') as target:
        if downstream == 'h3':
            async with native_client(proxy, ca) as client:
                assert (await client.request(target.url, method='HEAD'))[2] == b''
                status, headers, body = await client.request(target.url + '/empty')
                assert status == 204 and body == b''
                status, _, body = await client.request(target.url + '/not-modified')
                assert status == 304 and body == b''
        else:
            async with browser_client(proxy, ca, downstream == 'h2') as client:
                response = await client.head(target.url)
                assert response.status_code == 200 and response.content == b''
                response = await client.get(target.url + '/empty')
                assert response.status_code == 204 and response.content == b''
                response = await client.get(target.url + '/not-modified')
                assert response.status_code == 304 and response.content == b''


async def test_project_attribution_and_route_disconnect(proxy, ca, monkeypatch, tmp_path):
    monkeypatch.setenv('AWE_WORKSPACE_DIR', str(tmp_path))
    identifier = 'abcdefghijklmnop'
    directory = tmp_path / identifier
    directory.mkdir()
    (directory / '.awe-project.json').write_text('{}')
    markers = [(b'x-awe-project-id', identifier.encode()), (b'x-awe-routing-scope', b'browser:tab1')]
    async with origin(ca, 'h3') as target, native_client(proxy, ca) as client:
        status, _, data = await client.request(target.url, extra=markers)
        assert status == 200
        assert proxy.capture.entries[-1][1]['project_id'] == identifier
        assert any(key[0] == directory and key[1] == 'browser:tab1' for key in proxy._upstream._http3.connections)
        proxy._intercept.set_enabled(True)
        task = asyncio.create_task(client.request(target.url, extra=markers))
        try:
            async with asyncio.timeout(2):
                while not proxy._intercept.list_pending(): await asyncio.sleep(.01)
            assert await proxy.disconnect_project(identifier, 'browser:tab1') == 1
            assert not proxy._intercept.list_pending()
            assert not proxy._upstream._http3.connections
            (directory / policy.FILE).write_text(json.dumps({'mode': 'tor', 'gateway_state': 'blocked'}))
            proxy._intercept.set_enabled(False)
            assert (await client.request(target.url, extra=markers))[0] == 503
            assert len(target.hits) == 1
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


@pytest.mark.parametrize('upstream', ['h2', 'h3'])
async def test_real_chromium_managed_browser_proxy(proxy, ca, monkeypatch, tmp_path, upstream):
    import hashlib
    import shutil
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from awe_backend.browser_proxy import BrowserProxy
    import proxy._http2 as h2_adapter
    chromium = shutil.which('chromium') or shutil.which('chromium-browser')
    if not chromium:
        pytest.skip('Chromium is not installed')
    monkeypatch.setenv('AWE_WORKSPACE_DIR', str(tmp_path))
    identifier = 'abcdefghijklmnop'
    directory = tmp_path / identifier
    directory.mkdir()
    (directory / '.awe-project.json').write_text('{}')
    negotiated = []
    original = h2_adapter.serve_h2
    async def observe(*args):
        negotiated.append('h2')
        return await original(*args)
    monkeypatch.setattr(h2_adapter, 'serve_h2', observe)
    connector = BrowserProxy(identifier, '127.0.0.1', proxy._port, 'tester', 'secret', 'browser:smoke')
    port = await connector.start()
    cert = x509.load_pem_x509_certificate(ca._host_cert('localhost')[0])
    spki = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    fingerprint = base64.b64encode(hashlib.sha256(spki).digest()).decode()
    process = None
    try:
        async with origin(ca, upstream) as target:
            process = await asyncio.create_subprocess_exec(chromium,
                '--headless=new', '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage',
                '--no-first-run', '--no-default-browser-check', '--disable-background-networking',
                '--disable-component-update', '--disable-sync', '--disable-quic',
                f'--user-data-dir={tmp_path / "chromium"}', f'--proxy-server=http://127.0.0.1:{port}',
                '--proxy-bypass-list=<-loopback>', f'--ignore-certificate-errors-spki-list={fingerprint}',
                '--dump-dom', target.url + '/browser', stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            stdout, stderr = await asyncio.wait_for(process.communicate(), 25)
            assert process.returncode == 0, stderr.decode(errors='replace')[-2000:]
            assert b'AWE protocol browser test' in stdout
            assert negotiated, 'Chromium did not negotiate HTTP/2 with AWE'
            assert any(hit[0] == upstream and (b':path', b'/browser') in hit[1] for hit in target.hits)
            assert any(entry[1]['project_id'] == identifier for entry in proxy.capture.entries)
    finally:
        if process and process.returncode is None:
            process.kill()
            await process.wait()
        await connector.close()


async def test_alt_svc_upgrade_to_separate_quic_port(proxy, ca):
    async with origin(ca, 'h3') as quic_target, origin(ca, 'h2', alt_port=quic_target.port) as tcp_target:
        async with browser_client(proxy, ca, True) as client:
            first = await client.get(tcp_target.url + '/echo')
            assert first.status_code == 200 and 'alt-svc' not in first.headers
            assert proxy.capture.entries[-1][0][5].http_version == 'HTTP/2'
            second = await client.post(tcp_target.url + '/echo', content=b'alt port')
            assert second.status_code == 200
            assert proxy.capture.entries[-1][0][5].http_version == 'HTTP/3'
            assert len(tcp_target.hits) == len(quic_target.hits) == 1
            assert (b':authority', f'localhost:{tcp_target.port}'.encode()) in quic_target.hits[0][1]


async def test_http3_disabled_keeps_http2_working(proxy, ca):
    await proxy._upstream.aclose()
    proxy._upstream = UpstreamClient(http3=False)
    async with origin(ca, 'h2') as target, browser_client(proxy, ca, True) as client:
        response = await client.get(target.url)
        assert response.status_code == 200 and response.http_version == 'HTTP/2'
        assert proxy.capture.entries[-1][0][5].http_version == 'HTTP/2'
        assert proxy._upstream._http3 is None


async def test_http2_intercept_forward_edit_capture(proxy, ca):
    proxy._intercept.set_enabled(True)
    async with origin(ca, 'h2') as target, browser_client(proxy, ca, True) as client:
        task = asyncio.create_task(client.post(target.url, content=b'original'))
        try:
            async with asyncio.timeout(2):
                while not proxy._intercept.list_pending(): await asyncio.sleep(.01)
            request = proxy._intercept.list_pending()[0]
            proxy._intercept.resolve(request['id'], {'action':'forward', 'body_b64':base64.b64encode(b'edited').decode()})
            response = await task
            assert response.status_code == 200 and response.http_version == 'HTTP/2'
            assert base64.b64decode(response.json()['body']) == b'edited'
            assert target.hits[0][2] == b'edited'
            assert proxy.capture.entries[-1][0][4] == b'edited'
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


async def test_websocket_tcp_upgrade_still_works_with_http2_and_http3_enabled(proxy, ca):
    import websockets
    async def echo(socket):
        async for message in socket:
            await socket.send(message)
    ctx = ca._build_context('localhost')
    async with websockets.serve(echo, '::', 0, ssl=ctx) as server:
        port = server.sockets[0].getsockname()[1]
        trust = ssl.create_default_context(cafile=ca.root_cert_path)
        async with websockets.connect(f'wss://localhost:{port}/socket', ssl=trust,
            proxy=f'http://tester:secret@127.0.0.1:{proxy._port}', close_timeout=1) as socket:
            await socket.send('websocket regression')
            assert await asyncio.wait_for(socket.recv(), 2) == 'websocket regression'
            await socket.send(b'\x00\xffbinary')
            assert await asyncio.wait_for(socket.recv(), 2) == b'\x00\xffbinary'


@pytest.mark.parametrize('downstream', ['h1', 'h2', 'h3'])
async def test_project_scope_interception_filters_all_http_versions(proxy, ca, tmp_path, downstream):
    directory = tmp_path / 'intercept-scope'
    directory.mkdir()
    (directory / '.awe-project.json').write_text(json.dumps({'id': 'scoped-project', 'target': 'localhost'}))
    async with origin(ca, 'h3') as target:
        (directory / '.awe-scope.json').write_text(json.dumps({'entries': [
            {'value': target.url + '/allowed', 'entry_type': 'url', 'in_scope': True},
        ]}))
        proxy._intercept.set_enabled(True, in_scope_only=True, project_id='scoped-project', project_directory=str(directory))
        context = native_client(proxy, ca) if downstream == 'h3' else browser_client(proxy, ca, downstream == 'h2')
        async with context as client:
            async def request(path):
                if downstream == 'h3': return (await client.request(target.url + path))[0]
                response = await client.get(target.url + path)
                assert response.http_version == ('HTTP/2' if downstream == 'h2' else 'HTTP/1.1')
                return response.status_code
            assert await asyncio.wait_for(request('/outside'), 3) == 200
            assert proxy._intercept.list_pending() == []
            waiting = asyncio.create_task(request('/allowed/private'))
            try:
                async with asyncio.timeout(3):
                    while not proxy._intercept.list_pending(): await asyncio.sleep(.01)
                pending = proxy._intercept.list_pending()
                assert len(pending) == 1 and pending[0]['url'] == target.url + '/allowed/private'
                assert len(target.hits) == 1
                proxy._intercept.resolve(pending[0]['id'], {'action': 'drop'})
                assert await waiting == 403
                assert len(target.hits) == 1
            finally:
                waiting.cancel(); await asyncio.gather(waiting, return_exceptions=True)
                proxy._intercept.set_enabled(False)
