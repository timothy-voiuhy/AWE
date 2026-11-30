import asyncio
import base64
import pytest
from awe_backend.browser_proxy import BrowserProxy

@pytest.mark.asyncio
@pytest.mark.parametrize('payload',[b'\x00\x01\x02\x03',b'GET '])
async def test_connector_marks_connect_and_relays_opaque_stream_without_leaking_client_identity(payload):
    captured = []
    async def upstream(reader, writer):
        captured.append(await reader.readuntil(b'\r\n\r\n'))
        writer.write(b'HTTP/1.1 200 Connection Established\r\n\r\n'); await writer.drain()
        value=await reader.readexactly(4)
        writer.write(value); await writer.drain(); writer.close(); await writer.wait_closed()
    server=await asyncio.start_server(upstream,'127.0.0.1',0)
    connector=BrowserProxy('project-a','127.0.0.1',server.sockets[0].getsockname()[1],'user','secret')
    port=await connector.start()
    reader,writer=await asyncio.open_connection('127.0.0.1',port)
    try:
        writer.write(b'CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\nX-AWE-Project-ID: forged\r\nProxy-Authorization: Basic bad\r\n\r\n'); await writer.drain()
        assert b'200' in await reader.readuntil(b'\r\n\r\n')
        writer.write(payload); await writer.drain()
        assert await reader.readexactly(4)==payload
        assert (b"X-AWE-Tunnel-Protocol: http" in captured[0]) == payload.startswith(b"G")
        assert b'forged' not in captured[0] and b'Basic bad' not in captured[0]
        assert b'X-AWE-Project-ID: project-a' in captured[0]
        assert base64.b64encode(b'user:secret') in captured[0]
    finally:
        writer.close(); await writer.wait_closed(); await connector.close(); server.close(); await server.wait_closed()

@pytest.mark.asyncio
async def test_connector_shutdown_closes_idle_clients():
    connector=BrowserProxy('project','127.0.0.1',1,'','')
    port=await connector.start()
    reader,writer=await asyncio.open_connection('127.0.0.1',port)
    await asyncio.sleep(0)
    await connector.close()
    assert await asyncio.wait_for(reader.read(),2)==b''
    writer.close(); await writer.wait_closed()

def test_invalid_marker_rejected():
    with pytest.raises(ValueError): BrowserProxy('project\r\nInjected: x','localhost',1,'','')

@pytest.mark.asyncio
async def test_http_keep_alive_retains_project_and_strips_internal_headers():
    from proxy._handler import ConnectionHandler
    from proxy._models import ProxyResponse
    class Upstream:
        async def request(self, method, url, headers, body):
            assert all(k.lower() not in {'x-awe-project-id','proxy-authorization'} for k,_ in headers)
            return ProxyResponse(200,'OK','HTTP/1.1',[],b'ok')
    class Traffic:
        def __init__(self): self.ids=[]
        def capture(self,*args,**kwargs): self.ids.append(kwargs['project_id'])
    class Writer:
        def write(self,data): pass
        async def drain(self): pass
    reader=asyncio.StreamReader()
    reader.feed_data(b'GET http://example.com/second HTTP/1.1\r\nHost: example.com\r\nX-AWE-Project-ID: forged\r\nConnection: close\r\n\r\n')
    reader.feed_eof()
    traffic=Traffic()
    handler=ConnectionHandler(reader,Writer(),None,Upstream(),traffic)
    await handler._handle_plain_http('GET','http://example.com/first','HTTP/1.1',[
        ('Host','example.com'),('X-AWE-Project-ID','project-a'),('Connection','keep-alive')],b'')
    assert traffic.ids==['project-a','project-a']
