import asyncio
import queue
from unittest.mock import AsyncMock

import pytest

from awe_backend.schemas import WebSocketConnection
from proxy._handler import ConnectionHandler, _build_url
from proxy._ws_store import WSStore


@pytest.mark.parametrize('scheme,host,port,expected', [
    ('ws', 'example.test', 80, 'ws://example.test/socket?room=one'),
    ('wss', 'example.test', 443, 'wss://example.test/socket?room=one'),
    ('ws', 'example.test', 8080, 'ws://example.test:8080/socket?room=one'),
    ('wss', '::1', 9443, 'wss://[::1]:9443/socket?room=one'),
])
def test_capture_url_keeps_transport_port_and_query(scheme, host, port, expected):
    assert _build_url(scheme, host, port, '/socket?room=one') == expected


def test_store_queue_and_api_schema_keep_the_full_url():
    store = WSStore.__new__(WSStore)
    import threading
    import re
    store._enabled, store._patterns, store._hosts = True, [re.compile(".")], {}
    store._lock = threading.Lock()
    store._queue = queue.Queue()
    url = 'wss://example.test:9443/socket?room=one'
    identifier = store.create_connection('example.test', '/socket?room=one', url=url)
    row = store._queue.get_nowait()
    connection = WebSocketConnection(id=identifier, **{key: row[key] for key in ['host', 'path', 'url', 'opened_at']})
    assert connection.url == url
    assert WebSocketConnection(id='legacy', host='example.test', path='/', opened_at='').url == ''


@pytest.mark.asyncio
@pytest.mark.parametrize('secure,port,expected', [(False, 8080, 'ws://example.test:8080/socket?room=one'), (True, 9443, 'wss://example.test:9443/socket?room=one')])
async def test_successful_handshake_passes_the_original_url_to_capture(monkeypatch, secure, port, expected):
    class Writer:
        def write(self, data): pass
        async def drain(self): pass
        def close(self): pass

    class Store:
        def create_connection(self, host, path, **metadata): self.url = metadata['url']; return 'connection'
        def close_connection(self, identifier): pass

    reader = asyncio.StreamReader()
    reader.feed_data(b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n')
    reader.feed_eof()
    monkeypatch.setattr('proxy._handler.asyncio.open_connection', AsyncMock(return_value=(reader, Writer())))
    monkeypatch.setattr('proxy._handler._ws_frame_relay', AsyncMock())
    store = Store()
    handler = ConnectionHandler(None, Writer(), None, None, None, ws_store=store)
    await handler._handle_websocket(None, Writer(), 'example.test', port, '/socket?room=one', [('Host', f'example.test:{port}')], b'', secure=secure)
    assert store.url == expected
