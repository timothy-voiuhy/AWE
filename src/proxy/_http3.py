"""HTTP/3 over QUIC: native forward listener and pooled origin connections."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import logging
import re
import ssl
import time
from urllib.parse import urlsplit

from aioquic.asyncio import QuicConnectionProtocol, connect
from aioquic.h3.connection import H3_ALPN, H3Connection, MessageError
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated, ProtocolNegotiated, StreamReset, StopSendingReceived
import httpx

from proxy._http import strip_hop_by_hop
from proxy._models import ProxyResponse
from proxy._multiplex import MAX_BODY, MAX_STREAMS, error, exchange, response_headers

log = logging.getLogger(__name__)


class OriginH3Connection(H3Connection):
    """Account for HEAD/304 metadata when aioquic checks body lengths.

    aioquic's framing layer does not associate sent methods with responses.
    Content-Length on these responses describes a representation, while the
    message has no DATA payload (RFC 9110, sections 8.6 and 9.3.2).
    """
    def __init__(self, *args, **kwargs):
        self._bodyless_responses = set()
        super().__init__(*args, **kwargs)

    def send_headers(self, stream_id, headers, end_stream=False):
        if self._is_client and (b":method", b"HEAD") in headers:
            self._bodyless_responses.add(stream_id)
        return super().send_headers(stream_id, headers, end_stream=end_stream)

    def _decode_headers(self, stream_id, frame_data):
        headers = super()._decode_headers(stream_id, frame_data)
        if self._is_client and (b":status", b"304") in headers:
            self._bodyless_responses.add(stream_id)
        return headers

    def _check_content_length(self, stream):
        if stream.stream_id in self._bodyless_responses:
            if stream.content_length:
                raise MessageError("Body data on HEAD or 304 response")
            return
        return super()._check_content_length(stream)

    def _store_or_discard_stream(self, stream):
        super()._store_or_discard_stream(stream)
        if stream.stream_id not in self._stream:
            self._bodyless_responses.discard(stream.stream_id)


@dataclass
class Message:
    headers: list = field(default_factory=list)
    body: bytearray = field(default_factory=bytearray)
    future: asyncio.Future | None = None
    queue: asyncio.Queue | None = None
    queued_bytes: int = 0


class H3Protocol(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = None
        self.messages = {}
        self.tasks = {}
        self.terminated = False

    async def wait_connected(self):
        try:
            await super().wait_connected()
        except asyncio.CancelledError:
            # aioquic shields the handshake future; consume its later failure
            # when our shorter connection deadline cancels the waiter.
            if self._connected_waiter is not None:
                self._connected_waiter.add_done_callback(lambda f: f.exception() if not f.cancelled() else None)
            raise

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated):
            if event.alpn_protocol in H3_ALPN:
                self.http = OriginH3Connection(self._quic)
        if isinstance(event, ConnectionTerminated):
            self.terminated = True
            for stream_id in list(self.messages):
                self.cancel_stream(stream_id, ConnectionError("QUIC connection closed"))
            for task in list(self.tasks.values()):
                task.cancel()
            return
        if isinstance(event, (StreamReset, StopSendingReceived)):
            self.cancel_stream(event.stream_id, ConnectionError("QUIC stream reset"))
            return
        if self.http is not None:
            for http_event in self.http.handle_event(event):
                if isinstance(http_event, (HeadersReceived, DataReceived)):
                    self.http_event_received(http_event)

    def cancel_stream(self, stream_id, exc):
        message = self.messages.pop(stream_id, None)
        if message and message.future and not message.future.done():
            message.future.set_exception(exc)
        if message and message.queue:
            message.queue.put_nowait(("error", exc))
        task = self.tasks.pop(stream_id, None)
        if task:
            task.cancel()

    def reset_stream(self, stream_id, code=0x10C):
        self._quic.reset_stream(stream_id, code)
        self._quic.stop_stream(stream_id, code)
        self.transmit()

    async def send_body(self, stream_id, data):
        """Bound queued response bytes while QUIC handles wire flow control.

        aioquic's H3 API buffers send_data synchronously. Its stream sender
        removes acknowledged bytes from _buffer; keep this compatibility
        access here until aioquic exposes an async write/drain API for H3.
        """
        async with asyncio.timeout(30):
            for offset in range(0, len(data), 16384):
                while True:
                    if self.terminated:
                        raise ConnectionError("QUIC connection closed")
                    stream = self._quic._streams.get(stream_id)
                    if stream is None or len(stream.sender._buffer) < 1024 * 1024:
                        break
                    await asyncio.sleep(.01)
                self.http.send_data(stream_id, data[offset:offset + 16384], end_stream=False)
                self.transmit()
                await asyncio.sleep(0)


class H3ClientProtocol(H3Protocol):
    def http_event_received(self, event):
        message = self.messages.get(event.stream_id)
        if message is None:
            return
        if isinstance(event, HeadersReceived):
            status = next((int(v) for k, v in event.headers if k == b":status"), None)
            if status is not None and status < 200:
                return
            if status is not None:
                message.headers = event.headers
                if message.queue:
                    message.queue.put_nowait(("headers", event.headers))
        else:
            if message.queue:
                message.queued_bytes += len(event.data)
                message.queue.put_nowait(("data", event.data))
            else:
                message.body.extend(event.data)
            if len(message.body) + message.queued_bytes > MAX_BODY:
                self.cancel_stream(event.stream_id, ValueError("HTTP/3 response body too large"))
                self.reset_stream(event.stream_id)
                return
        if event.stream_ended:
            self.messages.pop(event.stream_id, None)
            if message.queue:
                message.queue.put_nowait(("end", None))
            elif not message.future.done():
                message.future.set_result(message)

    def _begin_request(self, method, url, headers, body, message):
        parsed = urlsplit(url)
        stream_id = self._quic.get_next_available_stream_id()
        if len(self.messages) >= MAX_STREAMS:
            raise ConnectionError("Too many active HTTP/3 streams")
        self.messages[stream_id] = message
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        clean = [(k.lower().encode("ascii"), v.encode("latin-1")) for k, v in strip_hop_by_hop(headers)
                 if k.lower() not in {"host", "content-length", "accept-encoding"} and not k.startswith(":")]
        clean += [(b"accept-encoding", b"identity"), (b"content-length", str(len(body)).encode())]
        self.http.send_headers(stream_id, [(b":method", method.encode("ascii")),
            (b":scheme", b"https"), (b":authority", parsed.netloc.encode("ascii")),
            (b":path", path.encode("ascii"))] + clean, end_stream=not body)
        if body:
            self.http.send_data(stream_id, body, end_stream=True)
        self.transmit()
        return stream_id

    async def stream(self, method, url, headers, body, timeout):
        message = Message(queue=asyncio.Queue())
        stream_id = self._begin_request(method, url, headers, body, message)
        try:
            while True:
                kind, data = await asyncio.wait_for(message.queue.get(), timeout)
                if kind == "end":
                    break
                if kind == "error":
                    raise data
                if kind == "data":
                    message.queued_bytes -= len(data)
                yield kind, data
        finally:
            if self.messages.pop(stream_id, None) is not None:
                self.reset_stream(stream_id)

    async def request(self, method, url, headers, body, timeout):
        message = Message(future=asyncio.get_running_loop().create_future())
        stream_id = self._begin_request(method, url, headers, body, message)
        try:
            result = await asyncio.wait_for(message.future, timeout)
            status = next(int(v) for k, v in result.headers if k == b":status")
            # httpx decodes content encodings if an origin ignores identity.
            response = httpx.Response(status, headers=[(k, v) for k, v in result.headers if not k.startswith(b":")],
                                      content=bytes(result.body))
            return ProxyResponse(status, response.reason_phrase, "HTTP/3",
                [(k, v) for k, v in response.headers.multi_items() if k not in {"content-encoding", "content-length", "alt-svc"}],
                response.content)
        finally:
            if self.messages.pop(stream_id, None) is not None:
                self.reset_stream(stream_id)


class Http3Pool:
    """Only handshake failures permit fallback; never replay a sent request.

    Each key includes project and routing scope so changing a route can close
    all of that project's UDP connections before enabling Tor.
    """
    def __init__(self, verify=False, connect_timeout=1.0, read_timeout=30.0):
        self.verify = verify
        self.connect_timeout, self.read_timeout = connect_timeout, read_timeout
        self.connections, self.failed, self.locks = {}, {}, {}
        self.alternatives = {}

    def learn_alternative(self, key, value):
        """Honor same-host HTTP/3 Alt-Svc ports without exposing them to clients."""
        if value.strip().lower() == "clear":
            self.alternatives.pop(key, None)
            return
        match = re.search(r'(?:^|,)\s*h3\s*=\s*"(:[0-9]{1,5})"\s*((?:;[^,]*)?)', value)
        if match:
            port = int(match[1][1:])
            age = re.search(r';\s*ma\s*=\s*([0-9]{1,10})', match[2])
            lifetime = min(int(age[1]) if age else 86400, 86400)
            if 1 <= port <= 65535:
                if len(self.alternatives) >= 1024:
                    self.alternatives.clear()
                self.alternatives[key] = (port, time.monotonic() + lifetime)

    async def get_protocol(self, key, url):
        alternative = self.alternatives.get(key)
        port = key[3]
        if alternative:
            if alternative[1] > time.monotonic():
                port = alternative[0]
            else:
                self.alternatives.pop(key, None)
        key = (*key, port)
        if self.failed.get(key, 0) > time.monotonic():
            return None
        lock = self.locks.setdefault(key, asyncio.Lock())
        async with lock:
            if self.failed.get(key, 0) > time.monotonic():
                return None
            entry = self.connections.get(key)
            if entry and entry[1].terminated:
                self.connections.pop(key)
                await entry[0].__aexit__(None, None, None)
                entry = None
            if entry is None:
                if len(self.connections) >= 64:
                    for old_key, (old_manager, old_protocol) in list(self.connections.items()):
                        if old_protocol.terminated:
                            self.connections.pop(old_key, None)
                            self.locks.pop(old_key, None)
                            await old_manager.__aexit__(None, None, None)
                if len(self.connections) >= 64:
                    self.locks.pop(key, None)
                    return None  # bounded pool; keep active connections intact
                configuration = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN,
                    max_data=64 * 1024 * 1024, max_stream_data=MAX_BODY)
                if not self.verify:
                    configuration.verify_mode = ssl.CERT_NONE
                elif isinstance(self.verify, ssl.SSLContext):
                    configuration.cadata = b"".join(ssl.DER_cert_to_PEM_cert(cert).encode()
                        for cert in self.verify.get_ca_certs(binary_form=True))
                parsed = urlsplit(url)
                configuration.server_name = parsed.hostname
                manager = connect(parsed.hostname, port, configuration=configuration,
                                  create_protocol=H3ClientProtocol)
                try:
                    protocol = await asyncio.wait_for(manager.__aenter__(), self.connect_timeout)
                except (TimeoutError, OSError, ConnectionError):
                    # Bound cache size as well as sockets under a large scan.
                    if len(self.failed) >= 1024:
                        self.failed.clear()
                    self.failed[key] = time.monotonic() + 60
                    self.locks.pop(key, None)
                    return None
                entry = manager, protocol
                self.connections[key] = entry
        return entry[1]

    async def request(self, key, method, url, headers, body):
        if len(body) > MAX_BODY:
            return None
        protocol = await self.get_protocol(key, url)
        # Once bytes go upstream, failures propagate without TCP retry.
        if protocol is not None:
            return await protocol.request(method, url, headers, body, self.read_timeout)
        return None

    async def close_where(self, predicate):
        for key in list(self.connections):
            if predicate(key):
                manager, protocol = self.connections.pop(key)
                for stream_id in list(protocol.messages):
                    protocol.cancel_stream(stream_id, ConnectionError("HTTP/3 pool closed"))
                await manager.__aexit__(None, None, None)
                self.locks.pop(key, None)
        for key in list(self.failed):
            if predicate(key):
                self.failed.pop(key, None)
        for key in list(self.alternatives):
            if predicate(key):
                self.alternatives.pop(key, None)


class H3ProxyProtocol(H3Protocol):
    def __init__(self, *args, owner, **kwargs):
        super().__init__(*args, **kwargs)
        self.owner = owner

    def http_event_received(self, event):
        stream_id = event.stream_id
        if stream_id in self.tasks:
            return  # trailers after an ended request are handled by aioquic
        message = self.messages.get(stream_id)
        if message is None:
            if (not isinstance(event, HeadersReceived) or len(self.messages) + len(self.tasks) >= MAX_STREAMS
                    or sum(len(k) + len(v) for k, v in event.headers) > 65536):
                self.reset_stream(stream_id, 0x107)
                return
            message = self.messages[stream_id] = Message(headers=event.headers)
        elif isinstance(event, HeadersReceived):
            pass  # trailers do not replace routing or authentication headers
        if isinstance(event, DataReceived):
            message.body.extend(event.data)
            if len(message.body) > MAX_BODY or sum(len(m.body) for m in self.messages.values()) > 64 * 1024 * 1024:
                self.messages.pop(stream_id, None)
                self.reset_stream(stream_id)
                return
        if event.stream_ended:
            self.messages.pop(stream_id, None)
            task = asyncio.create_task(self.respond(stream_id, message))
            self.tasks[stream_id] = task
            task.add_done_callback(lambda _, sid=stream_id: self.tasks.pop(sid, None))

    async def respond(self, stream_id, message):
        method = next((v.decode("ascii", "replace") for k, v in message.headers if k == b":method"), "GET")
        handler = self.owner._new_handler(None, None)
        task = asyncio.current_task()
        self.owner._tasks.add(task)
        self.owner._handlers[task] = handler
        self.owner._accepted += 1
        self.owner._active += 1
        sent = False

        async def send_head(response):
            nonlocal sent
            self.http.send_headers(stream_id, response_headers(response, method, streaming=True))
            sent = True
            self.transmit()

        async def send_chunk(data):
            await self.send_body(stream_id, data)

        try:
            if self.owner._maintenance or self.owner._settings["paused"]:
                self.owner._rejected += 1
                response = error(503, "AWE proxy paused", "HTTP/3")
            else:
                response = await exchange(handler, message.headers, bytes(message.body), "HTTP/3",
                                          send_headers=send_head, send_data=send_chunk)
            if not sent:
                self.http.send_headers(stream_id, response_headers(response, method))
                if method != "HEAD" and response.status_code not in {204, 304}:
                    await self.send_body(stream_id, response.body)
            self.http.send_data(stream_id, b"", end_stream=True)
            self.transmit()
        except asyncio.CancelledError:
            if not self.terminated:
                self.reset_stream(stream_id)
            raise
        except Exception:
            log.exception("HTTP/3 proxy request failed")
            self.reset_stream(stream_id, 0x102)
        finally:
            self.owner._tasks.discard(task)
            self.owner._handlers.pop(task, None)
            self.owner._active -= 1
