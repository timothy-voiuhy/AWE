"""HTTP/2 TLS tunnel adapter, including multiplexing and flow control."""
from __future__ import annotations

import asyncio
import logging

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import (RequestReceived, DataReceived, StreamEnded, StreamReset,
                       WindowUpdated, ConnectionTerminated)
from h2.exceptions import H2Error, StreamClosedError

from proxy._multiplex import MAX_BODY, MAX_STREAMS, exchange, response_headers

log = logging.getLogger(__name__)


async def serve_h2(reader, writer, handler, host, port, project_id):
    conn = H2Connection(config=H2Configuration(client_side=False))
    streams, tasks = {}, {}
    changed = asyncio.Event()
    conn.initiate_connection()
    writer.write(conn.data_to_send())
    await writer.drain()

    async def respond(stream_id, headers, body):
        method = next((v.decode("ascii") for k, v in headers if k == b":method"), "GET")
        sent = False

        async def send_head(response):
            nonlocal sent
            conn.send_headers(stream_id, response_headers(response, method, streaming=True))
            sent = True
            writer.write(conn.data_to_send())
            await writer.drain()

        async def send_chunk(data):
            offset = 0
            while offset < len(data):
                changed.clear()
                size = min(conn.local_flow_control_window(stream_id), conn.max_outbound_frame_size, len(data) - offset)
                if size <= 0:
                    writer.write(conn.data_to_send())
                    await writer.drain()
                    await changed.wait()
                    continue
                conn.send_data(stream_id, data[offset:offset + size])
                offset += size
                writer.write(conn.data_to_send())
                await writer.drain()
        try:
            response = await exchange(handler, headers, bytes(body), "HTTP/2",
                                      connection_project=project_id, tunnel=(host, port),
                                      send_headers=send_head, send_data=send_chunk)
            if not sent:
                conn.send_headers(stream_id, response_headers(response, method))
                data = b"" if method == "HEAD" or response.status_code in {204, 304} else response.body
                await send_chunk(data)
            conn.end_stream(stream_id)
            writer.write(conn.data_to_send())
            await writer.drain()
        except (StreamClosedError, OSError):
            pass
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("HTTP/2 proxy stream failed")
            try:
                conn.reset_stream(stream_id, error_code=2)
                writer.write(conn.data_to_send())
                await writer.drain()
            except (H2Error, OSError):
                pass

    try:
        while data := await reader.read(65536):
            for event in conn.receive_data(data):
                if isinstance(event, RequestReceived):
                    if len(streams) + len(tasks) >= MAX_STREAMS:
                        conn.reset_stream(event.stream_id, error_code=7)
                    else:
                        streams[event.stream_id] = [event.headers, bytearray()]
                elif isinstance(event, DataReceived):
                    conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                    if event.stream_id in streams:
                        body = streams[event.stream_id][1]
                        body.extend(event.data)
                        if len(body) > MAX_BODY or sum(len(m[1]) for m in streams.values()) > 64 * 1024 * 1024:
                            streams.pop(event.stream_id, None)
                            conn.reset_stream(event.stream_id, error_code=11)
                elif isinstance(event, StreamEnded):
                    message = streams.pop(event.stream_id, None)
                    if message:
                        task = asyncio.create_task(respond(event.stream_id, *message))
                        tasks[event.stream_id] = task
                        task.add_done_callback(lambda _, sid=event.stream_id: tasks.pop(sid, None))
                elif isinstance(event, StreamReset):
                    streams.pop(event.stream_id, None)
                    task = tasks.pop(event.stream_id, None)
                    if task:
                        task.cancel()
                elif isinstance(event, WindowUpdated):
                    changed.set()
                elif isinstance(event, ConnectionTerminated):
                    return
            writer.write(conn.data_to_send())
            await writer.drain()
    except (H2Error, OSError):
        pass
    finally:
        remaining = list(tasks.values())
        for task in remaining:
            task.cancel()
        await asyncio.gather(*remaining, return_exceptions=True)
        writer.close()
