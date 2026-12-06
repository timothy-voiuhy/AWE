"""A private browser-session connection to AWE's interception proxy.

The first HTTP request (including CONNECT) identifies the project. The AWE
proxy retains that identity for the connection, so opaque TLS/WebSocket bytes
and HTTP keep-alive can be relayed without a browser extension or TLS bypass.
"""
from __future__ import annotations

import asyncio
import base64
from contextlib import suppress


class BrowserProxy:
    def __init__(self, project_id: str, host: str, port: int, username: str, password: str, routing_scope: str = ''):
        from egress.policy import validate_scope
        self.routing_scope = validate_scope(routing_scope, internal=True)
        if any(c in project_id for c in "\r\n"):
            raise ValueError("Invalid browser project identifier")
        self.project_id = project_id
        self.host, self.port = host, port
        self.authorization = (
            "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()
            if username else ""
        )
        self.server: asyncio.Server | None = None
        self.tasks: set[asyncio.Task] = set()
        self.closing = False
        self.writers: set[asyncio.StreamWriter] = set()

    async def start(self) -> int:
        self.server = await asyncio.start_server(self._accept, "127.0.0.1", 0, limit=65536)
        return int(self.server.sockets[0].getsockname()[1])

    def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self.closing:
            writer.close()
            return
        self.writers.add(writer)
        task = asyncio.create_task(self._relay(reader, writer))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
        task.add_done_callback(lambda _: self.writers.discard(writer))

    async def _relay(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        upstream = None
        forwarding = False
        try:
            header = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
            lines = header.decode("latin-1").split("\r\n")
            first = lines[0].split(" ")
            if len(first) != 3 or first[2] not in {"HTTP/1.0", "HTTP/1.1"}:
                raise ValueError("Invalid browser proxy request")
            clean = [lines[0]]
            for line in lines[1:-2]:
                name, separator, _ = line.partition(":")
                if not separator or line[:1].isspace():
                    raise ValueError("Invalid browser proxy header")
                if name.lower() not in {"x-awe-project-id", "proxy-authorization", "x-awe-routing-scope"}:
                    clean.append(line)
            clean.append(f"X-AWE-Project-ID: {self.project_id}")
            if self.routing_scope:
                clean.append(f'X-AWE-Routing-Scope: {self.routing_scope}')
            if self.authorization:
                clean.append(f"Proxy-Authorization: {self.authorization}")
            initial = b""
            connect = first[0] == "CONNECT"
            if connect:
                # Chromium also CONNECT-tunnels unencrypted ws:// traffic.
                # Acknowledge locally, inspect only its first byte, and tell
                # AWE whether this tunnel carries TLS or ordinary HTTP.
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                forwarding = True
                initial = await asyncio.wait_for(reader.readexactly(1), 10)
                if b"A" <= initial <= b"Z":
                    clean.append("X-AWE-Tunnel-Protocol: http")
            upstream_reader, upstream = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port), 10
            )
            upstream.write(("\r\n".join(clean) + "\r\n\r\n").encode("latin-1"))
            await upstream.drain()
            forwarding = True
            if connect:
                response = await asyncio.wait_for(upstream_reader.readuntil(b"\r\n\r\n"), 10)
                if response.split(b" ", 2)[1] != b"200":
                    raise OSError("AWE proxy refused the browser tunnel")
                upstream.write(initial)
                await upstream.drain()

            async def pipe(source, destination):
                while data := await source.read(65536):
                    destination.write(data)
                    await destination.drain()

            tasks = [asyncio.create_task(pipe(reader, upstream)),
                     asyncio.create_task(pipe(upstream_reader, writer))]
            try:
                done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                for task in done:
                    task.result()
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
        except (OSError, ValueError, asyncio.IncompleteReadError,
                asyncio.LimitOverrunError, TimeoutError):
            if not forwarding and not writer.is_closing():
                with suppress(OSError):
                    writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    await writer.drain()
        finally:
            for connection in (upstream, writer):
                if connection:
                    connection.close()
                    with suppress(OSError, TimeoutError):
                        await asyncio.wait_for(connection.wait_closed(), 1)

    async def close(self) -> None:
        self.closing = True
        if self.server:
            self.server.close()
        for writer in self.writers:
            writer.close()
        tasks = list(self.tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        if self.server:
            await self.server.wait_closed()
