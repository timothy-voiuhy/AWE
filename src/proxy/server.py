"""
ProxyServer — async accept loop and lifecycle management.

Entry point
-----------
    python -m proxy.server -p 8080

On startup writes the control port to:

    <RUNDIR>/tmp/proxy_control.txt

The GUI reads that file to instantiate a ControlClient.

Design
------
asyncio.start_server() hands each accepted connection to
_handle_connection() as a coroutine.  No threads.  The event loop
multiplexes all connections, upstream requests (via httpx.AsyncClient),
and the control server concurrently on a single OS thread.

Each keep-alive HTTPS connection is a single coroutine that loops
read→forward→respond without blocking any other connection.  The old
ThreadPoolExecutor had a hard ceiling of 128 concurrent connections;
the async approach handles thousands with a tiny memory footprint.
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
import time
from pathlib import Path

_SRC = Path(__file__).resolve().parent.parent
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from config.config import RUNDIR
from proxy._ca import CertificateAuthority
from proxy._control import ControlServer
from proxy._handler import ConnectionHandler
from proxy._intercept import InterceptGate
from proxy._rules import RulesEngine
from proxy._monitor import RuntimeLog, validate_settings
from proxy._traffic import TrafficStore
from proxy._upstream import UpstreamClient
from proxy._ws_store import WSStore
from proxy._sse import SSEStore, SSEGate

log = logging.getLogger(__name__)

_CONTROL_PORT_FILE = Path(os.environ.get("AWE_RUNTIME_DIR", str(Path(RUNDIR) / "tmp"))) / "proxy_control.txt"
_STREAM_LIMIT      = 256 * 1024   # per-connection read buffer — generous for HTTP headers


class ProxyServer:
    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8080,
        upstream_proxy: str | None = None,
        proxy_username: str = "",
        proxy_password: str = "",
        http3: bool | None = None,
    ) -> None:
        self._host     = host
        self._port     = port
        self._ca        = CertificateAuthority()
        self._http3 = os.environ.get("AWE_PROXY_HTTP3", "true").lower() not in {"0", "false", "no"} if http3 is None else http3
        self._upstream  = UpstreamClient(upstream_proxy=upstream_proxy, http3=self._http3)
        if bool(proxy_username) != bool(proxy_password):
            raise ValueError("AWE_PROXY_USERNAME and AWE_PROXY_PASSWORD must be configured together")
        self._proxy_username = proxy_username
        self._proxy_password = proxy_password
        self._traffic   = TrafficStore()
        self._ws_store  = WSStore()
        self._sse_store = SSEStore()
        self._sse_gate = SSEGate(self._sse_store)
        self._upstream._sse_store, self._upstream._sse_gate = self._sse_store, self._sse_gate
        self._rules     = RulesEngine()
        self._intercept = InterceptGate()
        self._server: asyncio.Server | None     = None
        self._quic_server = None
        self._cleaned = False
        self._ready = False
        self._control: ControlServer | None     = None
        self._settings = {"paused": False, "capture_enabled": True, "capture_patterns": ["."],
                          "intercept_enabled": False, "intercept_patterns": [], "log_level": "INFO", "intercept_in_scope_only": False, "intercept_project_id": "", "intercept_project_directory": ""}
        self._started_at = time.time()
        self._accepted = 0
        self._rejected = 0
        self._logs = RuntimeLog()
        self._logger = logging.getLogger("proxy")
        self._old_log_level = self._logger.level
        if self._logger.getEffectiveLevel() <= logging.DEBUG:
            self._settings["log_level"] = "DEBUG"
        self._logger.setLevel(getattr(logging, self._settings["log_level"]))
        self._logger.addHandler(self._logs)
        self._active   = 0
        self._maintenance = False
        self._tasks:   set[asyncio.Task]        = set()   # all live connection tasks
        self._handlers = {}

    # ── public API ─────────────────────────────────────────────────────────────

    async def start(self) -> None:
        """Start the proxy and block until stop() is called."""

        self._control = ControlServer(
            self._traffic,
            get_stats_fn=self._stats,
            stop_fn=self.stop,
            rules=self._rules,
            intercept=self._intercept,
            maintenance_fn=self.maintenance,
            status_fn=self.status, settings_fn=self.update_settings, logs_fn=self._logs.snapshot,
            disconnect_project_fn=self.disconnect_project,
            sse_fn=self._sse_gate.command,
        )
        await self._control.start()

        _CONTROL_PORT_FILE.parent.mkdir(parents=True, exist_ok=True)
        _CONTROL_PORT_FILE.write_text(str(self._control.port))

        self._server = await asyncio.start_server(
            self._handle_connection,
            self._host, self._port,
            limit=_STREAM_LIMIT,
        )

        self._port = self._server.sockets[0].getsockname()[1]
        if self._http3:
            from aioquic.asyncio import serve
            from functools import partial
            from proxy._http3 import H3ProxyProtocol
            try:
                self._quic_server = await serve(self._host, self._port,
                    configuration=self._ca.quic_configuration(os.environ.get("AWE_PROXY_HTTP3_HOSTNAME", "localhost")),
                    create_protocol=partial(H3ProxyProtocol, owner=self), retry=True)
            except BaseException:
                self._server.close()
                await self._cleanup()
                raise
        log.info("Proxy listening on %s:%d", self._host, self._port)
        log.info("Control socket on port %d", self._control.port)
        self._ready = True

        try:
            async with self._server:
                await self._server.serve_forever()
        finally:
            await self._cleanup()

    async def maintenance(self, enabled: bool) -> None:
        self._maintenance = enabled
        if enabled:
            # Disconnect live HTTP/WebSocket streams before draining their
            # queued writes. New connections are rejected until restore ends.
            tasks = list(self._tasks)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await asyncio.to_thread(self._traffic.flush)
            await asyncio.to_thread(self._ws_store.flush)
            await asyncio.to_thread(self._sse_store.flush)

    async def disconnect_project(self, project_id: str, routing_scope: str = "") -> int:
        from egress.policy import scope_affects
        tasks = [task for task, handler in self._handlers.items() if handler._project_id == project_id and scope_affects(routing_scope, getattr(handler, '_routing_scope', ''))]
        for task in tasks:
            handler = self._handlers[task]
            transport = getattr(getattr(handler, '_writer', None), 'transport', None)
            if transport:
                transport.abort()
            task.cancel()
        if tasks:
            _, pending = await asyncio.wait(tasks, timeout=3)
            if pending:
                raise TimeoutError("Some proxy connections could not be closed. Retry the routing change.")
        async with asyncio.timeout(3):
            if routing_scope:
                await self._upstream.close_project(project_id, routing_scope)
            else:
                await self._upstream.close_project(project_id)
        return len(tasks)

    async def stop(self) -> None:
        log.info("Proxy shutting down")
        self._ready = False
        if self._quic_server is not None:
            self._quic_server.close()
            self._quic_server = None
        if self._server is not None:
            self._server.close()      # wakes serve_forever()

    async def _cleanup(self) -> None:
        if self._cleaned:
            return
        self._cleaned = True
        if self._quic_server is not None:
            self._quic_server.close()
            self._quic_server = None
        # Cancel every in-flight connection task and wait for it to finish
        if self._tasks:
            for task in list(self._tasks):
                task.cancel()
            await asyncio.gather(*self._tasks, return_exceptions=True)
            self._tasks.clear()

        if self._control:
            await self._control.shutdown()
        await self._upstream.aclose()
        self._logger.removeHandler(self._logs)
        self._logger.setLevel(self._old_log_level)
        self._traffic.shutdown()
        self._ws_store.shutdown()
        await asyncio.to_thread(self._sse_store.shutdown)
        try:
            _CONTROL_PORT_FILE.unlink(missing_ok=True)
        except OSError:
            pass

    # ── connection handler ────────────────────────────────────────────────────

    async def _handle_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        if self._maintenance or self._settings["paused"]:
            self._rejected += 1
            # Consume the request head before closing so clients receive the
            # 503 response rather than a TCP reset from unread request bytes.
            try:
                await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=1)
            except (asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, OSError):
                pass
            writer.write(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 16\r\n\r\nAWE proxy paused")
            try:
                await writer.drain()
            except OSError:
                pass
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout=2)
            except (OSError, asyncio.TimeoutError):
                pass
            return
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
        self._accepted += 1
        self._active += 1
        try:
            handler = self._new_handler(reader, writer)
            self._handlers[task] = handler
            await handler.handle()
        except asyncio.CancelledError:
            pass   # clean shutdown — swallow so the task ends without noise
        finally:
            self._handlers.pop(task, None)
            self._active -= 1
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=2)
            except Exception:
                pass

    def _new_handler(self, reader, writer):
        return ConnectionHandler(reader, writer, self._ca, self._upstream,
            self._traffic, self._ws_store, self._rules, self._intercept,
            self._proxy_username, self._proxy_password)

    def status(self) -> dict:
        return {"settings": {key: value for key, value in self._settings.items() if key != "intercept_project_directory"}, "stats": self._stats(),
                "listener": {"host": self._host, "port": self._port,
                             "http3": self._quic_server is not None, "protocols": ["HTTP/1.1", "HTTP/2"] + (["HTTP/3"] if self._quic_server is not None else [])},
                "started_at": self._started_at, "maintenance": self._maintenance}

    async def update_settings(self, patch: dict) -> dict:
        settings = validate_settings(self._settings, patch)
        previous = self._settings
        self._traffic.set_scope(settings["capture_patterns"])
        self._traffic.set_enabled(settings["capture_enabled"])
        self._ws_store.configure(settings["capture_enabled"], settings["capture_patterns"])
        self._sse_store.configure(settings["capture_enabled"], settings["capture_patterns"])
        self._intercept.set_enabled(settings["intercept_enabled"], settings["intercept_patterns"], in_scope_only=settings["intercept_in_scope_only"], project_id=settings["intercept_project_id"], project_directory=settings["intercept_project_directory"])
        self._logger.setLevel(getattr(logging, settings["log_level"]))
        self._settings = settings
        if settings["paused"] and not previous["paused"]:
            tasks = list(self._tasks)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        log.warning("Proxy settings updated: %s", ", ".join(sorted(patch)))
        return self.status()

    def _stats(self) -> dict:
        return {"active_connections": self._active, "accepted_connections": self._accepted,
                "rejected_connections": self._rejected, "pending_intercepts": len(self._intercept.list_pending()),
                **self._traffic.stats(), "websocket_queue_depth": self._ws_store._queue.qsize()}


# ── __main__ entry point ───────────────────────────────────────────────────────

def _setup_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )
    if not verbose:
        for name in ("httpx", "httpcore", "urllib3", "hpack"):
            logging.getLogger(name).setLevel(logging.ERROR)


async def _run(args: argparse.Namespace) -> None:
    proxy = ProxyServer(
        host=args.host,
        port=args.port,
        upstream_proxy=args.upstream_proxy,
        proxy_username=os.environ.get("AWE_PROXY_USERNAME", ""),
        proxy_password=os.environ.get("AWE_PROXY_PASSWORD", ""),
    )
    try:
        await proxy.start()
    except (KeyboardInterrupt, asyncio.CancelledError):
        await proxy.stop()
        await proxy._cleanup()


def main() -> None:
    parser = argparse.ArgumentParser(description="AWE MITM Proxy")
    parser.add_argument("-p", "--port",         type=int, default=8080)
    parser.add_argument("--host",               default=os.environ.get("AWE_PROXY_HOST", "127.0.0.1"))
    parser.add_argument("--upstream-proxy",     default=None,
                        help="Upstream proxy URL, e.g. http://127.0.0.1:9050")
    parser.add_argument("-v", "--verbose",      action="store_true")
    args = parser.parse_args()

    _setup_logging(args.verbose)

    try:
        asyncio.run(_run(args))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
