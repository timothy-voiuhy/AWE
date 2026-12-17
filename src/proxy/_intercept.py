"""
Intercept gate — pauses HTTP requests mid-flight so the GUI can inspect
and optionally modify them before forwarding upstream.

Architecture
────────────
Everything runs inside the asyncio event loop (same thread as the proxy).
Each intercepted request creates an asyncio.Future.  The handler awaits
the future; the ControlServer resolves it when the GUI sends a decision.

Thread-safety note: `set_enabled` / `set_scope` can be called from any
thread (ControlServer dispatches on the event loop, but set_enabled is
also called at startup from the main thread before the loop starts).
We guard the flag and scope list with a plain threading.Lock.

The _pending / _pending_requests dicts are ONLY touched from within the
asyncio event loop, so they need no locking.
"""
from __future__ import annotations

import asyncio
import base64
import logging
import re
import threading
import uuid
from proxy._scope import ProjectScopeSource

log = logging.getLogger(__name__)

_DEFAULT_TIMEOUT = 300.0   # 5 minutes — auto-forward if GUI takes too long


class InterceptGate:
    def __init__(self) -> None:
        self._enabled: bool = False
        self._patterns: list[re.Pattern] = []   # empty = intercept ALL hosts
        self._lock = threading.Lock()
        self._scope_only = False
        self._project_id = ''
        self._scope_source = None

        # Only accessed from asyncio loop — no lock needed
        self._pending:          dict[str, asyncio.Future] = {}
        self._pending_requests: dict[str, dict]           = {}

    # ── control (may be called from any thread) ───────────────────────────────

    def set_enabled(self, enabled: bool, patterns: list[str] = (), *, in_scope_only: bool = False, project_id: str = '', project_directory: str = '') -> None:
        compiled = []
        for p in patterns:
            try:
                compiled.append(re.compile(p, re.IGNORECASE))
            except re.error as exc:
                log.warning("InterceptGate: bad pattern %r — %s", p, exc)
        source = ProjectScopeSource(project_id, project_directory) if in_scope_only and project_id and project_directory else None
        with self._lock:
            self._enabled = enabled
            self._patterns = compiled
            self._scope_only = in_scope_only
            self._project_id = project_id
            self._scope_source = source
        self._release_unmatched()

    def _accepts(self, host, url, project_id=None):
        with self._lock:
            enabled, patterns = self._enabled, list(self._patterns)
            scope_only, source, selected_project = self._scope_only, self._scope_source, self._project_id
        if not enabled or (patterns and not any(pattern.search(host) for pattern in patterns)):
            return False
        if scope_only:
            if project_id and project_id != selected_project:
                return False
            return source is not None and source.matches(url)
        return True

    def _release_unmatched(self):
        for request_id, future in list(self._pending.items()):
            request = self._pending_requests.get(request_id)
            if request and not future.done() and not self._accepts(request['host'], request['url'], request.get('project_id')):
                def forward(identifier=request_id, original=request):
                    self.resolve(identifier, {'action': 'forward', 'headers': original['headers'], 'body_b64': original['body_b64']})
                future.get_loop().call_soon_threadsafe(forward)

    def is_enabled(self) -> bool:
        with self._lock:
            return self._enabled

    # ── asyncio API (called from handler coroutines) ──────────────────────────

    async def maybe_intercept(
        self,
        host:    str,
        method:  str,
        url:     str,
        headers: list[tuple[str, str]],
        body:    bytes,
        project_id: str | None = None,
    ) -> dict:
        """
        Returns a decision dict:
          {"action": "forward", "headers": [...], "body": b"..."}
          {"action": "drop"}

        If intercept is disabled or host is out of scope the function
        returns immediately without blocking.
        """
        if not self._accepts(host, url, project_id):
            return _passthrough(headers, body)

        req_id = uuid.uuid4().hex[:8]
        loop   = asyncio.get_running_loop()
        fut    = loop.create_future()

        self._pending[req_id] = fut
        self._pending_requests[req_id] = {
            "id":      req_id,
            "project_id": project_id,
            "host":    host,
            "method":  method,
            "url":     url,
            "headers": [[k, v] for k, v in headers],
            "body_b64": base64.b64encode(body).decode(),
        }
        log.info("Intercept: pausing %s %s [%s]", method, url, req_id)

        try:
            deadline = loop.time() + _DEFAULT_TIMEOUT
            while True:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    raise asyncio.TimeoutError
                try:
                    return await asyncio.wait_for(asyncio.shield(fut), timeout=min(1.0, remaining))
                except asyncio.TimeoutError:
                    if not self._accepts(host, url, project_id):
                        return _passthrough(headers, body)
                    if loop.time() >= deadline:
                        raise
        except asyncio.TimeoutError:
            log.info("Intercept: timeout on %s — auto-forwarding", req_id)
            return _passthrough(headers, body)
        finally:
            self._pending.pop(req_id, None)
            self._pending_requests.pop(req_id, None)

    def resolve(self, req_id: str, decision: dict) -> None:
        """
        Called from ControlServer (asyncio context) to release a paused handler.
        decision must have {"action": "forward"|"drop", ...}.
        """
        fut = self._pending.get(req_id)
        if fut is None:
            log.warning("InterceptGate.resolve: unknown req_id %r", req_id)
            return
        if not fut.done():
            fut.set_result(decision)

    def list_pending(self) -> list[dict]:
        """Snapshot of requests currently waiting for a decision."""
        self._release_unmatched()
        return [request for request in self._pending_requests.values() if self._accepts(request['host'], request['url'], request.get('project_id'))]


# ── helpers ───────────────────────────────────────────────────────────────────

def _passthrough(headers, body: bytes) -> dict:
    return {
        "action":  "forward",
        "headers": headers,
        "body_b64": base64.b64encode(body).decode(),
    }


def decision_headers(decision: dict) -> list[tuple[str, str]]:
    """Extract headers from a resolved decision (list of [k,v] pairs)."""
    raw = decision.get("headers", [])
    if not raw:
        return []
    if isinstance(raw[0], (list, tuple)):
        return [(k, v) for k, v in raw]
    return raw


def decision_body(decision: dict, fallback: bytes = b"") -> bytes:
    """Extract body bytes from a resolved decision."""
    b64 = decision.get("body_b64")
    if b64 is not None:
        try:
            return base64.b64decode(b64)
        except Exception:
            pass
    return fallback
