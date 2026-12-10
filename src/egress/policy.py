"""Project routing shared by the API, workers, and interception proxy.

Only the routing service writes these files. An enabled but unavailable Tor
route is an error, never permission to open a direct connection.
"""
from __future__ import annotations

import asyncio
from contextlib import contextmanager
from contextvars import ContextVar
from functools import wraps
import json
import os
from pathlib import Path
import re
import threading

FILE = ".awe-routing.json"
project_directory: ContextVar[Path | None] = ContextVar("awe_egress_project", default=None)
routing_scope: ContextVar[str] = ContextVar("awe_egress_scope", default="")
lock = threading.RLock()
active: dict[Path, int] = {}
active_scopes: dict[tuple[Path, str], int] = {}


class RoutingUnavailable(RuntimeError):
    pass


def validate_scope(value: str, *, internal=False) -> str:
    if not value:
        return ""
    if not isinstance(value, str) or not re.fullmatch(r"(?:browser|crawler|repeater|intruder|jwt|graphql|websockets|sse|ssh|tcp|docker)(?::[A-Za-z0-9_.-]{1,800})?", value):
        if not (internal and value in {"browser-mode:direct", "browser-mode:tor"}):
            raise ValueError("Invalid traffic routing scope")
    return value


@contextmanager
def scope(value: str):
    token = routing_scope.set(validate_scope(value, internal=True))
    try:
        yield
    finally:
        routing_scope.reset(token)


def selection(value: dict, selected_scope: str | None = None) -> dict:
    selected_scope = routing_scope.get() if selected_scope is None else selected_scope
    if selected_scope in {"browser-mode:direct", "browser-mode:tor"}:
        return {"mode": selected_scope.split(":")[1], "state": "ready"}
    overrides = value.get("scopes", {})
    for key in (selected_scope, selected_scope.split(":", 1)[0]):
        if key and key in overrides:
            entry = overrides[key]
            return {"mode": entry} if isinstance(entry, str) else entry
    return value


def effective_mode(directory: Path | None = None, selected_scope: str | None = None) -> str:
    return selection(read(directory), selected_scope)["mode"]


def wants_tor(value: dict) -> bool:
    return value["mode"] == "tor" or any((entry if isinstance(entry, str) else entry.get("mode")) == "tor" for entry in value.get("scopes", {}).values())


def portable(value: dict) -> dict:
    """Export reusable choices without live sockets or transient tab identities."""
    mode = 'direct' if isinstance(value,dict) and value.get('mode') == 'direct' else 'tor'
    scopes = {}
    if isinstance(value,dict):
        for key, entry in value.get('scopes',{}).items():
            if ':' in key and not key.startswith('docker:'):
                continue
            selected = entry if isinstance(entry,str) else entry.get('mode')
            if selected in {'tor','direct'}:
                scopes[key] = {'mode':selected, 'state':'ready'}
    result = {'mode':mode,'state':'ready','scopes':scopes}
    if wants_tor(result):
        result.update(gateway_state='blocked', message='Project imported. Reconnect Tor before sending Tor traffic.')
    return result


def scope_affects(changed: str, candidate: str) -> bool:
    return not changed or candidate == changed or (":" not in changed and candidate.startswith(changed + ":"))


def read(directory: Path | None = None) -> dict:
    directory = directory or project_directory.get()
    if directory is None:
        return {"mode": "direct", "revision": ""}
    try:
        value = json.loads((directory / FILE).read_text())
        if not isinstance(value, dict) or not isinstance(value.get("mode"), str) or value["mode"] not in {"direct", "tor"}:
            raise ValueError("Unknown routing mode")
        return value
    except FileNotFoundError:
        return {"mode": "direct", "revision": ""}
    except (OSError, ValueError, AttributeError) as exc:
        raise RoutingUnavailable("Project routing cannot be read. Open Traffic routing in project settings.") from exc


def proxy_url(directory: Path | None = None, selected_scope: str | None = None) -> str | None:
    value = read(directory)
    route = selection(value, selected_scope)
    if route.get("state", "ready") != "ready":
        raise RoutingUnavailable("Traffic routing is unavailable or switching. Open Traffic routing in project settings.")
    if route["mode"] == "direct":
        return None
    if value.get("gateway_state", "ready" if value.get("proxy_url") else "blocked") != "ready" or not value.get("proxy_url", "").startswith("socks5://"):
        raise RoutingUnavailable("Tor is enabled but unavailable. Retry Tor setup or turn Tor off explicitly.")
    return value["proxy_url"]


@contextmanager
def project(directory: Path | None):
    token = project_directory.set(directory.resolve() if directory else None)
    try:
        yield
    finally:
        project_directory.reset(token)


def proxy_project(project_id: str | None) -> Path | None:
    workspace = os.environ.get("AWE_WORKSPACE_DIR")
    if not workspace or not project_id:
        return None
    if not re.fullmatch(r"[a-z0-9]{16}", project_id):
        raise RoutingUnavailable("Invalid proxy project identifier")
    directory = Path(workspace).resolve() / project_id
    if not (directory / ".awe-project.json").is_file():
        raise RoutingUnavailable("Proxy project not found")
    return directory


@contextmanager
def activity(directory: Path | None = None):
    """Serialize route changes against starts and active backend requests."""
    directory = directory or project_directory.get()
    if directory is None:
        yield
        return
    directory = directory.resolve()
    with lock:
        proxy_url(directory)
        active[directory] = active.get(directory, 0) + 1
        key = (directory, routing_scope.get())
        active_scopes[key] = active_scopes.get(key, 0) + 1
    try:
        yield
    finally:
        with lock:
            active[directory] -= 1
            if not active[directory]:
                del active[directory]
            active_scopes[key] -= 1
            if not active_scopes[key]:
                del active_scopes[key]


def guarded(function):
    @wraps(function)
    async def wrapped(*args, **kwargs):
        with activity():
            return await function(*args, **kwargs)
    return wrapped


async def socket_for(host: str, port: int):
    url = proxy_url()
    if not url:
        return None
    from python_socks.async_.asyncio import Proxy
    return await Proxy.from_url(url).connect(dest_host=host, dest_port=port, timeout=30)


async def open_connection(host: str, port: int, **kwargs):
    sock = await socket_for(host, port)
    if sock is None:
        return await asyncio.open_connection(host, port, **kwargs)
    try:
        if kwargs.get("ssl"):
            kwargs["server_hostname"] = host
        return await asyncio.open_connection(sock=sock, **kwargs)
    except BaseException:
        sock.close()
        raise
