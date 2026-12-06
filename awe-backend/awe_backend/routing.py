"""On-demand per-project Tor gateways. Image acquisition is ordinary Docker I/O."""
from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
import socket
import time
import threading
from pathlib import Path

import docker

from egress import policy
from .config import Settings


class RoutingConflict(ValueError):
    pass


class TrafficRouting:
    def __init__(self, settings: Settings, client_factory=None):
        self.settings = settings
        self.client_factory = client_factory or docker.from_env
        self.owner = hashlib.sha256(str(settings.workspace_dir.resolve()).encode()).hexdigest()[:16]
        self.changes: set[str] = set()
        self.gateway_locks = {}

    def _name(self, project_id):
        return f"awe_tor_{self.owner}_{project_id}"

    def _save(self, directory, **value):
        value["revision"] = secrets.token_hex(12)
        file = directory / policy.FILE
        temporary = file.with_suffix(".tmp")
        temporary.write_text(json.dumps(value), encoding="utf-8")
        temporary.replace(file)
        return value

    def _network(self, client):
        if self.settings.tor_docker_network:
            return self.settings.tor_docker_network
        if Path("/.dockerenv").exists():
            try:
                networks = client.containers.get(socket.gethostname()).attrs["NetworkSettings"]["Networks"]
                return next(iter(networks))
            except (docker.errors.DockerException, KeyError, StopIteration) as error:
                raise policy.RoutingUnavailable("Set AWE_TOR_DOCKER_NETWORK to the backend/proxy Docker network.") from error
        return "bridge"

    def _gateway(self, project_id):
        with policy.lock:
            gate = self.gateway_locks.setdefault(project_id, threading.Lock())
        with gate:
            return self._gateway_locked(project_id)

    def _gateway_locked(self, project_id):
        client = self.client_factory()
        try:
            if client.info().get("OSType") != "linux":
                raise policy.RoutingUnavailable("Tor mode requires Docker using Linux containers.")
            name = self._name(project_id)
            try:
                container = client.containers.get(name)
                if container.labels.get("awe.tor.owner") != self.owner:
                    raise policy.RoutingUnavailable("The Tor gateway name belongs to another workspace.")
                if container.status != "running":
                    container.start()
            except docker.errors.NotFound:
                try:
                    client.images.get(self.settings.tor_gateway_image)
                except docker.errors.ImageNotFound:
                    context = self.settings.legacy_src_dir.parent / "dockerfiles" / "tor"
                    if not (context / "Dockerfile").is_file():
                        raise policy.RoutingUnavailable("The Tor gateway image is missing; install AWE's gateway image first.")
                    client.images.build(path=str(context), tag=self.settings.tor_gateway_image, rm=True)
                container = client.containers.run(
                    self.settings.tor_gateway_image, name=name, detach=True, init=True,
                    network=self._network(client), cap_add=["NET_ADMIN"],
                    ports={"9050/tcp": ("127.0.0.1", None)},
                    volumes={name: {"bind": "/var/lib/awe-tor", "mode": "rw"}},
                    labels={"awe.tor.owner": self.owner, "awe.tor.project": project_id},
                    restart_policy={"Name": "unless-stopped"}, pids_limit=128,
                    mem_limit=self.settings.tor_memory_limit,
                )
            deadline = time.monotonic() + self.settings.tor_bootstrap_timeout
            while time.monotonic() < deadline:
                container.reload()
                state = container.attrs.get("State", {})
                if state.get("Health", {}).get("Status") == "healthy":
                    return {"container_id": container.id, "proxy_url": self._endpoint(container, client)}
                if state.get("Status") in {"exited", "dead"} or container.attrs.get("RestartCount", 0) > 2:
                    raise policy.RoutingUnavailable("The Tor gateway failed to start. Check its Docker logs and NET_ADMIN support.")
                time.sleep(.5)
            raise policy.RoutingUnavailable("Tor bootstrap timed out. Traffic remains blocked; retry or turn Tor off.")
        finally:
            client.close()

    def _endpoint(self, container, client):
        if Path("/.dockerenv").exists():
            networks = container.attrs["NetworkSettings"]["Networks"]
            host, port = networks[self._network(client)]["IPAddress"], 9050
        else:
            binding = container.attrs["NetworkSettings"]["Ports"]["9050/tcp"][0]
            host, port = binding["HostIp"], int(binding["HostPort"])
        if not host:
            raise policy.RoutingUnavailable("The Tor gateway has no reachable address. Retry Tor setup.")
        return f"socks5://{host}:{port}"

    def reconcile(self):
        """Refresh daemon-assigned endpoints before serving requests after restart."""
        for file in self.settings.workspace_dir.glob(f"*/{policy.FILE}"):
            directory = file.parent
            try:
                value = policy.read(directory)
            except policy.RoutingUnavailable:
                continue
            if not policy.wants_tor(value) or not value.get("container_id"):
                continue
            client = None
            try:
                client = self.client_factory()
                container = client.containers.get(value["container_id"])
                if container.labels.get("awe.tor.owner") != self.owner or container.labels.get("awe.tor.project") != directory.name:
                    raise policy.RoutingUnavailable("The Tor gateway does not belong to this project.")
                if container.status != "running":
                    raise policy.RoutingUnavailable("Tor is stopped. Retry Tor setup or turn Tor off.")
                value["proxy_url"] = self._endpoint(container, client)
                value["gateway_state"] = "ready"
                value.pop("revision", None)
                self._save(directory, **value)
            except (docker.errors.DockerException, OSError, KeyError, policy.RoutingUnavailable) as error:
                value.update(gateway_state="blocked", message=str(error))
                if value['mode'] == 'tor': value['state'] = 'blocked'
                self._save(directory, **value)
            finally:
                if client:
                    client.close()

    def status(self, directory, selected_scope=""):
        try:
            value = policy.read(directory)
        except policy.RoutingUnavailable as error:
            return {"mode": "tor", "state": "blocked", "message": str(error)}
        route = policy.selection(value, selected_scope)
        if route["mode"] == "direct" and route.get("state", "ready") == "ready":
            return {"mode": "direct", "state": "ready", "message": "Testing traffic connects directly."}
        if route.get("state") == "switching":
            pending = directory.name in self.changes or directory.name + '|' + selected_scope in self.changes
            return {"mode": route["mode"], "state": "switching" if pending else "blocked", "message": "Preparing traffic routing…" if pending else "Routing setup was interrupted. Retry or turn Tor off."}
        if route.get("state", "ready") != "ready" or value.get('gateway_state') == 'blocked':
            return {"mode": route["mode"], "state": "blocked", "message": route.get("message", value.get("message", "Traffic is blocked. Retry Tor setup."))}
        client = None
        try:
            client = self.client_factory()
            container = client.containers.get(value["container_id"])
            healthy = (container.status == "running" and container.labels.get("awe.tor.owner") == self.owner
                       and container.labels.get("awe.tor.project") == directory.name
                       and container.attrs.get("State", {}).get("Health", {}).get("Status") == "healthy")
            return {"mode": "tor", "state": "ready" if healthy else "blocked", "message": "Testing traffic uses Tor." if healthy else "Tor is unavailable. Testing traffic cannot fall back to direct connections."}
        except (docker.errors.DockerException, KeyError):
            return {"mode": "tor", "state": "blocked", "message": "Tor is unavailable. Retry Tor setup or turn Tor off."}
        finally:
            if client:
                client.close()

    def _route_update(self, value, mode, state, selected_scope, message=""):
        value = {**value, 'scopes': dict(value.get('scopes', {}))}
        if selected_scope:
            if mode == 'inherit' and state == 'ready':
                value['scopes'].pop(selected_scope, None)
            else:
                selected = mode
                if mode == 'inherit':
                    inherited = {**value, 'scopes': {key: entry for key, entry in value['scopes'].items() if key != selected_scope}}
                    selected = policy.selection(inherited, selected_scope)['mode']
                value['scopes'][selected_scope] = {'mode': selected, 'state': state, 'message': message}
        else:
            value.update(mode=mode, state=state, message=message)
        return value

    async def change(self, directory, mode, disconnect, ensure_idle, selected_scope=""):
        project_id = directory.name
        change_key = project_id + ('|' + selected_scope if selected_scope else '')
        with policy.lock:
            busy = any(path == directory.resolve() and policy.scope_affects(selected_scope, active_scope) and count for (path, active_scope), count in policy.active_scopes.items())
            overlapping = any(
                key.split('|', 1)[0] == project_id and
                (policy.scope_affects(selected_scope, key.partition('|')[2]) or
                 policy.scope_affects(key.partition('|')[2], selected_scope))
                for key in self.changes
            )
            if overlapping or busy or (not selected_scope and policy.active.get(directory.resolve())):
                raise RoutingConflict("Stop active testing requests and tool runs before changing traffic routing.")
            ensure_idle()
            self.changes.add(change_key)
            self._save(directory, **self._route_update(policy.read(directory), mode, 'switching', selected_scope))
        try:
            # The switching record blocks new requests before live proxy streams close.
            await disconnect(project_id)
            needs_tor = policy.selection(policy.read(directory), selected_scope)['mode'] == 'tor'
            gateway = await asyncio.to_thread(self._gateway, project_id) if needs_tor else {}
            with policy.lock:
                value = self._route_update(policy.read(directory), mode, 'ready', selected_scope)
                if gateway: value.update(**gateway, gateway_state='ready')
                self._save(directory, **value)
            if not policy.wants_tor(value):
                try:
                    await asyncio.to_thread(self._stop, project_id)
                except (docker.errors.DockerException, OSError):
                    # An idle gateway cleanup error cannot invalidate an explicit
                    # direct route that was already activated successfully.
                    pass
        except BaseException as error:
            with policy.lock:
                value = self._route_update(policy.read(directory), mode, 'blocked', selected_scope, str(error) or 'Routing setup was interrupted. Retry or turn Tor off.')
                self._save(directory, **value)
            raise
        finally:
            with policy.lock:
                self.changes.discard(change_key)
        return await asyncio.to_thread(self.status, directory, selected_scope) if selected_scope else await asyncio.to_thread(self.status, directory)

    def _stop(self, project_id):
        with policy.lock:
            gate = self.gateway_locks.setdefault(project_id, threading.Lock())
        with gate:
            if policy.wants_tor(policy.read(self.settings.workspace_dir / project_id)):
                return
            self._stop_locked(project_id)

    async def forget(self, directory, selected_scope):
        while directory.name + '|' + selected_scope in self.changes:
            await asyncio.sleep(.1)
        with policy.lock:
            value = policy.read(directory)
            value = {**value, 'scopes':dict(value.get('scopes',{}))}
            value['scopes'].pop(selected_scope,None)
            self._save(directory, **value)
        if not policy.wants_tor(value):
            try: await asyncio.to_thread(self._stop,directory.name)
            except (docker.errors.DockerException,OSError): pass

    def _stop_locked(self, project_id):
        client = self.client_factory()
        try:
            try:
                client.containers.get(self._name(project_id)).stop(timeout=5)
            except docker.errors.NotFound:
                pass
        finally:
            client.close()

    def container_options(self, directory, client):
        from egress.containers import options
        return options(directory, client)
