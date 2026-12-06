"""Global, durable Docker shells. Browser attachments never own the container."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tarfile
import time

import docker

from .config import Settings

LIVE = {'starting', 'active'}
IDENTIFIER = re.compile(r'^[a-f0-9]{24}$')


class TerminalNotFound(LookupError): pass
class TerminalConflict(ValueError): pass


def archive_files(files: dict[str, tuple[bytes, int]]) -> bytes:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode='w') as archive:
        if any(name.startswith('tmp/') for name in files):
            directory = tarfile.TarInfo('tmp'); directory.type = tarfile.DIRTYPE; directory.mode = 0o1777
            archive.addfile(directory)
        if any(name.startswith('tmp/awe-shell/') for name in files):
            directory = tarfile.TarInfo('tmp/awe-shell'); directory.type = tarfile.DIRTYPE; directory.mode = 0o755
            archive.addfile(directory)
        for name, (data, mode) in files.items():
            info = tarfile.TarInfo(name); info.mode = mode; info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return output.getvalue()


class DockerTerminals:
    def __init__(self, settings: Settings, client_factory=None):
        self.settings = settings
        self.root = settings.workspace_dir.resolve() / '.awe-docker-terminals'
        self.owner = hashlib.sha256(str(self.root).encode()).hexdigest()[:24]
        self.rows: dict[str, dict] = {}
        self.writers: dict[str, str] = {}
        self.tasks: dict[str, asyncio.Task] = {}
        self.controls: dict[str, asyncio.Lock] = {}
        self.bridges: dict[str, tuple] = {}
        self.creation = asyncio.Lock()
        self.client_factory = client_factory or docker.from_env
        self.loaded = False

    def _safe(self, path: Path):
        if not path.resolve().is_relative_to(self.root.resolve()) or any(p.is_symlink() for p in [path, *path.parents] if p != self.root.parent and self.root.parent in p.parents):
            raise ValueError('Terminal storage cannot contain symbolic links')
        if self.root.is_symlink(): raise ValueError('Terminal storage cannot be a symbolic link')
        return path

    def directory(self, sid):
        if not isinstance(sid, str) or not IDENTIFIER.fullmatch(sid): raise TerminalNotFound('Terminal not found')
        return self._safe(self.root / sid)

    def get(self, sid):
        self.directory(sid)
        if sid not in self.rows: raise TerminalNotFound('Terminal not found')
        return self.rows[sid]

    def public(self, row):
        return {key:value for key,value in row.items() if key not in {'output_dir'}}

    def _save(self, row):
        directory = self.directory(row['id']); directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        target = self._safe(directory / 'terminal.json')
        temporary = target.with_suffix('.' + secrets.token_hex(8) + '.tmp')
        try:
            with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w', encoding='utf8') as file:
                json.dump(row, file); file.flush(); os.fsync(file.fileno())
            temporary.replace(target)
        finally: temporary.unlink(missing_ok=True)

    async def start(self):
        if self.loaded: return
        self._safe(self.root).mkdir(parents=True, exist_ok=True, mode=0o700)
        self.loaded = True
        self.rows.clear()
        for file in self.root.glob('*/terminal.json'):
            try:
                row = json.loads(self._safe(file).read_text())
                if row['id'] != file.parent.name or not IDENTIFIER.fullmatch(row['id']): continue
                row['output_dir'] = str(self.directory(row['id']) / 'files')
                self.rows[row['id']] = row
                if row['status'] in LIVE: self.tasks[row['id']] = asyncio.create_task(self._watch(row))
            except (OSError, ValueError, KeyError, TypeError): continue

    def _owned(self, client, row):
        container = client.containers.get(row.get('container_id') or row['container_name'])
        if container.labels.get('awe.terminal') != row['id'] or container.labels.get('awe.terminal.workspace') != self.owner:
            raise PermissionError('This container does not belong to this terminal')
        return container

    def _runner(self, client):
        if self.settings.pty_runner_path.is_file(): return self.settings.pty_runner_path.read_bytes()
        architecture = {'x86_64':'amd64', 'aarch64':'arm64'}.get(client.info().get('Architecture'), client.info().get('Architecture'))
        if architecture not in {'amd64', 'arm64'}: raise ValueError('Docker terminals require Linux amd64 or arm64 containers')
        source = Path(__file__).resolve().parents[1] / 'pty-runner/main.go'
        target = self._safe(self.root / '.helpers' / f'pty-linux-{architecture}')
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists() or target.stat().st_mtime < source.stat().st_mtime:
            if not shutil.which('go'): raise ValueError('The container PTY helper is unavailable. Install Go or configure AWE_PTY_RUNNER_PATH, then retry.')
            temporary = target.with_suffix('.' + secrets.token_hex(8) + '.tmp')
            try:
                subprocess.run(['go', 'build', '-o', str(temporary), str(source)], env={**os.environ, 'GOOS':'linux', 'GOARCH':architecture, 'CGO_ENABLED':'0'}, check=True, capture_output=True, timeout=180)
                temporary.replace(target)
            finally: temporary.unlink(missing_ok=True)
        return target.read_bytes()

    def _has_shell(self, container):
        for shell in ('/bin/bash', '/usr/bin/bash', '/bin/sh', '/usr/bin/sh', '/bin/ash'):
            try:
                stream, _ = container.get_archive(shell)
                # Consume the response so Docker's HTTP connection can be reused.
                for _ in stream: pass
                return True
            except docker.errors.NotFound: continue
        return False

    def _busybox(self, client):
        helper_key = hashlib.sha256((self.settings.docker_terminal_shell_image + '|' + client.info().get('Architecture', '')).encode()).hexdigest()[:16]
        cache = self._safe(self.root / '.helpers' / ('busybox-' + helper_key))
        if cache.is_file(): return cache.read_bytes()
        try: image = client.images.get(self.settings.docker_terminal_shell_image)
        except docker.errors.ImageNotFound: image = client.images.pull(self.settings.docker_terminal_shell_image)
        helper = client.containers.create(image.id, network_disabled=True, labels={'awe.terminal-helper':self.owner})
        try:
            stream, _ = helper.get_archive('/bin/busybox')
            with tarfile.open(fileobj=io.BytesIO(b''.join(stream))) as archive:
                member = next((item for item in archive.getmembers() if item.name.rsplit('/', 1)[-1] == 'busybox' and item.isfile()), None)
                if member is None or member.size > 5 * 1024 * 1024: raise ValueError('The terminal shell helper is invalid')
                data = archive.extractfile(member).read()
            if not data.startswith(b'\x7fELF'): raise ValueError('The terminal shell helper must be a Linux executable')
            cache.parent.mkdir(parents=True, exist_ok=True)
            temporary = cache.with_suffix('.tmp'); temporary.write_bytes(data); temporary.replace(cache)
            return data
        finally: helper.remove(force=True)

    def _launch(self, row, image):
        client = self.client_factory()
        try:
            runner = self._runner(client)
            local = client.images.get(image)
            if local.attrs.get('Os', 'linux') != 'linux': raise ValueError('Interactive tool terminals require a Linux image')
            output = self._safe(Path(row['output_dir'])); output.mkdir(parents=True, exist_ok=True)
            relative = output.relative_to(self.settings.workspace_dir.resolve())
            host_output = self.settings.docker_workspace_dir / relative
            if self.settings.docker_workspace_dir == Path('/home/user/AWE/.awe-projects') and not Path('/.dockerenv').exists():
                host_output = output
            env = {'TERM':'xterm-256color', 'COLORTERM':'truecolor', 'AWE_SESSION_IDLE_SECONDS':str(self.settings.session_idle_seconds), 'AWE_TRANSCRIPT_MAX_BYTES':str(self.settings.run_log_max_bytes), 'AWE_TOOL_IMAGE':image}
            env.update(AWE_OUTPUT_UID=str(output.stat().st_uid), AWE_OUTPUT_GID=str(output.stat().st_gid))
            from egress import policy
            from egress.containers import options, image_scope
            project_dir = self.settings.workspace_dir.resolve() / row['project_id'] if row.get('project_id') else None
            selected_scope = image_scope(image)
            with policy.scope(selected_scope), policy.activity(project_dir):
                routing = options(project_dir, client)
                row['routing_scope'] = selected_scope
                row['routing_mode'] = 'tor' if routing else 'direct'
                labels = {'awe.terminal':row['id'], 'awe.terminal.workspace':self.owner, 'awe.tool':row.get('tool_key', '')}
                if project_dir:
                    labels['awe.project_id'] = project_dir.name
                    labels['awe.routing_scope'] = selected_scope
                container = client.containers.create(local.id, name=row['container_name'], entrypoint=['/tmp/awe-pty-runner'], command=['shell'],
                    volumes={str(host_output):{'bind':'/output','mode':'rw'}}, environment=env, working_dir=local.attrs.get('Config', {}).get('WorkingDir') or '/output',
                    labels=labels, init=True, pids_limit=512, detach=True,
                    **({'user':'0:0', 'extra_hosts':{'host.docker.internal':'host-gateway'}} if not routing else routing))
            row['container_id'] = container.id; row['image_id'] = local.id; self._save(row)
            files = {'awe-pty-runner':(runner, 0o755)}
            fallback = not self._has_shell(container)
            if fallback: files['awe-shell/busybox'] = (self._busybox(client), 0o755)
            if not container.put_archive('/', archive_files({'tmp/'+name:value for name,value in files.items()})): raise ValueError('Could not install the container terminal helper')
            row['shell_fallback'] = fallback
            container.start()
            for _ in range(100):
                container.reload()
                if container.status not in {'running', 'restarting'}:
                    raise ValueError('The container shell could not start. ' + container.logs(tail=20).decode(errors='replace')[-1000:])
                if (output / '.awe-terminal.jsonl').exists(): break
                time.sleep(.05)
            else: raise ValueError('The container terminal helper did not become ready. Check the image architecture and PTY helper.')
            row.update(status='active', message=''); self._save(row)
        except Exception:
            try: self._owned(client, row).remove(force=True)
            except docker.errors.NotFound: pass
            raise
        finally: client.close()

    async def create(self, *, image: str, label: str, tool_key='', project_id=''):
        await self.start()
        async with self.creation:
            if sum(row['status'] in LIVE for row in self.rows.values()) >= self.settings.docker_terminal_max_sessions:
                raise TerminalConflict(f'Maximum of {self.settings.docker_terminal_max_sessions} open Docker terminals reached. Stop a terminal before opening another.')
            sid = secrets.token_hex(12)
            row = {'id':sid, 'container_name':f'awe_terminal_{sid}', 'container_id':'', 'image':image, 'tool_key':tool_key, 'label':label, 'project_id':project_id,
                   'status':'starting', 'created_at':time.time(), 'message':'', 'output_dir':str(self.directory(sid) / 'files'), 'capabilities':['input','output','resize','terminate']}
            self.rows[sid] = row; self._save(row)
        # Shield daemon creation from an HTTP disconnect. A container being
        # started must always reach a tracked active or failed state.
        task = asyncio.create_task(self._create(row, image)); self.tasks[sid] = task
        return await asyncio.shield(task)

    async def _create(self, row, image):
        try:
            await asyncio.to_thread(self._launch, row, image)
        except Exception as error:
            row.update(status='failed', message=str(error)); self._save(row)
            raise
        self.tasks[row['id']] = asyncio.create_task(self._watch(row))
        return self.public(row)

    async def _watch(self, row):
        while row['status'] in LIVE:
            try:
                await asyncio.to_thread(self._refresh, row)
            except asyncio.CancelledError: raise
            except docker.errors.NotFound:
                row.update(status='removed', message='The container was removed. Its transcript is still available.'); self._save(row)
            except PermissionError as error:
                row.update(status='failed', message=str(error)); self._save(row)
            except (docker.errors.DockerException, OSError):
                # A temporarily unavailable daemon does not mean the shell exited.
                await asyncio.sleep(2)
            await asyncio.sleep(.5)

    def _refresh(self, row):
        client = self.client_factory()
        try:
            container = self._owned(client, row)
            if row['status'] not in LIVE: return
            if container.status in {'running', 'restarting'}:
                if row['status'] == 'starting': row.update(status='active', container_id=container.id); self._save(row)
                return
            if container.status == 'created':
                container.remove(force=True)
                row.update(status='failed', message='Terminal startup was interrupted. Open a new terminal to retry.')
            else:
                state = self._safe(Path(row['output_dir']) / '.awe-terminal-exit.json')
                info = json.loads(state.read_text()) if state.exists() else {}
                code = info.get('exit_code', container.attrs.get('State', {}).get('ExitCode'))
                message = 'Shell exited.' if code == 0 else f'Shell exited with code {code}.'
                if not state.exists():
                    detail = container.logs(tail=20).decode(errors='replace').strip()
                    if detail: message += ' ' + detail[-2000:]
                row.update(status='exited' if code == 0 else 'failed', exit_code=code, message=message, transcript_truncated=info.get('transcript_truncated', False))
            self._save(row)
        finally: client.close()

    def output(self, sid, after=0):
        row = self.get(sid)
        path = self._safe(Path(row['output_dir']) / '.awe-terminal.jsonl')
        frames = []; cursor = after; has_more = False
        if path.exists():
            if path.stat().st_size >= self.settings.run_log_max_bytes: row['transcript_truncated'] = True
            if after > path.stat().st_size: cursor = 0
            with path.open('rb') as file:
                file.seek(cursor)
                for _ in range(128):
                    line = file.readline(16384)
                    if not line or not line.endswith(b'\n'): break
                    try:
                        item = json.loads(line)
                        base64.b64decode(item['data'], validate=True)
                        frames.append(item['data']); cursor = file.tell()
                    except (ValueError, KeyError, TypeError): cursor = file.tell()
                has_more = cursor < path.stat().st_size
        return {'type':'output', 'frames':frames, 'cursor':cursor, 'has_more':has_more, 'session':self.public(row)}

    async def control(self, sid, owner, message):
        row = self.get(sid)
        if message.get('type') == 'take_control': self.writers[sid] = owner; return
        if self.writers.get(sid) != owner: raise PermissionError('This terminal is open elsewhere. Take control to send input.')
        if row['status'] != 'active': raise TerminalConflict('This terminal is no longer running.')
        kind = message.get('type')
        if kind == 'input':
            if message.get('encoding') == 'base64':
                encoded = str(message.get('data', ''))
                if len(encoded) > 12000 or len(base64.b64decode(encoded, validate=True)) > 8192: raise ValueError('Input is too large')
                data = {'type':'input', 'data':encoded}
            else: data = {'type':'input', 'data':base64.b64encode(str(message.get('data',''))[:8192].encode()).decode()}
        elif kind == 'resize': data = {'type':'resize', 'cols':max(20,min(300,int(message.get('cols',120)))), 'rows':max(5,min(100,int(message.get('rows',32))))}
        else: raise ValueError('Unsupported terminal message')
        async with self.controls.setdefault(sid, asyncio.Lock()):
            await asyncio.to_thread(self._send, row, data)

    def _send(self, row, data):
        sid = row['id']
        if sid not in self.bridges:
            client = self.client_factory()
            try:
                container = self._owned(client, row)
                stream = container.exec_run(['/tmp/awe-pty-runner','bridge'], stdin=True, socket=True).output
                connection = getattr(stream, '_sock', stream)
                connection.settimeout(5)
                self.bridges[sid] = (client, stream, connection)
            except Exception:
                client.close(); raise
        _, _, connection = self.bridges[sid]
        def read_exact(size):
            value = bytearray()
            while len(value) < size:
                chunk = connection.recv(size - len(value))
                if not chunk: raise OSError('Terminal control bridge closed')
                value.extend(chunk)
            return bytes(value)
        try:
            connection.sendall(json.dumps(data).encode() + b'\n')
            # Docker multiplexes stdout/stderr as an 8-byte header and payload.
            reply = bytearray()
            while not reply.endswith(b'\n'):
                header = read_exact(8)
                length = int.from_bytes(header[4:8], 'big')
                if length > 65536: raise OSError('Invalid terminal control response')
                reply.extend(read_exact(length))
            if reply.strip() != b'ok': raise OSError(reply.decode(errors='replace').strip())
        except OSError as error:
            self._close_bridge(sid)
            raise TerminalConflict('Terminal input interrupted: ' + str(error)[:200]) from error

    def _close_bridge(self, sid):
        bridge = self.bridges.pop(sid, None)
        if bridge:
            try:
                response = getattr(bridge[1], '_response', None)
                if response is not None: response.close()
                else: bridge[1].close()
            finally: bridge[0].close()

    async def stop(self, sid):
        row = self.get(sid)
        if row['status'] == 'starting': raise TerminalConflict('Wait for this terminal to finish starting.')
        await asyncio.to_thread(self._remove, row)
        row.update(status='stopped', message='Terminal stopped.'); self._save(row)
        task = self.tasks.pop(sid, None)
        if task: task.cancel(); await asyncio.gather(task, return_exceptions=True)
        return self.public(row)

    def _remove(self, row):
        client = self.client_factory()
        try:
            try:
                container = self._owned(client, row)
                if container.status in {'running','restarting'}:
                    try:
                        self._send(row, {'type':'kill'})
                        for _ in range(40):
                            container.reload()
                            if container.status not in {'running','restarting'}: break
                            time.sleep(.05)
                    except (OSError, TerminalConflict, docker.errors.DockerException): pass
                    if container.status in {'running','restarting'}: container.stop(timeout=3)
                container.remove(force=True)
            except docker.errors.NotFound: pass
        finally: self._close_bridge(row['id']); client.close()

    async def delete(self, sid):
        row = self.get(sid)
        if row['status'] in LIVE: raise TerminalConflict('Stop this terminal before closing it.')
        await asyncio.to_thread(self._remove, row)
        shutil.rmtree(self.directory(sid)); self.rows.pop(sid, None); self.writers.pop(sid, None)
        task = self.tasks.pop(sid, None)
        if task:
            task.cancel(); await asyncio.gather(task, return_exceptions=True)
        self.controls.pop(sid, None)

    async def shutdown(self):
        # Do not cancel an in-flight Docker create thread or leave it untracked.
        starting = [task for sid, task in self.tasks.items() if self.rows.get(sid, {}).get('status') == 'starting']
        if starting: await asyncio.gather(*starting, return_exceptions=True)
        tasks = list(self.tasks.values())
        for task in tasks: task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self.tasks.clear(); self.writers.clear(); self.loaded = False
        for sid in list(self.bridges): self._close_bridge(sid)
