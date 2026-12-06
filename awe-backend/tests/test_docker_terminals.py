import asyncio
import base64
import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
import docker
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from awe_backend.config import Settings
from awe_backend.docker_terminals import DockerTerminals, TerminalConflict, TerminalNotFound
from awe_backend.main import create_app
from awe_backend.routes.docker_terminals import get_docker_terminals


def settings_for(tmp_path, **values):
    return Settings(workspace_dir=tmp_path, docker_workspace_dir=tmp_path, auth_enabled=False, **values)


def row_for(manager, sid='a'*24, **values):
    row = {'id':sid, 'container_name':'awe_terminal_'+sid, 'container_id':'container', 'image':'fixture:local', 'tool_key':'fixture', 'label':'Fixture', 'status':'active', 'created_at':1, 'message':'', 'output_dir':str(manager.directory(sid)/'files'), **values}
    manager.rows[sid] = row; manager._save(row)
    return row


def test_storage_recovery_binary_transcript_paging_and_containment(tmp_path):
    manager = DockerTerminals(settings_for(tmp_path))
    row = row_for(manager, status='stopped')
    output = Path(row['output_dir']); output.mkdir()
    raw = '\x1b[31mπ 😀\x1b[0m\r\n'.encode()
    with (output/'.awe-terminal.jsonl').open('wb') as file:
        for part in (raw[:6], raw[6:]): file.write(json.dumps({'data':base64.b64encode(part).decode()}).encode()+b'\n')
    page = manager.output(row['id'])
    assert b''.join(base64.b64decode(frame) for frame in page['frames']) == raw
    assert not manager.output(row['id'], page['cursor'])['frames']
    async def recover():
        loaded = DockerTerminals(settings_for(tmp_path)); await loaded.start()
        assert loaded.get(row['id'])['label'] == 'Fixture'
        assert len(loaded.output(row['id'])['frames']) == 2
        await loaded.shutdown()
    asyncio.run(recover())
    with pytest.raises(TerminalNotFound): manager.get('../outside')
    with pytest.raises(TerminalNotFound): manager.get('b'*24)
    (output/'outside').symlink_to(tmp_path/'secret')
    with pytest.raises(ValueError): manager._safe(output/'outside')


def test_creation_limit_reserves_starting_sessions_and_does_not_duplicate(tmp_path, monkeypatch):
    manager = DockerTerminals(settings_for(tmp_path, docker_terminal_max_sessions=1))
    async def scenario():
        started = asyncio.Event(); finish = asyncio.Event()
        async def launch(row, image):
            started.set(); await finish.wait(); row['status']='active'; manager._save(row)
            return manager.public(row)
        monkeypatch.setattr(manager, '_create', launch)
        first = asyncio.create_task(manager.create(image='fixture:local', label='First'))
        await started.wait()
        with pytest.raises(TerminalConflict): await manager.create(image='fixture:local', label='Second')
        first.cancel()
        with pytest.raises(asyncio.CancelledError): await first
        assert len(manager.rows) == 1
        finish.set(); await asyncio.gather(*manager.tasks.values())
        assert next(iter(manager.rows.values()))['status'] == 'active'
        await manager.shutdown()
    asyncio.run(scenario())


def test_control_enforces_writer_ownership_and_preserves_binary_input(tmp_path, monkeypatch):
    manager = DockerTerminals(settings_for(tmp_path))
    row = row_for(manager); captured = []
    monkeypatch.setattr(manager, '_send', lambda current, data: captured.append(data))
    async def scenario():
        with pytest.raises(PermissionError): await manager.control(row['id'], 'one', {'type':'input','data':'bad'})
        await manager.control(row['id'], 'one', {'type':'take_control'})
        raw = b'\x03\xff\x1b[A'
        await manager.control(row['id'], 'one', {'type':'input','encoding':'base64','data':base64.b64encode(raw).decode()})
        assert base64.b64decode(captured[0]['data']) == raw
        await manager.control(row['id'], 'one', {'type':'resize','cols':9999,'rows':-1})
        assert captured[1] == {'type':'resize','cols':300,'rows':5}
        with pytest.raises(ValueError): await manager.control(row['id'], 'one', {'type':'input','encoding':'base64','data':'not base64!'})
        await manager.control(row['id'], 'two', {'type':'take_control'})
        with pytest.raises(PermissionError): await manager.control(row['id'], 'one', {'type':'input','data':'old writer'})
    asyncio.run(scenario())


def test_stop_never_controls_a_container_with_wrong_ownership(tmp_path):
    container = SimpleNamespace(labels={'awe.terminal':'somebody-else'}, status='running', stop=lambda **kw: pytest.fail('Must not stop an unrelated container'))
    client = SimpleNamespace(containers=SimpleNamespace(get=lambda _:container), close=lambda:None)
    manager = DockerTerminals(settings_for(tmp_path), lambda:client)
    row = row_for(manager)
    with pytest.raises(PermissionError): asyncio.run(manager.stop(row['id']))
    assert row['status'] == 'active'


def test_api_auth_csrf_websocket_origin_replay_and_writer_control(tmp_path):
    settings = settings_for(tmp_path, auth_file=tmp_path/'auth.json')
    manager = DockerTerminals(settings)
    row = row_for(manager, status='stopped')
    output = Path(row['output_dir']); output.mkdir()
    (output/'.awe-terminal.jsonl').write_text(json.dumps({'data':base64.b64encode(b'fixture-output\r\n').decode()})+'\n')
    app = create_app(settings); app.dependency_overrides[get_docker_terminals] = lambda:manager
    with TestClient(app) as client:
        assert client.get('/api/v1/docker/terminals').json()[0]['id'] == row['id']
        assert client.get('/api/v1/docker/terminals/'+row['id']+'/transcript').content == b'fixture-output\r\n'
        assert client.patch('/api/v1/docker/terminals/'+row['id'], json={'label':'Two tabs'}).json()['label'] == 'Two tabs'
        with pytest.raises(WebSocketDisconnect) as rejected:
            with client.websocket_connect('/api/v1/docker/terminals/'+row['id']+'/stream', headers={'origin':'https://foreign.test'}): pass
        assert rejected.value.code == 4403
        with client.websocket_connect('/api/v1/docker/terminals/'+row['id']+'/stream', headers={'origin':'http://testserver'}) as socket:
            packet = socket.receive_json()
            assert packet['writable'] and base64.b64decode(packet['frames'][0]) == b'fixture-output\r\n'
        assert manager.get(row['id'])['status'] == 'stopped'
        assert client.post('/api/v1/docker/terminals', json={'image':'unregistered:latest'}).status_code == 422
        assert client.get('/api/v1/docker/terminals/'+'f'*24).status_code == 404
    secure = TestClient(create_app(settings.model_copy(update={'auth_enabled':True})))
    assert secure.get('/api/v1/docker/terminals').status_code == 401
    assert secure.post('/api/v1/auth/setup', json={'username':'owner','password':'fixture-terminal-password'}).status_code == 201
    assert secure.post('/api/v1/docker/terminals', json={'tool_key':'anything'}).status_code == 403


@pytest.mark.skipif(os.environ.get('AWE_TEST_DOCKER') != '1', reason='Opt-in real Docker PTY test')
def test_real_shell_multiple_containers_resize_interrupt_and_backend_restart(tmp_path):
    binary = tmp_path/'pty-runner'
    source = Path(__file__).resolve().parents[1]/'pty-runner/main.go'
    subprocess.run(['go','build','-o',str(binary),str(source)], check=True, env={**os.environ,'CGO_ENABLED':'0'})
    async def scenario():
        settings = settings_for(tmp_path, pty_runner_path=binary)
        manager = DockerTerminals(settings)
        sessions = []
        async def wait_text(service, sid, text):
            for _ in range(100):
                raw = b''.join(base64.b64decode(frame) for frame in service.output(sid)['frames']).decode(errors='replace')
                if text in raw: return raw
                await asyncio.sleep(.1)
            raise AssertionError(f'{text!r} missing from {raw!r}; state={service.get(sid)!r}')
        try:
            first = await manager.create(image='alpine:3.22', label='First')
            second = await manager.create(image='alpine:3.22', label='Second')
            sessions.extend([first, second])
            assert first['container_id'] != second['container_id']
            manager.writers[first['id']] = 'writer'
            await manager.control(first['id'], 'writer', {'type':'resize','cols':101,'rows':29})
            await manager.control(first['id'], 'writer', {'type':'input','data':"stty size; printf '\\033[31mreal-pty-π\\033[0m\\n'; test -t 0 && echo HAS_TTY\n"})
            result = await wait_text(manager, first['id'], '\r\nHAS_TTY\r\n')
            assert '29 101' in result and '\x1b[31mreal-pty-π' in result
            await manager.control(first['id'], 'writer', {'type':'input','data':'sleep 120\n'})
            await asyncio.sleep(.2)
            await manager.control(first['id'], 'writer', {'type':'input','data':'\x03'})
            await manager.control(first['id'], 'writer', {'type':'input','data':'echo INTERRUPT_OK\n'})
            await wait_text(manager, first['id'], '\r\nINTERRUPT_OK\r\n')
            await manager.shutdown()
            recovered = DockerTerminals(settings); await recovered.start()
            manager = recovered
            await asyncio.sleep(.2)
            assert recovered.get(first['id'])['status'] == 'active'
            recovered.writers[first['id']] = 'writer'
            await recovered.control(first['id'], 'writer', {'type':'input','data':"echo keep >/output/report.txt; mkdir /output/nested; chmod 700 /output/nested; echo nested >/output/nested/report.txt; printf 'AFTER_%s\\n' RESTART\n"})
            await wait_text(recovered, first['id'], 'AFTER_RESTART\r\n')
            await recovered.stop(first['id'])
            assert Path(recovered.get(first['id'])['output_dir'],'report.txt').read_text().strip() == 'keep'
            assert Path(recovered.get(first['id'])['output_dir'],'nested/report.txt').read_text().strip() == 'nested'
            assert recovered.get(second['id'])['status'] == 'active'
            await recovered.delete(first['id'])
            assert not recovered.directory(first['id']).exists()
            recovered.writers[second['id']] = 'writer'
            await recovered.control(second['id'], 'writer', {'type':'input','data':"mkdir /output/private; chmod 700 /output/private; echo saved >/output/private/report.txt; printf 'EXTERNAL_%s\\n' READY\n"})
            await wait_text(recovered, second['id'], 'EXTERNAL_READY\r\n')
            daemon = docker.from_env()
            try: await asyncio.to_thread(daemon.containers.get(second['container_id']).stop, timeout=3)
            finally: daemon.close()
            report = Path(recovered.get(second['id'])['output_dir'])/'private/report.txt'
            assert report.read_text().strip() == 'saved'
            assert report.stat().st_uid == os.getuid()

        finally:
            for session in sessions:
                try: await manager.stop(session['id'])
                except (TerminalNotFound, docker.errors.NotFound): pass
            await manager.shutdown()
    asyncio.run(scenario())


@pytest.mark.skipif(os.environ.get('AWE_TEST_DOCKER') != '1', reason='Opt-in shell-less image test')
def test_real_shellless_image_gets_static_shell_and_keeps_original_tool(tmp_path):
    import io
    import tarfile
    binary = tmp_path/'pty-runner'
    subprocess.run(['go','build','-o',str(binary),str(Path(__file__).resolve().parents[1]/'pty-runner/main.go')], check=True, env={**os.environ,'CGO_ENABLED':'0'})
    source = tmp_path/'tool.go'; source.write_text('package main\nimport "fmt"\nfunc main(){fmt.Println("original-tool-ok")}\n')
    tool = tmp_path/'original-tool'
    subprocess.run(['go','build','-o',str(tool),str(source)], check=True, env={**os.environ,'CGO_ENABLED':'0'})
    context = io.BytesIO()
    with tarfile.open(fileobj=context, mode='w') as archive:
        raw = b'FROM scratch\nCOPY original-tool /original-tool\n'
        info = tarfile.TarInfo('Dockerfile'); info.size=len(raw); archive.addfile(info, io.BytesIO(raw))
        archive.add(tool, arcname='original-tool')
    context.seek(0)
    client = docker.from_env()
    image, _ = client.images.build(fileobj=context, custom_context=True, rm=True, labels={'awe.terminal-test':'true'})
    async def scenario():
        manager = DockerTerminals(settings_for(tmp_path, pty_runner_path=binary))
        row = None
        try:
            row = await manager.create(image=image.id, label='Shell-less fixture')
            assert row['shell_fallback'] is True
            manager.writers[row['id']] = 'writer'
            await manager.control(row['id'], 'writer', {'type':'input','data':'/original-tool; test -t 0 && printf "FALLBACK_%s\\n" OK\n'})
            for _ in range(100):
                text = b''.join(base64.b64decode(frame) for frame in manager.output(row['id'])['frames']).decode(errors='replace')
                if '\r\nFALLBACK_OK\r\n' in text: break
                await asyncio.sleep(.1)
            assert '\r\nFALLBACK_OK\r\n' in text and 'original-tool-ok' in text
        finally:
            if row: await manager.stop(row['id'])
            await manager.shutdown()
    try: asyncio.run(scenario())
    finally:
        client.images.remove(image.id, force=True)
        client.close()
