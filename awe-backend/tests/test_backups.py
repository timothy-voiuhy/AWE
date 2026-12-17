import copy
import hashlib
import json
import os
import shutil
import stat
import subprocess
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from bson import BSON, Binary, Decimal128, ObjectId, json_util
from fastapi.testclient import TestClient
from pymongo import MongoClient

from awe_backend.backups import BackupError, BackupService
from awe_backend.config import Settings
from awe_backend.main import create_app
from awe_backend.projects import ProjectStore
from awe_backend.schemas import ProjectCreate


@pytest.fixture(scope='module')
def mongo():
    name = f'awe-backup-tests-{os.getpid()}'
    try:
        subprocess.run(['docker', 'run', '-d', '--name', name, '--label', 'awe.backup-test=true',
                        '-p', '127.0.0.1::27017', 'mongo:7'], check=True, capture_output=True)
    except (OSError, subprocess.CalledProcessError):
        pytest.skip('Docker with the mongo:7 image is required for backup round-trip tests')
    client = None
    try:
        port = subprocess.check_output(['docker', 'port', name, '27017/tcp'], text=True).strip().split(':')[-1]
        uri = f'mongodb://127.0.0.1:{port}'
        client = MongoClient(uri, serverSelectionTimeoutMS=500)
        for _ in range(60):
            try:
                client.admin.command('ping')
                break
            except Exception:
                time.sleep(.2)
        else:
            pytest.fail('Test MongoDB did not become ready')
        yield client, uri
    finally:
        if client:
            client.close()
        subprocess.run(['docker', 'rm', '-fv', name], capture_output=True)


@pytest.fixture
def backup(tmp_path, mongo):
    client, uri = mongo
    settings = Settings(workspace_dir=tmp_path, mongo_uri=uri,
                        legacy_src_dir=Path(__file__).resolve().parents[2] / 'src')
    service = BackupService(settings, client)
    yield service
    # This client is exclusively the container created by this module fixture.
    for name in client.list_database_names():
        if name not in {'admin', 'config', 'local'}:
            client.drop_database(name)


def inspect(service, archive):
    token, folder = service.allocate()
    shutil.copyfile(archive, folder / 'upload.zip')
    return service.validate(token)


def test_project_portable_round_trip_includes_files_bson_and_owned_captures(backup):
    project = backup.store.create(ProjectCreate(name='Portable project', target='https://example.test'))
    folder = backup.store.project_dir(project.id)
    (folder / 'notes.md').write_text('Keep this note')
    (folder / '.awe-ai-settings.json').write_text(json.dumps({'model': 'example', 'api_key_enc': 'must-not-travel'}))
    (folder / '.awe-sessions.json').write_text(json.dumps([{'id':'ssh-old', 'project_id': project.id, 'project_dir':str(folder), 'status':'active'}]))
    run = folder / '.awe-runs' / 'example'
    run.mkdir(parents=True)
    (run / 'run.json').write_text(json.dumps({'id':'example', 'status':'running', 'output_dir':str(run / 'files')}))
    source_db = backup.project_database(folder)
    capture_id, connection_id = ObjectId(), ObjectId()
    record = {'_id': ObjectId(), 'project_id': project.id, 'path': str(folder / 'file.txt'),
              'decimal': Decimal128('123.456'), 'binary': Binary(b'\x00\x01', subtype=128),
              'time': datetime(2026, 1, 2, tzinfo=timezone.utc), 'capture_id': str(capture_id)}
    backup.client[source_db].results.insert_one(record)
    backup.client[source_db].results.create_index('capture_id', unique=True)
    proxy = backup.client.awe_proxy_traffic
    proxy.traffic.insert_one({'_id':capture_id, 'project_id':project.id, 'host':'example.test'})
    proxy.traffic.insert_one({'project_id':'different-project', 'host':'example.test'})
    proxy.ws_connections.insert_one({'_id':connection_id, 'project_id':project.id, 'host':'example.test'})
    proxy.ws_frames.insert_one({'conn_id':str(connection_id), 'payload':'hello'})
    sse_id=ObjectId()
    proxy.sse_connections.insert_one({'_id':sse_id,'project_id':project.id,'status':'connected','intercept_enabled':True})
    proxy.sse_events.insert_one({'connection_id':str(sse_id),'sequence':1,'data':'retained SSE event'})
    archive, _ = backup.export(project_id=project.id)
    preview = inspect(backup, archive)
    assert preview['kind'] == 'project' and preview['files'] == 5
    imported = backup.import_project(preview['token'], 'Imported copy')
    destination = backup.store.project_dir(imported.id)
    assert imported.id != project.id and imported.name == 'Imported copy'
    assert (destination / 'notes.md').read_text() == 'Keep this note'
    assert 'api_key_enc' not in json.loads((destination / '.awe-ai-settings.json').read_text())
    sessions = json.loads((destination / '.awe-sessions.json').read_text())
    assert sessions[0]['project_id'] == imported.id and sessions[0]['status'] == 'disconnected'
    assert sessions[0]['project_dir'] == str(destination)
    assert json.loads((destination / '.awe-runs/example/run.json').read_text())['output_dir'] == str(destination / '.awe-runs/example/files')
    row = backup.client[backup.project_database(destination)].results.find_one()
    assert row['decimal'] == record['decimal'] and row['binary'] == record['binary']
    assert row['project_id'] == imported.id and row['path'] == str(destination / 'file.txt')
    imported_capture = proxy.traffic.find_one({'project_id': imported.id})
    assert str(imported_capture['_id']) == row['capture_id']
    imported_connection = proxy.ws_connections.find_one({'project_id': imported.id})
    assert proxy.ws_frames.count_documents({'conn_id': str(imported_connection['_id'])}) == 1
    assert proxy.traffic.count_documents({'project_id': imported.id}) == 1
    imported_sse=proxy.sse_connections.find_one({'project_id':imported.id})
    assert imported_sse['status']=='closed' and not imported_sse['intercept_enabled']
    assert proxy.sse_events.find_one({'connection_id':str(imported_sse['_id'])})['data']=='retained SSE event'
    assert backup.client[source_db].results.find_one() is not None


def test_database_backup_restores_bson_indexes_empty_collections_and_removes_extra_collections(backup):
    db = backup.client.awe_fixture
    db.create_collection('empty')
    original = {'_id':ObjectId(), 'value':Decimal128('42.01'), 'key':'unique'}
    db.records.insert_one(original)
    db.records.create_index([('key', 1)], unique=True, name='unique_key')
    archive, _ = backup.export(database=db.name)
    preview = inspect(backup, archive)
    db.records.update_one({}, {'$set':{'value':'changed'}})
    db.extra.insert_one({'unexpected':True})
    with pytest.raises(BackupError, match='approval'):
        backup.restore_database(preview['token'])
    assert db.records.find_one()['value'] == 'changed'
    result = backup.restore_database(preview['token'], True, 'RESTORE')
    assert result['documents'] == 1
    assert db.records.find_one() == original
    assert sorted(db.list_collection_names()) == ['empty', 'records']
    assert db.records.index_information()['unique_key']['unique']
    assert not any(name.startswith(('awe_restore_', 'awe_rollback_')) for name in backup.client.list_database_names())


def test_restore_rolls_back_every_collection_when_commit_fails(backup):
    db = backup.client.awe_fixture
    db.a.insert_one({'_id':1,'value':'backup-a'})
    db.b.insert_one({'_id':1,'value':'backup-b'})
    archive, _ = backup.export(database=db.name)
    preview = inspect(backup, archive)
    db.a.update_one({}, {'$set':{'value':'live-a'}})
    db.b.update_one({}, {'$set':{'value':'live-b'}})
    db.extra.insert_one({'_id':7})
    actual = backup.client
    class Admin:
        failed = False
        def command(self, *args, **kwargs):
            if args[0] == 'renameCollection' and args[1].startswith('awe_restore_') and kwargs['to'] == 'awe_fixture.b' and not self.failed:
                self.failed = True
                raise RuntimeError('Injected rename failure')
            return actual.admin.command(*args, **kwargs)
    class Client:
        admin = Admin()
        def __getitem__(self, key): return actual[key]
        def __getattr__(self, name): return getattr(actual, name)
    backup.client = Client()
    with pytest.raises(RuntimeError, match='Injected'):
        backup.restore_database(preview['token'], True, 'RESTORE')
    assert db.a.find_one()['value'] == 'live-a' and db.b.find_one()['value'] == 'live-b'
    assert db.extra.find_one() == {'_id':7}
    backup.client = actual


@pytest.mark.parametrize('path', ['../escape', '/tmp/escape', 'files/../../escape', 'files\\escape', 'files//duplicate'])
def test_archive_rejects_unsafe_paths_before_restoring(backup, path):
    token, folder = backup.allocate()
    with zipfile.ZipFile(folder / 'upload.zip', 'w') as archive:
        archive.writestr(path, 'bad')
    with pytest.raises(BackupError): backup.validate(token)
    assert not folder.exists()


def test_archive_rejects_symbolic_links_and_unknown_versions(backup):
    token, folder = backup.allocate()
    with zipfile.ZipFile(folder / 'upload.zip', 'w') as archive:
        info = zipfile.ZipInfo('files/link')
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(info, '/etc/passwd')
    with pytest.raises(BackupError): backup.validate(token)
    token, folder = backup.allocate()
    with zipfile.ZipFile(folder / 'upload.zip', 'w') as archive:
        archive.writestr('manifest.json', json.dumps({'format':'awe-backup', 'version':99, 'kind':'database'}))
    with pytest.raises(BackupError, match='version'): backup.validate(token)


def test_checksum_and_bson_damage_rejected_before_database_changes(backup):
    backup.client.awe_fixture.rows.insert_one({'_id':1})
    archive, _ = backup.export(database='awe_fixture')
    for valid_hash in [False, True]:
        token, folder = backup.allocate()
        with zipfile.ZipFile(archive) as original, zipfile.ZipFile(folder / 'upload.zip','w') as damaged:
            manifest = json_util.loads(original.read('manifest.json'))
            entry = manifest['collections'][0]
            content = b'not bson'
            entry['size'] = len(content)
            if valid_hash: entry['sha256'] = hashlib.sha256(content).hexdigest()
            damaged.writestr(entry['path'],content)
            damaged.writestr('manifest.json',json_util.dumps(manifest))
        with pytest.raises(BackupError): backup.validate(token)
        assert backup.client.awe_fixture.rows.find_one() == {'_id':1}


def test_database_names_cannot_target_system_or_recovery_databases(backup):
    for name in ['admin','config','local','awe_restore_123','../bad']:
        with pytest.raises(BackupError): backup.export(database=name)


def test_backup_routes_require_authentication_and_csrf(tmp_path):
    settings = Settings(workspace_dir=tmp_path, auth_file=tmp_path/'account.json', secret_key='a-test-secret-long-enough')
    app = create_app(settings)
    client = TestClient(app)
    assert client.get('/api/v1/database/backup').status_code == 401
    assert client.post('/api/v1/backups/inspect').status_code == 401
    account = client.post('/api/v1/auth/setup',json={'username':'owner','password':'a-long-test-password'})
    assert account.status_code == 201
    assert client.post('/api/v1/projects/import',json={'token':'a'*32}).status_code == 403
    assert client.post('/api/v1/database/restore',json={'token':'a'*32}).status_code == 403


def test_project_and_database_api_round_trip_with_download_and_upload(backup):
    settings = backup.settings.model_copy(update={'auth_enabled':False, 'browser_proxy_enabled':False})
    client = TestClient(create_app(settings))
    source = client.post('/api/v1/projects', json={'name':'API export', 'target':'https://example.test'}).json()
    folder = settings.workspace_dir / source['id']
    (folder / 'notes.md').write_text('Transferred through HTTP')
    database = backup.project_database(folder)
    backup.client[database].results.insert_one({'_id':ObjectId(), 'value': Decimal128('9.12')})
    exported = client.get(f'/api/v1/projects/{source["id"]}/export')
    assert exported.status_code == 200, exported.text
    assert 'attachment' in exported.headers['content-disposition']
    inspected = client.post('/api/v1/backups/inspect', files={'upload':('project.awe.zip',exported.content,'application/zip')})
    assert inspected.status_code == 200, inspected.text
    imported = client.post('/api/v1/projects/import',json={'token':inspected.json()['token'], 'name':'HTTP copy'})
    assert imported.status_code == 201, imported.text
    assert (settings.workspace_dir / imported.json()['id'] / 'notes.md').read_text() == 'Transferred through HTTP'
    assert client.post('/api/v1/projects/import', json={'token':inspected.json()['token']}).status_code == 400
    exported_db = client.get('/api/v1/database/backup',params={'database':database})
    assert exported_db.status_code == 200, exported_db.text
    preview = client.post('/api/v1/backups/inspect',files={'upload':('database.awe.zip', exported_db.content)}).json()
    backup.client[database].results.insert_one({'_id':'extra', 'result_key':'extra'})
    denied = client.post('/api/v1/database/restore',json={'token':preview['token']})
    assert denied.status_code == 400
    assert backup.client[database].results.count_documents({}) == 2
    restored = client.post('/api/v1/database/restore',json={'token':preview['token'],'replace':True,'confirmation':'RESTORE'})
    assert restored.status_code == 200, restored.text
    assert backup.client[database].results.count_documents({}) == 1
    preview = client.post('/api/v1/backups/inspect',files={'upload':('database.awe.zip', exported_db.content)}).json()
    assert client.delete('/api/v1/backups/'+preview['token']).status_code == 204
    assert not (backup.root / preview['token']).exists()


def test_restore_api_pauses_capture_and_resumes_it_after_restore(backup):
    from awe_backend.routes import backups as routes
    settings = backup.settings.model_copy(update={'auth_enabled':False})
    backup.client.awe_fixture.records.insert_one({'_id':1})
    archive, _ = backup.export(database='awe_fixture')
    preview = inspect(backup, archive)
    calls=[]
    class Control:
        def _rpc(self, command):
            calls.append(command)
            return {'ok':True}
    original=routes.get_proxy_control
    routes.get_proxy_control=lambda settings:SimpleNamespace(_client=Control())
    try:
        client=TestClient(create_app(settings))
        response=client.post('/api/v1/database/restore',json={'token':preview['token'],'replace':True,'confirmation':'RESTORE'})
        assert response.status_code == 200, response.text
        assert calls == [{'action':'maintenance','enabled':True},{'action':'maintenance','enabled':False}]
    finally:
        routes.get_proxy_control=original


@pytest.mark.asyncio
async def test_capture_maintenance_disconnects_streams_flushes_writers_and_rejects_new_connections():
    import asyncio
    from proxy.server import ProxyServer
    log=[]
    proxy=ProxyServer.__new__(ProxyServer)
    proxy._maintenance=False
    class Writer:
        def __init__(self,name): self.name=name
        def flush(self): log.append(self.name)
    proxy._traffic=Writer('traffic')
    proxy._ws_store=Writer('websocket')
    proxy._sse_store=Writer('sse')
    async def live_stream():
        try: await asyncio.Event().wait()
        finally: log.append('disconnected')
    task=asyncio.create_task(live_stream())
    await asyncio.sleep(0)
    proxy._tasks={task}
    await proxy.maintenance(True)
    assert task.cancelled()
    assert log == ['disconnected','traffic','websocket','sse']
    server=await asyncio.start_server(proxy._handle_connection,'127.0.0.1',0)
    reader,writer=await asyncio.open_connection('127.0.0.1',server.sockets[0].getsockname()[1])
    assert await asyncio.wait_for(reader.read(),2)==b''
    writer.close();await writer.wait_closed()
    server.close();await server.wait_closed()
    await proxy.maintenance(False)
    assert proxy._maintenance is False


def test_capture_writer_barriers_flush_without_opening_a_database():
    from proxy._traffic import TrafficStore
    from proxy._ws_store import WSStore
    for constructor in (TrafficStore,WSStore):
        writer=constructor()
        try: writer.flush(timeout=2)
        finally: writer.shutdown()


def test_backup_operation_status_is_cleared_even_on_failure():
    from awe_backend.routes.backups import operation, backup_status
    assert backup_status() == {'busy':False,'operations':[]}
    with pytest.raises(RuntimeError):
        with operation('Restoring databases'):
            assert backup_status() == {'busy':True,'operations':['Restoring databases']}
            raise RuntimeError('fail')
    assert backup_status() == {'busy':False,'operations':[]}


def test_rename_with_lost_acknowledgement_retains_original_data_and_mapping(backup):
    from pymongo.errors import AutoReconnect
    db=backup.client.awe_fixture
    db.rows.insert_one({'_id':1,'value':'backup'})
    archive,_=backup.export(database=db.name)
    preview=inspect(backup,archive)
    db.rows.update_one({}, {'$set':{'value':'original-live'}})
    actual=backup.client
    class Admin:
        failed=False
        def command(self,*args,**kwargs):
            result=actual.admin.command(*args,**kwargs)
            if args[0]=='renameCollection' and args[1]=='awe_fixture.rows' and not self.failed:
                self.failed=True
                raise AutoReconnect('Reply lost after server committed rename')
            return result
    class Client:
        admin=Admin()
        def __getitem__(self,key):return actual[key]
        def __getattr__(self,key):return getattr(actual,key)
    backup.client=Client()
    with pytest.raises(BackupError,match='Recovery data retained'):
        backup.restore_database(preview['token'],True,'RESTORE')
    token=preview['token']
    assert actual['awe_rollback_'+token].r0.find_one()['value']=='original-live'
    journal=json.loads((backup.directory(token)/'recovery.json').read_text())
    assert journal['originals']==[{'database':'awe_fixture','collection':'rows','saved_as':'r0'}]
    with pytest.raises(BackupError,match='retained recovery'):
        backup.restore_database(token,True,'RESTORE')
    backup.client=actual


def test_workspace_lock_rejects_concurrent_workers_and_releases_after_failure(backup):
    other=BackupService(backup.settings,backup.client)
    with pytest.raises(RuntimeError):
        with backup.exclusive():
            with backup.exclusive():
                with pytest.raises(BackupError,match='in progress'):
                    with other.exclusive(): pass
            raise RuntimeError('simulated operation failure')
    with other.exclusive(): pass


def test_backup_checks_active_docker_runs_in_the_affected_project(tmp_path, monkeypatch):
    from awe_backend.routes import backups as routes
    from fastapi import HTTPException
    settings = Settings(workspace_dir=tmp_path)
    row = SimpleNamespace(id='active-run', status='running', result={'project_dir':str(tmp_path / 'alpha')})
    monkeypatch.setattr(routes, 'get_intruder_job_manager', lambda settings: SimpleNamespace(list=lambda pid: []))
    monkeypatch.setattr(routes, 'get_docker_operation_manager', lambda settings: SimpleNamespace(recent_tool_runs=lambda limit: [row], get=lambda id: row))
    with pytest.raises(HTTPException, match='Docker tool runs'):
        routes.ensure_idle(settings, 'alpha')
    with pytest.raises(HTTPException, match='Docker tool runs'):
        routes.ensure_idle(settings)
    routes.ensure_idle(settings, 'beta')
    row.status = 'completed'
    routes.ensure_idle(settings, 'alpha')


def test_project_transfer_keeps_notebook_links_attachments_history_and_trash(backup):
    from awe_backend.notebook import NotebookStore
    from awe_backend.notebook_schemas import NoteCreate, NoteUpdate
    project = backup.store.create(ProjectCreate(name='Notebook transfer', target='https://example.test'))
    store = NotebookStore(backup.store.project_dir(project.id))
    attachment = store.upload('evidence.txt', b'Notebook attachment')
    source = store.create(NoteCreate(title='Source', content='Original'))
    target = store.create(NoteCreate(title='Target', folder='Research', content=f"[[Source]]\n[Evidence](../{attachment['path']})"))
    updated = store.update(source['id'], NoteUpdate(title='Source', content='Updated', expected_revision=source['revision']))
    store.trash(source['id'], updated['revision'])
    archive, _ = backup.export(project_id=project.id)
    preview = inspect(backup, archive)
    imported = backup.import_project(preview['token'], 'Transferred notebook')
    restored = NotebookStore(backup.store.project_dir(imported.id))
    assert restored.get(target['id'])['content'] == target['content']
    assert restored.get(source['id'], True)['deleted_at']
    assert len(restored.versions(source['id'])) == 2
    assert restored.attachment(attachment['id'])[0].read_bytes() == b'Notebook attachment'
    restored.restore(source['id'])
    summary = next(note for note in restored.index()['notes'] if note['id'] == source['id'])
    assert summary['backlinks'] == [target['id']]


def test_system_models_history_trash_images_and_project_references_travel_with_project(backup):
    from awe_backend.models_store import ModelStore
    from awe_backend.model_schemas import ModelInput, ModelUpdate
    project = backup.store.create(ProjectCreate(name='Modeled project', target='example.test'))
    store = ModelStore(backup.store.project_dir(project.id))
    source_db = backup.project_database(backup.store.project_dir(project.id))
    capture_id = ObjectId()
    backup.client.awe_proxy_traffic.traffic.insert_one({'_id':capture_id, 'project_id':project.id, 'host':'example.test'})
    backup.client[source_db].results.insert_one({'project_id':project.id, 'capture_id':str(capture_id)})
    model = store.create(ModelInput(title='Authentication', scene={'elements':[
        {'id':'api', 'type':'rectangle', 'x':0, 'y':0, 'width':120, 'height':80,
         'link':f'/projects/{project.id}/sitemap?request={capture_id}',
         'customData':{'awe':{'confidence':'observed', 'reference':{'kind':'request', 'id':str(capture_id), 'label':'GET /login'}}}}
    ], 'files':{'image-one':{'id':'image-one', 'mimeType':'image/png', 'dataURL':'data:image/png;base64,aGVsbG8='}}}))
    original_revision = model['revision']
    model = store.update(model['id'], ModelUpdate(**{**ModelInput.model_validate(model).model_dump(), 'description':'Tracked revision', 'expected_revision':model['revision']}))
    trashed = store.trash(model['id'], model['revision'])
    archive, _ = backup.export(project_id=project.id)
    imported = backup.import_project(inspect(backup, archive)['token'], 'Model copy')
    copied = ModelStore(backup.store.project_dir(imported.id))
    current = copied.get(model['id'], True)
    assert current['deleted_at'] and current['description'] == 'Tracked revision'
    assert current['scene']['files'] == model['scene']['files']
    imported_capture = backup.client.awe_proxy_traffic.traffic.find_one({'project_id':imported.id})
    element = current['scene']['elements'][0]
    assert element['customData']['awe']['reference']['id'] == str(imported_capture['_id'])
    assert element['link'] == f"/projects/{imported.id}/sitemap?request={imported_capture['_id']}"
    assert copied.version(model['id'], original_revision)['title'] == 'Authentication'
    assert copied.restore(model['id'], current['revision'])['deleted_at'] is None
    assert store.get(model['id'], True)['revision'] == trashed['revision']


def test_service_networks_layout_membership_and_capture_provenance_travel_with_project(backup):
    from awe_backend.graph_store import InvestigationStore
    from awe_backend.service_networks import ServiceNetworkInput
    from awe_backend.routes.service_networks import _new_row
    from awe_backend.schemas import GraphEntity
    project = backup.store.create(ProjectCreate(name='Service graphs', target='example.test'))
    directory = backup.store.project_dir(project.id)
    store = InvestigationStore(directory)
    capture = ObjectId()
    backup.client.awe_proxy_traffic.traffic.insert_one({'_id': capture, 'project_id': project.id, 'host': 'login.example.test'})
    row = _new_row(project.id, ServiceNetworkInput(name='Identity', membership={'hosts': ['login.example.test'], 'excluded_hosts': ['old.example.test']}))
    row = row.model_copy(update={'preferences': {'positions': {'service:' + row.id: {'x': 41, 'y': 72}}, 'view': {'magnifierEnabled': True}}, 'entity_ids': ['manual:service-fact']})
    store.create_record(row, [GraphEntity(id='manual:service-fact', kind='endpoint', label='/login', value='https://login.example.test/login', source='imported', provenance=[{'source': 'capture', 'source_id': str(capture), 'project_id': project.id}])])
    archive, _ = backup.export(project_id=project.id)
    imported = backup.import_project(inspect(backup, archive)['token'], 'Service graph copy')
    copied = InvestigationStore(backup.store.project_dir(imported.id))
    restored = copied.get(imported.id, row.id)
    assert restored.kind == 'service' and restored.name == 'Identity'
    assert restored.membership.hosts == ['login.example.test'] and restored.membership.excluded_hosts == ['old.example.test']
    assert restored.preferences == row.preferences
    new_capture = backup.client.awe_proxy_traffic.traffic.find_one({'project_id': imported.id})
    assert copied.entities(restored)[0].provenance == [{'source': 'capture', 'source_id': str(new_capture['_id']), 'project_id': imported.id}]
    assert store.get(project.id, row.id).project_id == project.id
