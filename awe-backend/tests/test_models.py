import json
from pathlib import Path
import pytest
from pydantic import ValidationError
from fastapi.testclient import TestClient
from awe_backend.config import Settings
from awe_backend.main import create_app
from awe_backend.projects import ProjectStore
from awe_backend.schemas import ProjectCreate
from awe_backend.models_store import ModelStore, ModelConflict, ModelNotFound, ModelError
from awe_backend.model_schemas import ModelInput, ModelScene, ModelUpdate

@pytest.fixture
def store(tmp_path):
    projects = ProjectStore(tmp_path)
    project = projects.create(ProjectCreate(name='Architecture', target='https://example.test'))
    return ModelStore(projects.project_dir(project.id))
def scene(text='API service'):
    return {'elements':[{'id':'node-one', 'type':'text', 'x':10, 'y':20, 'width':100, 'height':50, 'text':text}], 'appState':{'scrollX':1, 'zoom':{'value':1}}, 'files':{}}
def update(store, record, **changes):
    values = ModelInput.model_validate(record).model_dump(); values.update(changes)
    return store.update(record['id'], ModelUpdate(**values, expected_revision=record['revision']))

def test_models_search_revision_history_conflicts_and_trash(store):
    first = store.create(ModelInput(title='System', folder='Research/Auth', tags=['auth'], scene=scene()))
    assert store.list('service')[0]['element_count'] == 1
    assert store.list('auth')[0]['folder'] == 'Research/Auth'
    assert not store.list('unmatched')
    second = update(store, first, scene=scene('Authenticated API'))
    with pytest.raises(ModelConflict):
        store.update(first['id'], ModelUpdate(**ModelInput.model_validate(first).model_dump(), expected_revision=first['revision']))
    assert store.version(first['id'], first['revision'])['scene']['elements'][0]['text'] == 'API service'
    restored = store.restore_version(first['id'], first['revision'], second['revision'])
    assert restored['scene'] == first['scene']
    trashed = store.trash(first['id'], restored['revision'])
    with pytest.raises(ModelNotFound): store.get(first['id'])
    assert store.list()[0]['deleted_at']
    live = store.restore(first['id'], trashed['revision'])
    assert live['deleted_at'] is None
    cloned = store.duplicate(live['id'], {'title':'Template', 'is_template':True})
    assert cloned['id'] != live['id'] and cloned['scene'] == live['scene'] and cloned['is_template']
    assert len(store.versions(first['id'])) >= 2

@pytest.mark.parametrize('element', [
    {'id':'bad', 'type':'embeddable'}, {'id':'../path', 'type':'rectangle'},
    {'id':'bad', 'type':'rectangle', 'x':float('nan')},
    {'id':'bad', 'type':'rectangle', 'link':'javascript:alert(1)'},
    {'id':'bad', 'type':'rectangle', 'strokeColor':{'wrong':True}},
])
def test_unsafe_or_invalid_scenes_are_rejected(element):
    with pytest.raises(ValidationError): ModelScene(elements=[element])

def test_import_validation_limits_and_untrusted_assets():
    with pytest.raises(ValidationError): ModelScene(files={'image':{'mimeType':'image/png', 'dataURL':'https://example.test/image'}})
    with pytest.raises(ValidationError): ModelScene(elements=[{'id':'same', 'type':'rectangle'}, {'id':'same', 'type':'rectangle'}])
    with pytest.raises(ValidationError): ModelInput(title=' ')
    with pytest.raises(ValidationError): ModelInput(title='Valid', folder='../outside')
    with pytest.raises(ValidationError): ModelScene(appState={'zoom':{'value':0}})

def test_failed_write_keeps_current_document_and_external_changes_conflict(store, monkeypatch):
    first = store.create(ModelInput(title='Durable', scene=scene()))
    atomic = store._atomic
    def fail_current(path, raw):
        if path == store.documents/(first['id']+'.json'): raise OSError('Disk full')
        return atomic(path, raw)
    monkeypatch.setattr(store, '_atomic', fail_current)
    with pytest.raises(OSError): update(store, first, title='Must not save')
    assert store.get(first['id'])['title'] == 'Durable'
    monkeypatch.setattr(store, '_atomic', atomic)
    path = store.documents/(first['id']+'.json')
    record = json.loads(path.read_text()); record['title'] = 'External change'; path.write_text(json.dumps(record))
    with pytest.raises(ModelConflict):
        store.update(first['id'], ModelUpdate(**ModelInput.model_validate(first).model_dump(), expected_revision=first['revision']))

def test_model_paths_reject_symlinks_and_other_projects(store, tmp_path):
    first = store.create(ModelInput(title='Safe'))
    outside = tmp_path/'outside.json'; outside.write_text('{}')
    path = store.documents/(first['id']+'.json'); path.unlink(); path.symlink_to(outside)
    with pytest.raises(ModelError): store.get(first['id'])
    with pytest.raises(ModelNotFound): store.get('../outside')

def test_model_api_import_export_project_isolation_and_csrf(tmp_path):
    settings = Settings(workspace_dir=tmp_path, auth_enabled=False)
    client = TestClient(create_app(settings))
    project = client.post('/api/v1/projects', json={'name':'Models', 'target':'example.test'}).json()
    other = client.post('/api/v1/projects', json={'name':'Other', 'target':'example.test'}).json()
    base = f"/api/v1/projects/{project['id']}/models"
    created = client.post(base, json={'title':'System', 'scene':scene()})
    assert created.status_code == 201, created.text
    model = created.json()
    assert client.get(base+'/'+model['id']).json()['scene']['elements'][0]['text'] == 'API service'
    assert client.get(base.replace(project['id'], other['id'])+'/'+model['id']).status_code == 404
    exported = client.get(base+'/'+model['id']+'/export')
    assert exported.status_code == 200 and 'attachment;' in exported.headers['content-disposition']
    imported = client.post(base+'/import', files={'upload':('architecture.awe-model.json', exported.content, 'application/json')})
    assert imported.status_code == 201 and imported.json()['id'] != model['id']
    native = client.post(base+'/import', files={'upload':('native.excalidraw', json.dumps({'type':'excalidraw', **scene()}).encode(), 'application/json')})
    assert native.status_code == 201, native.text
    assert client.post(base+'/import', files={'upload':('bad.json', b'{"type":"unrelated"}', 'application/json')}).status_code == 400
    auth = TestClient(create_app(settings.model_copy(update={'auth_enabled':True, 'auth_file':tmp_path/'models-auth.json'})))
    assert auth.get(base).status_code == 401
    assert auth.post('/api/v1/auth/setup', json={'username':'owner', 'password':'model-editor-test-password'}).status_code == 201
    assert auth.post(base, json={'title':'No CSRF'}).status_code == 403


def test_project_export_snapshot_serializes_model_updates(store):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    record = store.create(ModelInput(title='Snapshot'))
    started, finished = Event(), Event()
    def change():
        started.set()
        updated = update(store, record, title='After snapshot')
        finished.set()
        return updated
    with ThreadPoolExecutor(max_workers=1) as executor:
        with store.snapshot():
            task = executor.submit(change)
            assert started.wait(1)
            assert not finished.wait(.05)
            assert json.loads((store.documents/(record['id']+'.json')).read_text())['title'] == 'Snapshot'
        assert task.result(timeout=2)['title'] == 'After snapshot'
