import asyncio
import os
from types import SimpleNamespace
import uuid
import httpx

from bson import ObjectId
from pymongo import MongoClient
import pytest

from awe_backend.config import Settings
from awe_backend.schemas import ProjectCreate, ScopeConfig
from awe_backend.static_analysis.manager import AnalysisManager, capture_query
from awe_backend.static_analysis.models import AnalysisSettings, Review
from proxy._scope import ProjectScope


@pytest.fixture
def mongo_collection():
    uri = os.getenv('AWE_ANALYSIS_TEST_MONGO_URI')
    if not uri:
        pytest.skip('Set AWE_ANALYSIS_TEST_MONGO_URI to run isolated real-MongoDB integration checks')
    client = MongoClient(uri, serverSelectionTimeoutMS=2000)
    client.admin.command('ping')
    database = 'awe_static_analysis_test_' + uuid.uuid4().hex
    try:
        yield client[database].captures
    finally:
        client.drop_database(database)
        client.close()


def document(project_id=None, host='example.test', body='hello-world', path='/', **extra):
    return {'_id': ObjectId(), 'project_id': project_id, 'host': host, 'request': {'url': f'https://{host}{path}?q=hello-world'},
            'response': {'headers': {'Content-Type': 'text/html'}, 'body': body}, **extra}


def test_host_prefilter_supports_normalized_wildcards_urls_idna_and_regex(mongo_collection):
    cases = [('example.test', {}, 'sub.example.test'), ('example.test', {'entries': [{'value': 'api-*.example.test', 'entry_type': 'wildcard'}]}, 'api-one.example.test'),
             ('bücher.test', {}, 'xn--bcher-kva.test'), ('example.test', {'entries': [{'value': 'https://other.test/private', 'entry_type': 'url'}]}, 'other.test'),
             ('example.test', {'entries': [{'value': '^api\\.test$', 'entry_type': 'regex'}]}, 'api.test')]
    for target, scope, host in cases:
        mongo_collection.delete_many({})
        mongo_collection.insert_one(document(host=host))
        assert mongo_collection.count_documents(capture_query('project', ProjectScope(target, scope))) == 1


def test_real_captures_scope_ownership_backlog_recovery_and_reanalysis(tmp_path, mongo_collection):
    settings = Settings(workspace_dir=tmp_path, secret_key='integration-key')
    service = AnalysisManager(settings)
    service.factory = SimpleNamespace(traffic=lambda: mongo_collection)
    project = service.projects.create(ProjectCreate(name='Analysis', target='example.test'))
    service.projects.put_scope(project.id, ScopeConfig(entries=[{'value': 'https://example.test/private', 'entry_type': 'url', 'in_scope': False}]))
    docs = [document(project.id), document(project.id, 'outside.test'), document('another-project'), document(), document(project.id, path='/private')]
    mongo_collection.insert_many(docs)
    for _ in docs:
        service.step(project.id)
    store = service.context(project.id)[0]
    assert store.state()['processed'] == 2
    assert store.state()['skipped'] == 2
    assert all(i['count'] == 2 for i in store.listing()['items'])
    # Restart resumes at the persisted cursor without double-counting.
    restarted = AnalysisManager(settings)
    restarted.factory = service.factory
    assert not restarted.step(project.id)
    reflection = next(i for i in store.listing()['items'] if i['kind'] == 'reflection')
    store.review(reflection['id'], Review(status='reviewed', notes='Retain on re-analysis'))
    store.reset()
    for _ in docs:
        restarted.step(project.id)
    assert store.get(reflection['id'])['count'] == 2
    assert store.get(reflection['id'])['notes'] == 'Retain on re-analysis'


def test_scope_change_during_analysis_discards_stale_result(tmp_path, mongo_collection, monkeypatch):
    import awe_backend.static_analysis.manager as module
    service = AnalysisManager(Settings(workspace_dir=tmp_path))
    service.factory = SimpleNamespace(traffic=lambda: mongo_collection)
    project = service.projects.create(ProjectCreate(name='Analysis', target='example.test'))
    mongo_collection.insert_one(document(project.id))
    original = module.analyze
    def change_scope(*args, **kwargs):
        data = original(*args, **kwargs)
        service.projects.put_scope(project.id, ScopeConfig(entries=[{'value': 'outside.test', 'entry_type': 'domain'}]))
        return data
    monkeypatch.setattr(module, 'analyze', change_scope)
    assert not service.step(project.id)
    store = service.context(project.id)[0]
    assert store.count() == 0 and store.state()['cursor'] == ''


@pytest.mark.asyncio
async def test_worker_runs_without_visiting_page_and_pause_resume_shutdown(tmp_path, mongo_collection):
    service = AnalysisManager(Settings(workspace_dir=tmp_path))
    service.factory = SimpleNamespace(traffic=lambda: mongo_collection)
    project = service.projects.create(ProjectCreate(name='Analysis', target='example.test'))
    store = service.context(project.id)[0]
    store.configure(AnalysisSettings(delay_ms=250, enabled=False))
    mongo_collection.insert_one(document(project.id))
    service.start()
    try:
        await asyncio.sleep(1.1)
        assert store.state()['processed'] == 0
        store.configure(AnalysisSettings(delay_ms=250))
        for _ in range(60):
            if store.state()['processed'] == 1:
                break
            await asyncio.sleep(.1)
        assert store.state()['processed'] == 1
        assert service.status(project.id)['worker_running']
        from test_static_analysis_api import application
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=application(service)), base_url='http://test') as api:
            base = f'/api/v1/projects/{project.id}/static-analysis'
            response = await api.get(base + '/findings?category=reflections')
            assert response.status_code == 200 and response.json()['total'] == 1
            observation = response.json()['items'][0]
            detail = (await api.get(base + '/findings/' + observation['id'])).json()
            assert detail['evidence'][0]['capture_id'] == store.state()['last_capture']
            assert (await api.post(base + '/findings/' + observation['id'] + '/evidence')).status_code == 201
        store.reset(clear=True)
        await asyncio.sleep(2.1)
        assert store.count() == 0
    finally:
        await service.shutdown()
    assert service.task is None


def test_unavailable_capture_store_is_visible_without_advancing_cursor(tmp_path):
    service = AnalysisManager(Settings(workspace_dir=tmp_path))
    project = service.projects.create(ProjectCreate(name='Analysis', target='example.test'))
    def unavailable():
        raise ConnectionError('sensitive error must not leak')
    service.factory = SimpleNamespace(traffic=unavailable)
    assert not service.step(project.id)
    state = service.context(project.id)[0].state()
    assert state['cursor'] == '' and 'ConnectionError' in state['last_error']
    assert 'sensitive error' not in state['last_error']


def test_version_upgrade_reprocesses_masked_results_and_preserves_matching_reviews(tmp_path):
    import hashlib
    import json
    from awe_backend.static_analysis.engine import analyze
    from awe_backend.static_analysis.store import AnalysisStore
    service = AnalysisManager(Settings(workspace_dir=tmp_path, secret_key='migration-key'))
    project = service.projects.create(ProjectCreate(name='Upgrade', target='https://example.test'))
    scope = service.projects.get_scope(project.id).model_dump(mode='json')
    old_hash = hashlib.sha256(json.dumps([project.target, scope, '1'], sort_keys=True).encode()).hexdigest()
    store = AnalysisStore(service.projects.project_dir(project.id))
    state = store.synchronize(old_hash)
    capture = document(project.id, body='<p>hello-world</p>')
    original = analyze(capture, AnalysisSettings(), 'migration-key', lambda _: True)
    old = json.loads(json.dumps(original))
    # Simulate old data format for migration testing
    for item in old['findings']:
        item['url'] = 'https://example.test/?q=placeholder'
        for evidence in item['evidence']:
            evidence['snippet'] = 'placeholder'
    store.checkpoint(state['generation'], str(capture['_id']), old)
    identifier = next(item['id'] for item in original['findings'] if item['kind'] == 'reflection')
    store.review(identifier, Review(status='reviewed', notes='Keep my review'))
    store.configure(AnalysisSettings(enabled=False))
    current_store, current_state, *_ = service.context(project.id)
    assert current_state['generation'] != state['generation'] and current_state['cursor'] == ''
    assert current_state['settings']['enabled'] is False
    current_store.configure(AnalysisSettings())
    current_store.checkpoint(current_state['generation'], str(capture['_id']), original)
    restored = current_store.get(identifier)
    assert restored['notes'] == 'Keep my review' and restored['status'] == 'reviewed'
    assert restored['url'] == capture['request']['url']
