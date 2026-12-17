from fastapi import FastAPI
from fastapi.testclient import TestClient

from awe_backend.auth import AuthService, hash_password
from awe_backend.auth_middleware import AuthenticationMiddleware
from awe_backend.config import Settings
from awe_backend.schemas import ProjectCreate, ScopeConfig
from awe_backend.static_analysis.manager import AnalysisManager
from awe_backend.static_analysis.engine import analyze
from awe_backend.static_analysis.models import AnalysisSettings
from awe_backend.routes.static_analysis import router, manager
from bson import ObjectId


def application(service, auth=False):
    app = FastAPI()
    app.include_router(router, prefix='/api/v1')
    app.dependency_overrides[manager] = lambda: service
    if auth:
        app.add_middleware(AuthenticationMiddleware, auth=AuthService(service.settings), enabled=True)
    return app


def test_api_filters_review_evidence_export_scope_and_project_isolation(tmp_path):
    service = AnalysisManager(Settings(workspace_dir=tmp_path, secret_key='test-key'))
    project = service.projects.create(ProjectCreate(name='Analysis', target='example.test'))
    other = service.projects.create(ProjectCreate(name='Other', target='other.test'))
    base = f'/api/v1/projects/{project.id}/static-analysis'
    store, state, *_ = service.context(project.id)
    secret = 'ghp_' + 'AaBb1234' * 5
    capture = {'_id': ObjectId(), 'request': {'url': 'https://example.test/?q=hello-world&token=private-query'},
               'response': {'headers': {'Content-Type': 'text/html'}, 'body': f'<p>hello-world</p><script>const token="{secret}";</script>'}}
    result = analyze(capture, AnalysisSettings(), 'test-key', lambda _: True)
    store.checkpoint(state['generation'], str(capture['_id']), result)
    identifier = next(i['id'] for i in result['findings'] if i['kind'] == 'reflection')
    with TestClient(application(service)) as client:
        assert client.get(base + '/status').json()['processed'] == 1
        assert client.get(base + '/findings?category=reflections').json()['total'] == 1
        assert client.get(base + '/findings?page=0').status_code == 422
        assert client.get(base + '/findings?page_size=10000').status_code == 422
        assert client.get(f'/api/v1/projects/{other.id}/static-analysis/findings/{identifier}').status_code == 404
        assert client.get('/api/v1/projects/0000000000000000/static-analysis/status').status_code == 404
        reviewed = client.patch(base + f'/findings/{identifier}', json={'status': 'reviewed', 'notes': 'Checked manually'})
        assert reviewed.status_code == 200 and reviewed.json()['notes'] == 'Checked manually'
        assert client.get(base + '/findings?status=reviewed').json()['total'] == 1
        one = client.post(base + f'/findings/{identifier}/evidence')
        two = client.post(base + f'/findings/{identifier}/evidence')
        assert one.status_code == 201 and one.json()['id'] == two.json()['id']
        exported = client.get(base + '/export')
        assert secret in exported.text and 'private-query' in exported.text
        assert '[redacted' not in exported.text
        credentials = client.get(base + '/findings?kind=credential').json()['items']
        assert credentials[0]['details']['value'] == secret
        stored = client.post(base + f'/findings/{credentials[0]["id"]}/evidence').json()
        assert stored['data']['details']['value'] == secret
        assert exported.headers['cache-control'] == 'no-store'
        assert client.put(base + '/settings', json={**AnalysisSettings().model_dump(), 'disabled_rules': ['invalid']}).status_code == 422
        assert client.put(base + '/settings', json={**AnalysisSettings().model_dump(), 'enabled': False}).json()['phase'] == 'paused'
        assert client.post(base + '/reanalyze').json()['processed'] == 0
        # A narrowed scope hides old observations on the very next read.
        store.configure(AnalysisSettings())
        new_state = store.state()
        store.checkpoint(new_state['generation'], str(capture['_id']), result)
        service.projects.put_scope(project.id, ScopeConfig(entries=[{'value': 'other.test', 'entry_type': 'domain', 'in_scope': True}]))
        assert client.get(base + '/findings').json()['total'] == 0
        assert client.get(base + f'/findings/{identifier}').status_code == 404
        assert client.delete(base + '/findings').json()['settings']['enabled'] is False


def test_analysis_requires_session_and_csrf(tmp_path):
    settings = Settings(workspace_dir=tmp_path, auth_file=tmp_path/'auth.json', secret_key='test-key', e2e_username='tester', e2e_password_hash=hash_password('password'))
    service = AnalysisManager(settings)
    project = service.projects.create(ProjectCreate(name='Analysis', target='example.test'))
    base = f'/api/v1/projects/{project.id}/static-analysis'
    with TestClient(application(service, True)) as client:
        assert client.get(base + '/status').status_code == 401
        token, session = AuthService(settings).login('tester', 'password')
        client.cookies.set('awe_session', token)
        client.cookies.set('awe_csrf', session.csrf)
        assert client.get(base + '/status').status_code == 200
        assert client.post(base + '/reanalyze').status_code == 403
        assert client.post(base + '/reanalyze', headers={'X-AWE-CSRF': session.csrf}).status_code == 200
