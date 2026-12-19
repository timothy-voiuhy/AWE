from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
from types import SimpleNamespace

from bson import ObjectId
from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest
from pydantic import ValidationError

from awe_backend.auth import AuthService, hash_password
from awe_backend.auth_middleware import AuthenticationMiddleware
from awe_backend.collaborator import (Capacity, CollaboratorStore, Conflict, CorrelationInput, EventBatch,
                                      CorrelationUpdate, EventReview, ImportedEvent, ProviderInput, ProviderUpdate, Retention)
from awe_backend.config import Settings
from awe_backend.projects import ProjectStore
from awe_backend.routes.collaborator import router
from awe_backend.routes.dependencies import get_project_store, get_repository_factory
from awe_backend.schemas import ProjectCreate


def event(identifier='event-1', **changes):
    return {**dict(external_id=identifier, external_reference='reference-1', protocol='dns',
                occurred_at='2026-12-18T10:00:00Z', summary='Saved DNS observation', request='query\r\n'), **changes}


def batch(*events):
    return EventBatch(events=list(events) or [event()])


def correlation(provider='manual', reference='reference-1', **changes):
    return CorrelationInput(provider_id=provider, external_reference=reference, label='Source reference', **changes)


@pytest.fixture
def inbox(tmp_path):
    return CollaboratorStore(tmp_path)


def test_atomic_idempotent_import_and_conflicting_provider_ids(inbox):
    first = inbox.ingest('manual', batch(event()))
    assert first['inserted'] == 1
    revision = inbox.status()['activity_revision']
    assert inbox.ingest('manual', batch(event()))['duplicates'] == 1
    assert inbox.status()['activity_revision'] == revision
    changed = event(); changed['summary'] = 'Conflicting evidence'
    with pytest.raises(Conflict):
        inbox.ingest('manual', batch(event('new'), changed))
    assert inbox.status()['total'] == 1  # New row and activity change rolled back too.
    assert inbox.status()['activity_revision'] == revision
    second = inbox.save_provider(ProviderInput(name='Custom provider'))
    assert inbox.ingest(second['id'], batch(event()))['inserted'] == 1
    reopened = CollaboratorStore(inbox.directory)
    assert reopened.status()['total'] == 2
    assert reopened.get(first['ids'][0])['request'] == 'query\r\n'


def test_concurrent_retries_insert_one_observation(inbox):
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: CollaboratorStore(inbox.directory).ingest('manual', batch()), range(8)))
    assert sum(row['inserted'] for row in results) == 1
    assert sum(row['duplicates'] for row in results) == 7


def test_exact_provider_correlation_and_late_registration(inbox):
    one = inbox.ingest('manual', batch(event()))['ids'][0]
    second = inbox.save_provider(ProviderInput(name='Second'))
    two = inbox.ingest(second['id'], batch(event()))['ids'][0]
    root = inbox.save_correlation(correlation(endpoint='https://example.test/app?q=original'))
    assert inbox.get(one)['correlation']['endpoint'].endswith('?q=original')
    assert inbox.get(two)['correlation'] is None
    assert inbox.get(one)['revision'] == 2
    assert inbox.correlations()[0]['interaction_count'] == 1
    inbox.ingest('manual', batch(event('case-sensitive', external_reference='Reference-1')))
    assert inbox.status()['unmatched'] == 2
    with pytest.raises(Conflict):
        inbox.save_correlation(correlation())
    review = EventReview(expected_revision=2, status='reviewed', notes='Checked', correlation_id='')
    assert inbox.review(one, review)['correlation_id'] == ''
    assert inbox.get(one)['attribution_locked']
    with pytest.raises(Conflict):
        inbox.review(one, review)
    with pytest.raises(Conflict):
        inbox.review(two, EventReview(expected_revision=1, status='new', correlation_id=root['id']))
    with pytest.raises(Conflict):
        inbox.save_correlation(CorrelationUpdate(**{**correlation().model_dump(), 'external_reference': 'changed'}, expected_revision=1), root['id'])


@pytest.mark.parametrize('changes', [dict(endpoint='javascript:alert(1)'), dict(endpoint='https://user:password@example.test/'),
                                      dict(external_reference=' ref '), dict(external_reference='ref\x00value')])
def test_invalid_correlation_sources_are_rejected(changes):
    with pytest.raises(ValidationError):
        CorrelationInput(**{**correlation().model_dump(), **changes})


def test_filters_paging_and_safe_literal_search(inbox):
    records = [event(f'event-{i}', summary=f'Observation {i} %_literal', protocol='http' if i % 2 else 'dns') for i in range(65)]
    inbox.ingest('manual', batch(*records))
    page = inbox.listing(page=2, page_size=50)
    assert page['total'] == 65 and len(page['items']) == 15
    assert 'request' not in page['items'][0] and 'details' not in page['items'][0]
    assert inbox.listing(protocol='http')['total'] == 32
    assert inbox.listing(search='%_literal')['total'] == 65
    assert inbox.listing(search="' OR 1=1 --")['total'] == 0
    assert inbox.listing(unmatched=True)['total'] == 65
    assert inbox.listing(full=True)['items'][0]['request'] == 'query\r\n'


def test_provider_disable_revision_capacity_and_retention(inbox, monkeypatch):
    provider = inbox.providers()[0]
    disabled = ProviderUpdate(name='Manual imports', enabled=False, expected_revision=provider['revision'])
    inbox.save_provider(disabled, 'manual')
    with pytest.raises(Conflict):
        inbox.ingest('manual', batch())
    with pytest.raises(Conflict):
        inbox.save_provider(disabled, 'manual')
    inbox.save_provider(ProviderUpdate(name='Manual imports', enabled=True, expected_revision=2), 'manual')
    monkeypatch.setattr('awe_backend.collaborator.MAX_EVENTS', 1)
    with pytest.raises(Capacity):
        inbox.ingest('manual', batch(event('one'), event('two')))
    assert inbox.status()['total'] == 0
    identifier = inbox.ingest('manual', batch())['ids'][0]
    with inbox.connect() as db:
        db.execute('UPDATE interactions SET received_at=?', ((datetime.now(timezone.utc) - timedelta(days=91)).isoformat(),))
    assert inbox.status()['expired'] == 1
    assert inbox.configure(Retention(retention_days=120, expected_revision=1))['expired'] == 0
    with pytest.raises(Conflict):
        inbox.prune(1)
    assert inbox.prune(2)['deleted'] == 0
    inbox.configure(Retention(retention_days=90, expected_revision=2))
    assert inbox.prune(3)['deleted'] == 1
    with pytest.raises(KeyError):
        inbox.get(identifier)


@pytest.mark.parametrize('changes', [dict(occurred_at='2026-01-01T00:00:00'), dict(protocol='unknown'),
                                      dict(external_id=' bad '), dict(external_reference='line\nline'),
                                      dict(request='a' * 32769), dict(details={'invalid': float('nan')}),
                                      dict(details={'too_large': 'x' * 65536})])
def test_event_validation_rejects_invalid_or_unbounded_evidence(changes):
    original = event(); original.update(changes)
    with pytest.raises(ValidationError):
        ImportedEvent(**original)


def application(tmp_path, auth=False):
    settings = Settings(workspace_dir=tmp_path, auth_file=tmp_path / 'auth.json', secret_key='test-key',
                        e2e_username='tester', e2e_password_hash=hash_password('password'))
    projects = ProjectStore(tmp_path)
    project = projects.create(ProjectCreate(name='Inbox', target='example.test'))
    other = projects.create(ProjectCreate(name='Other', target='other.test'))
    app = FastAPI(); app.include_router(router, prefix='/api/v1')
    app.dependency_overrides[get_project_store] = lambda: projects
    capture_id = ObjectId()
    class Traffic:
        def find_one(self, query, projection=None):
            return {'_id': capture_id} if query == {'_id': capture_id, 'project_id': project.id} else None
    app.dependency_overrides[get_repository_factory] = lambda: SimpleNamespace(traffic=lambda: Traffic())
    if auth:
        app.add_middleware(AuthenticationMiddleware, auth=AuthService(settings), enabled=True)
    return app, settings, projects, project.id, other.id, str(capture_id)


def test_api_project_ownership_evidence_exports_and_revision_conflicts(tmp_path):
    app, settings, projects, project, other, capture = application(tmp_path)
    base = f'/api/v1/projects/{project}/collaborator'
    with TestClient(app) as client:
        assert client.get(base + '/capabilities').json()['version'] == 1
        registered = client.post(base + '/correlations', json={**correlation().model_dump(), 'capture_id': capture})
        assert registered.status_code == 201
        assert client.post(f'/api/v1/projects/{other}/collaborator/correlations', json={**correlation().model_dump(), 'capture_id': capture}).status_code == 422
        assert client.post(base + '/correlations', json={**correlation(reference='another').model_dump(), 'service_network_id': 'missing'}).status_code == 422
        imported = client.post(base + '/providers/manual/interactions', json=batch().model_dump(mode='json'))
        assert imported.status_code == 200
        identifier = imported.json()['ids'][0]
        assert client.get(f'/api/v1/projects/{other}/collaborator/interactions/{identifier}').status_code == 404
        assert client.get('/api/v1/projects/invalid/collaborator/status').status_code == 404
        assert client.get(base + '/interactions?page=0').status_code == 422
        assert client.get(base + '/interactions?protocol=garbage').status_code == 422
        review = client.patch(base + '/interactions/' + identifier, json={'expected_revision': 1, 'status': 'reviewed', 'notes': 'Evidence checked'})
        assert review.status_code == 200 and review.json()['notes'] == 'Evidence checked'
        assert client.patch(base + '/interactions/' + identifier, json={'expected_revision': 1, 'status': 'dismissed'}).status_code == 409
        assert client.get(base + '/interactions?review_status=reviewed').json()['total'] == 1
        one = client.post(base + f'/interactions/{identifier}/evidence').json()
        two = client.post(base + f'/interactions/{identifier}/evidence').json()
        assert one['id'] == two['id']
        assert one['data']['request'] == 'query\r\n' and one['source_type'] == 'collaborator'
        exported = client.get(base + '/export')
        assert exported.headers['cache-control'] == 'no-store'
        assert exported.json()['items'][0]['notes'] == 'Evidence checked'
        assert exported.json()['correlations'][0]['capture_id'] == capture
        assert client.delete(base + f'/interactions/{identifier}?expected_revision=1').status_code == 409
        assert client.delete(base + f'/interactions/{identifier}?expected_revision=2').status_code == 204


def test_authenticated_import_requires_session_and_csrf(tmp_path):
    app, settings, _, project, *_ = application(tmp_path, auth=True)
    base = f'/api/v1/projects/{project}/collaborator'
    with TestClient(app) as client:
        assert client.get(base + '/status').status_code == 401
        token, session = AuthService(settings).login('tester', 'password')
        client.cookies.set('awe_session', token); client.cookies.set('awe_csrf', session.csrf)
        assert client.get(base + '/status').status_code == 200
        assert client.post(base + '/providers/manual/interactions', json=batch().model_dump(mode='json')).status_code == 403
        assert client.post(base + '/providers/manual/interactions', json=batch().model_dump(mode='json'), headers={'X-AWE-CSRF': session.csrf}).status_code == 200


def test_backup_reference_remapping_preserves_original_event_and_review(inbox):
    original = '0123456789abcdef01234567'
    replacement = ObjectId()
    source = inbox.save_correlation(correlation(capture_id=original))
    identifier = inbox.ingest('manual', batch())['ids'][0]
    inbox.review(identifier, EventReview(expected_revision=1, status='reviewed', notes='Saved triage'))
    inbox.restore_references({original: replacement})
    assert inbox.get(identifier)['correlation']['capture_id'] == str(replacement)
    assert inbox.get(identifier)['notes'] == 'Saved triage'
    assert inbox.get(identifier)['request'] == 'query\r\n'
    inbox.restore_references({})
    assert inbox.get(identifier)['correlation']['capture_id'] == ''
    assert inbox.correlations()[0]['id'] == source['id']
