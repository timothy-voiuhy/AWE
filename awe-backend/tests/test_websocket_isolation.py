import re
from types import SimpleNamespace

from bson import ObjectId
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pymongo.errors import ServerSelectionTimeoutError
import pytest

from awe_backend.projects import ProjectStore
from awe_backend.routes.dependencies import get_project_store, get_repository_factory
from awe_backend.routes.testing import router
from awe_backend.schemas import ProjectCreate, ScopeConfig, ScopeEntry


def matches(doc, query):
    for key, value in query.items():
        if key == '$or':
            if not any(matches(doc, clause) for clause in value):
                return False
        elif isinstance(value, dict) and '$exists' in value:
            if (key in doc) != value['$exists']:
                return False
        elif isinstance(value, dict) and '$regex' in value:
            if not re.search(value['$regex'], doc.get(key, ''), re.I):
                return False
        elif doc.get(key) != value:
            return False
    return True


class Cursor(list):
    def sort(self, key, direction):
        return Cursor(sorted(self, key=lambda doc: doc[key], reverse=direction == -1))

    def limit(self, count):
        return Cursor(self[:count])


class Collection:
    def __init__(self):
        self.rows = []
        self.queries = []

    def find(self, query):
        self.queries.append(query)
        return Cursor(doc for doc in self.rows if matches(doc, query))

    def find_one(self, query):
        return next(iter(self.find(query)), None)


@pytest.fixture
def captures(tmp_path):
    store = ProjectStore(tmp_path)
    # Identical targets must never override explicit project ownership.
    alpha, beta = [store.create(ProjectCreate(name=name, target='https://example.test')) for name in ('Alpha', 'Beta')]
    database = SimpleNamespace(ws_connections=Collection(), ws_frames=Collection())

    def add(project_id=None, host='example.test', url='', path='/socket', legacy=False):
        identifier = ObjectId()
        row = dict(_id=identifier, project_id=project_id, host=host, url=url, path=path,
                   opened_at=str(identifier), closed_at=None, frame_count=1)
        if legacy:
            row.pop('project_id')
            row.pop('url')
        database.ws_connections.rows.append(row)
        database.ws_frames.rows.append(dict(_id=ObjectId(), conn_id=str(identifier), direction='client_to_server',
                                           opcode_name='text', payload_text='hello', payload_len=5, timestamp='2026-12-10'))
        return str(identifier)

    app = FastAPI()
    app.include_router(router, prefix='/api/v1')
    app.dependency_overrides[get_project_store] = lambda: store
    app.dependency_overrides[get_repository_factory] = lambda: SimpleNamespace(websocket_db=lambda: database)
    with TestClient(app) as client:
        yield SimpleNamespace(client=client, store=store, alpha=alpha.id, beta=beta.id, db=database, add=add)


def test_lists_and_frames_enforce_ownership_even_for_shared_targets(captures):
    c = captures
    alpha = c.add(c.alpha)
    beta = c.add(c.beta)
    # Explicitly owned third-party connections still belong to their project.
    third_party = c.add(c.alpha, host='third-party.test')
    unmarked = c.add()
    legacy = c.add(legacy=True)
    outside = c.add(host='other.test')
    for project_id, own, foreign in [(c.alpha, {alpha, third_party}, beta), (c.beta, {beta}, alpha)]:
        base = f'/api/v1/projects/{project_id}/websockets'
        response = c.client.get(base)
        assert response.status_code == 200
        assert {row['id'] for row in response.json()} == own | {unmarked, legacy}
        for identifier in own | {unmarked, legacy}:
            frames = c.client.get(f'{base}/{identifier}/frames')
            assert frames.status_code == 200
            assert [row['conn_id'] for row in frames.json()] == [identifier]
        for identifier in [foreign, outside, str(ObjectId()), 'invalid']:
            c.db.ws_frames.queries.clear()
            assert c.client.get(f'{base}/{identifier}/frames').status_code == 404
            assert c.db.ws_frames.queries == []


def test_unmarked_captures_respect_url_scope_before_applying_limit(captures):
    c = captures
    c.store.put_scope(c.alpha, ScopeConfig(entries=[ScopeEntry(value='http://example.test:8080/allowed', entry_type='url')]))
    allowed = c.add(url='ws://example.test:8080/allowed/socket')
    c.add(url='ws://example.test:8080/elsewhere')
    c.add(url='wss://example.test:8080/allowed/socket')
    c.add(url='ws://example.test:9090/allowed/socket')
    base = f'/api/v1/projects/{c.alpha}/websockets'
    assert [row['id'] for row in c.client.get(base, params={'limit': 1}).json()] == [allowed]
    assert c.client.get(f'{base}/{allowed}/frames').status_code == 200
    for row in c.db.ws_connections.rows[1:]:
        assert c.client.get(f'{base}/{row["_id"]}/frames').status_code == 404


def test_unmarked_subdomains_and_exclusions_follow_project_scope(captures):
    c = captures
    root = c.add()
    subdomain = c.add(host='sub.example.test', url='wss://sub.example.test/socket')
    c.add(host='blocked.example.test', url='wss://blocked.example.test/socket')
    c.store.put_scope(c.alpha, ScopeConfig(entries=[ScopeEntry(value='example.test'), ScopeEntry(value='blocked.example.test', in_scope=False)]))
    base = f'/api/v1/projects/{c.alpha}/websockets'
    assert {row['id'] for row in c.client.get(base).json()} == {root, subdomain}
    c.store.put_scope(c.alpha, ScopeConfig(include_subdomains=False))
    assert [row['id'] for row in c.client.get(base).json()] == [root]


def test_missing_projects_and_database_errors(captures, monkeypatch):
    c = captures
    connection = c.add(c.alpha)
    for suffix in ['', f'/{connection}/frames']:
        assert c.client.get(f'/api/v1/projects/missing/websockets{suffix}').status_code == 404
    def unavailable(*args):
        raise ServerSelectionTimeoutError('offline')
    monkeypatch.setattr(c.db.ws_connections, 'find', unavailable)
    for suffix in ['', f'/{connection}/frames']:
        assert c.client.get(f'/api/v1/projects/{c.alpha}/websockets{suffix}').status_code == 503
