from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from awe_backend.config import Settings, get_settings
from awe_backend.projects import ProjectStore
from awe_backend.result_scope import ResultScope, host_url
from awe_backend.routes.dependencies import get_project_store, get_repository_factory
from awe_backend.routes.results import router
from awe_backend.schemas import ProjectCreate, ScopeConfig, StoredResult

SOURCE = Path(__file__).resolve().parents[2] / 'src'


def row(category='http', key='key', **data):
    return StoredResult(id=key, session_id='one', tool_run_id='run', category=category, result_key=key, data=data)


def matcher(entries=None, include_subdomains=True, target='https://example.test'):
    return ResultScope(target, ScopeConfig(entries=entries or [], include_subdomains=include_subdomains), SOURCE)


def rule(value, entry_type='domain', in_scope=True):
    return dict(value=value, entry_type=entry_type, in_scope=in_scope)


@pytest.mark.parametrize(('record', 'expected'), [
    (row(url='https://example.test/'), True),
    (row(url='https://api.example.test/'), True),
    (row(url='https://example.test.evil.test/'), False),
    (row('subdomain', domain='api.example.test', ip_addresses=['198.51.100.4']), True),
    (row('dns', name='outside.test', record_type='CNAME', value='example.test'), False),
    (row('dns', name='example.test', record_type='A', value='198.51.100.4'), True),
    (row('portscan', host='api.example.test', port=8443), True),
    (row('technology', name='nginx', url='https://example.test/'), True),
    (row('params', name='url', endpoint='https://other.test/'), False),
    (row('osint', result_type='github_endpoint', value='https://github.test/project', related_host='example.test'), False),
    (row('wordlist', word='example.test'), None),
    (row('technology', name='nginx'), None),
    (row('osint', value='Example organization', related_host='example.test'), None),
    (row(url='not a URL', host='example.test'), None),
    (row(url='https://user:password@example.test/'), None),
    (row(url='javascript:alert(1)'), None),
])
def test_result_subjects_use_the_asset_not_dns_answers_or_provenance(record, expected):
    assert matcher().classify(record) is expected


def test_all_scope_rule_types_and_exclusion_priority():
    domain = matcher([rule('example.test'), rule('private.example.test', in_scope=False)], include_subdomains=False)
    assert domain.classify(row('subdomain', domain='example.test')) is True
    assert domain.classify(row('subdomain', domain='child.example.test')) is False
    assert domain.classify(row(url='https://child.private.example.test/')) is False
    wildcard = matcher([rule('*.example.test', 'wildcard')], include_subdomains=False)
    assert wildcard.classify(row('subdomain', domain='deep.api.example.test')) is True
    assert wildcard.classify(row('subdomain', domain='example.test')) is True
    regex = matcher([rule(r'^(api|app)\.example\.test$', 'regex'), rule(r'^app\.', 'regex', False)])
    assert regex.classify(row(url='https://api.example.test/')) is True
    assert regex.classify(row(url='https://app.example.test/')) is False


def test_url_rules_and_fuzz_paths_preserve_scheme_port_and_query():
    policy = matcher([rule('https://example.test:8443/api/', 'url'), rule('https://example.test:8443/api/private', 'url', False)])
    assert policy.classify(row(url='https://example.test:8443/api/user')) is True
    assert policy.classify(row('fuzz', url='https://example.test:8443/', path='/api/private/key')) is False
    assert policy.classify(row('fuzz', url='https://example.test:8443/', path='/api/user')) is True
    assert policy.classify(row(url='http://example.test:8443/api/user')) is False
    assert policy.classify(row(url='https://example.test/api/user')) is False
    assert policy.classify(row('subdomain', domain='example.test')) is None
    assert policy.classify(row('portscan', host='example.test', port=8443)) is None
    assert policy.classify(row('subdomain', domain='other.test')) is False
    query = matcher([rule('https://example.test/api?mode=one', 'url')])
    assert query.classify(row(url='https://example.test/api?mode=one&x=2')) is True
    assert query.classify(row(url='https://example.test/api/child?mode=one')) is False


def test_ip_literals_and_invalid_scope_do_not_break_result_loading():
    ipv6 = matcher(target='https://[2001:db8::1]')
    assert ipv6.classify(row('portscan', host='2001:db8::1', port=8443)) is True
    assert ipv6.classify(row('portscan', host='2001:db8::2', port=8443)) is False
    assert host_url('example.test:invalid') is None
    assert host_url('not a host') is None
    assert matcher([rule('[', 'regex')]).classify(row(url='https://example.test/')) is None
    assert matcher([rule('https://[', 'url')]).classify(row(url='https://example.test/')) is None


def test_project_and_session_api_apply_current_scope_after_merging_without_mutating_records(tmp_path):
    settings = Settings(workspace_dir=tmp_path, legacy_src_dir=SOURCE)
    projects = ProjectStore(tmp_path)
    project = projects.create(ProjectCreate(name='Results scope', target='https://example.test'))
    rows = [row(key='inside', url='https://example.test/api').model_dump(), row(key='outside', url='https://outside.test/').model_dump(),
            row('wordlist', key='word', word='example.test').model_dump()]
    rows[1]['in_scope'] = True  # Stored/tool-provided flags must never override current rules.
    duplicate = {**rows[0], 'id': 'duplicate', 'sources': ['second-tool']}
    class Repository:
        def get_results_project(self, category=None): return [*rows, duplicate]
        def get_reviewed_keys(self, category): return {'inside'} if category == 'http' else set()
        def get_session(self, session): return {'id': session} if session == 'one' else None
        def get_results(self, session, category=None, limit=1000): return rows[:limit]
    app = FastAPI(); app.include_router(router, prefix='/api/v1')
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_project_store] = lambda: projects
    app.dependency_overrides[get_repository_factory] = lambda: lambda _: Repository()
    base = f'/api/v1/projects/{project.id}'
    with TestClient(app) as client:
        listing = client.get(base + '/results').json()
        assert {item['result_key']: item['in_scope'] for item in listing} == {'inside': True, 'outside': False, 'word': None}
        assert listing[0]['sources'] == ['second-tool'] and listing[0]['reviewed']
        projects.put_scope(project.id, ScopeConfig(entries=[rule('outside.test')]))
        listing = client.get(base + '/sessions/one/results').json()
        assert {item['result_key']: item['in_scope'] for item in listing} == {'inside': False, 'outside': True, 'word': None}
        assert rows[1]['in_scope'] is True
        assert client.get(base + '/sessions/missing/results').status_code == 404
        assert client.get('/api/v1/projects/invalid/results').status_code == 404
