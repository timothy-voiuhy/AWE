import json
import socket
import time
from unittest.mock import patch

from bson import ObjectId
import pytest

from awe_backend.service_hosts import service_endpoint
from awe_backend.static_analysis.context import Context
from awe_backend.static_analysis.engine import analyze
from awe_backend.static_analysis.models import AnalysisSettings
from awe_backend.static_analysis.store import AnalysisStore
from awe_backend.static_analysis.technology import detect
from awe_backend.technology import TechnologyBatch, technology_graph
from awe_backend.routes import graph
from awe_backend.schemas import TransformManifest
from test_service_networks import workspace, create, bundle


@pytest.fixture(autouse=True)
def no_capture_database(monkeypatch):
    from awe_backend.repositories import LegacyRepositoryFactory
    from unittest.mock import MagicMock
    captures = MagicMock()
    captures.find.return_value.sort.return_value.limit.return_value.max_time_ms.return_value = []
    monkeypatch.setattr(LegacyRepositoryFactory, 'traffic', lambda _: captures)


def capture(url, body='', headers=None, referer='', status=200, extra_request=None):
    return {'_id': ObjectId(), 'request': {'url': url, 'method': 'GET', 'headers': {'Referer': referer} if referer else {}, **(extra_request or {})},
            'response': {'status_code': status, 'headers': {'Content-Type': 'text/html', **(headers or {})}, 'body': body}}


def save(store, *captures):
    for item in captures:
        result = analyze(item, AnalysisSettings(), 'key', lambda _: True)
        assert store.checkpoint(store.state()['generation'], str(item['_id']), result)


def entry(client, project, row, url, **options):
    response = client.post(f"/api/v1/projects/{project['id']}/service-networks/{row['id']}/entry-points",
        json={'targets': [{'kind': 'url', 'value': url, 'surface': 'sitemap', 'source_id': 'fixture-request'}], **options})
    assert response.status_code == 200, response.text
    return response.json()


def analysis_store(client, project, tmp_path):
    response = client.get(f"/api/v1/projects/{project['id']}/static-analysis/status")
    assert response.status_code == 200, response.text
    return AnalysisStore(tmp_path / project['id'])


def test_endpoint_identity_preserves_origins_paths_and_rejects_unsafe_inputs():
    assert service_endpoint('HTTPS://APP.Example.test:443/shop?q=one#view') == 'https://app.example.test/shop'
    assert service_endpoint('http://[2001:db8::1]:8080/a') == 'http://[2001:db8::1]:8080/a'
    for value in ['https://user:pass@example.test/', 'file:///tmp/a', 'example.test/a', 'https://example.test:bad/', 'https://example.test/a\nb']:
        with pytest.raises(ValueError): service_endpoint(value)


def test_passive_technology_signatures_detect_versions_and_do_not_execute_or_fetch(monkeypatch):
    monkeypatch.setattr(socket, 'create_connection', lambda *a, **k: pytest.fail('Technology detection must not connect'))
    item = capture('https://app.example.test/shop', '<meta name="generator" content="WordPress 6.4"><script src="/jquery-3.7.1.min.js"></script>', {'Server': 'nginx/1.24.0'})
    result = analyze(item, AnalysisSettings(), 'k', lambda _: True)
    technologies = {f['details']['name']: f['details'] for f in result['findings'] if f['kind'] == 'technology'}
    assert technologies['nginx']['version'] == '1.24.0'
    assert technologies['WordPress']['version'] == '6.4'
    assert technologies['jQuery']['version'] == '3.7.1'
    plain = analyze(capture('https://example.test/', 'We mention WordPress, React, nginx and Cloudflare.'), AnalysisSettings(), 'k', lambda _: True)
    assert not any(f['kind'] == 'technology' for f in plain['findings'])
    disabled = analyze(item, AnalysisSettings(disabled_rules=['technology', 'service-discovery']), 'k', lambda _: True)
    assert disabled['service_facts'] is None and not any(f['kind'] == 'technology' for f in disabled['findings'])


def test_compatible_matcher_bounds_regex_and_distinguishes_implied_technologies():
    ctx = Context(capture('https://example.test/', 'a' * 10000 + '!'), 'k', 20000, lambda _: True)
    ctx.disabled = set()
    start = time.monotonic()
    assert not detect(ctx, {'Pathological': {'html': '(a+)+$'}})
    assert time.monotonic() - start < .5
    assert any('timed out' in message for message in ctx.warnings)
    ctx = Context(capture('https://example.test/', '<meta name="generator" content="Example 2.1">'), 'k', 20000, lambda _: True)
    found = detect(ctx, {'Example': {'meta': {'generator': r'^Example ([\d.]+)\;version:\1'}, 'implies': 'Runtime'}, 'Runtime': {}})
    assert next(item for item in found if item['name'] == 'Example')['version'] == '2.1'
    assert next(item for item in found if item['name'] == 'Runtime')['implied'] is True


def test_entry_points_build_isolated_dependency_graphs_from_saved_traffic(workspace, tmp_path):
    client, project, _, source = workspace
    store = analysis_store(client, project, tmp_path)
    save(store,
         capture('https://portal.example.test/shop', '<script src="https://cdn.example.test/shop.js"></script><a href="https://unrelated.test/">Elsewhere</a>', {'Server': 'nginx/1.24.0'}),
         capture('https://api.example.test/orders', referer='https://portal.example.test/shop'),
         capture('https://auth.example.test/login', headers={'Location': 'https://auth.example.test/done'}, referer='https://api.example.test/orders', status=302),
         capture('https://portal.example.test/account', headers={'X-Powered-By': 'Next.js'}),
         capture('https://accounts.example.test/profile', referer='https://portal.example.test/account'),
         capture('https://unrelated.example.test/other'))
    shop = create(client, project, 'Shop', hosts=[])
    account = create(client, project, 'Account', hosts=[])
    shop = entry(client, project, shop, 'https://portal.example.test/shop')
    account = entry(client, project, account, 'https://portal.example.test/account')
    a = bundle(client, project, shop)
    b = bundle(client, project, account)
    urls = lambda data: {item['data'].get('url') for item in data['entities'] if item['kind'] == 'endpoint'}
    assert {'https://portal.example.test/shop', 'https://api.example.test/orders', 'https://auth.example.test/login', 'https://auth.example.test/done', 'https://cdn.example.test/shop.js'} <= urls(a)
    assert 'https://accounts.example.test/profile' not in urls(a)
    assert 'https://unrelated.test/' not in urls(a) and 'https://unrelated.example.test/other' not in urls(a)
    assert 'https://api.example.test/orders' not in urls(b)
    assert 'https://accounts.example.test/profile' in urls(b)
    assert any(item['label'] == 'nginx 1.24.0' and item['kind'] == 'tech' for item in a['entities'])
    assert not any(item['label'] == 'Next.js' for item in a['entities'])
    declared = next(item for item in a['entities'] if item['data'].get('url') == 'https://cdn.example.test/shop.js')
    assert declared['data']['observed'] is False
    assert a['discovery']['observed_endpoints'] == 3
    assert any(edge['kind'] == 'requested_from' and edge['provenance'][0]['capture_id'] for edge in a['relationships'])
    assert any(edge['kind'] == 'entry_point' for edge in a['relationships'])
    # Graph reads do not write membership revisions, and restarts keep the facts.
    assert bundle(client, project, shop)['revision'] == a['revision']
    assert AnalysisStore(tmp_path / project['id']).service_stats()['endpoints'] == 6


def test_path_boundaries_exclusions_late_requests_and_ambiguous_origin_are_respected(workspace, tmp_path):
    client, project, _, _ = workspace
    store = analysis_store(client, project, tmp_path)
    save(store, capture('https://example.test/app'), capture('https://example.test/app/child'), capture('https://example.test/application'),
         capture('https://api.example.test/no-attribution', extra_request={'headers': {'Origin': 'https://example.test'}}))
    row = entry(client, project, create(client, project, hosts=[]), 'https://example.test/app')
    urls = lambda: {item['data'].get('url') for item in bundle(client, project, row)['entities'] if item['kind'] == 'endpoint'}
    assert 'https://example.test/app/child' in urls()
    assert 'https://example.test/application' not in urls() and 'https://api.example.test/no-attribution' not in urls()
    save(store, capture('https://api.example.test/new', referer='https://example.test/app'), capture('https://internal.example.test/leaf', referer='https://api.example.test/new'))
    assert 'https://internal.example.test/leaf' in urls()
    data = bundle(client, project, row)
    node = next(item for item in data['entities'] if item['kind'] == 'endpoint' and item['data'].get('url') == 'https://api.example.test/new')
    base = f"/api/v1/projects/{project['id']}/service-networks/{row['id']}"
    assert client.post(base + '/members', json={'action': 'exclude', 'entity_ids': [node['id']]}).status_code == 200
    assert 'https://api.example.test/new' not in urls() and 'https://internal.example.test/leaf' not in urls()
    assert client.post(base + '/members', json={'action': 'restore'}).status_code == 200
    assert 'https://internal.example.test/leaf' in urls()


def test_provider_contract_merges_evidence_keeps_versions_and_is_idempotent(workspace, tmp_path):
    client, project, other, _ = workspace
    store = analysis_store(client, project, tmp_path)
    save(store, capture('https://example.test/app', headers={'Server': 'nginx/1.24.0'}))
    row = entry(client, project, create(client, project, hosts=[]), 'https://example.test/app')
    path = f"/api/v1/projects/{project['id']}/static-analysis/technology-outputs"
    payload = {'source': 'my-custom-tool', 'source_id': 'run-1', 'observations': [{'name': 'nginx', 'version': '1.24.0', 'url': 'https://example.test/app', 'confidence': .8, 'categories': ['Web servers']}]}
    assert client.post(path, json=payload).json()['changed'] == 1
    assert client.post(path, json=payload).json()['changed'] == 0
    data = bundle(client, project, row)
    tech = [item for item in data['entities'] if item['kind'] == 'tech' and item['label'] == 'nginx 1.24.0']
    assert len(tech) == 1
    assert {'awe-passive', 'my-custom-tool'} <= set(tech[0]['data']['providers'])
    payload['observations'][0]['version'] = '1.25.0'
    assert client.post(path, json=payload).status_code == 200
    assert len([item for item in bundle(client, project, row)['entities'] if item['kind'] == 'tech']) == 2
    assert client.get(path.replace(project['id'], other['id'])).json()['total'] == 0
    payload['observations'][0]['confidence'] = float('inf')
    with pytest.raises(ValueError): TechnologyBatch.model_validate(payload)


def test_existing_transform_technology_arrays_and_custom_outputs_use_same_contract(workspace, tmp_path):
    client, project, _, _ = workspace
    analysis_store(client, project, tmp_path)
    row = create(client, project, hosts=['example.test'])
    manifest = TransformManifest(id='fixture:technology', tool_key='fixture-tech', display_name='Fixture technology', output_types=['technology'])
    parsed = [{'url': 'https://example.test/app', 'technologies': ['nginx 1.24.0', 'WordPress 6.4']}]
    graph._ingest_graph_results(project['id'], tmp_path / project['id'], row['id'], 'example.test', lambda _: None, manifest, parsed, 'service:' + row['id'], 'fixture-job')
    data = bundle(client, project, row)
    assert {'nginx 1.24.0', 'WordPress 6.4'} <= {item['label'] for item in data['entities'] if item['kind'] == 'tech'}
    assert AnalysisStore(tmp_path / project['id']).technology_outputs()['total'] == 2
    assert all(edge['kind'] == 'uses_tech' for edge in data['relationships'] if edge['source'] == 'transform')


def test_metadata_backfill_is_idempotent_and_full_analysis_upgrades_it_without_double_counting(tmp_path):
    store = AnalysisStore(tmp_path)
    state = store.synchronize('fixture')
    item = capture('https://example.test/app', '<script src="/bundle.js"></script>', referer='https://example.test/')
    metadata = {**item, 'response': {**item['response'], 'body': ''}}
    store.index_service_metadata(state['generation'], [metadata])
    store.index_service_metadata(state['generation'], [metadata])
    assert store.state()['cursor'] == ''
    with store.connect() as db:
        assert json.loads(db.execute('SELECT payload FROM service_endpoints').fetchone()[0])['count'] == 1
        assert json.loads(db.execute('SELECT payload FROM service_links').fetchone()[0])['count'] == 1
    save(store, item)
    with store.connect() as db:
        assert json.loads(db.execute('SELECT payload FROM service_endpoints').fetchone()[0])['count'] == 1
        links = [json.loads(row[0]) for row in db.execute('SELECT payload FROM service_links')]
        assert len(links) == 2 and all(edge['count'] == 1 for edge in links)
    assert store.state()['cursor'] == str(item['_id'])


def test_discovery_capture_references_are_remapped_for_project_imports(tmp_path):
    store = AnalysisStore(tmp_path)
    store.synchronize('scope')
    one = capture('https://example.test/app')
    two = capture('https://example.test/child', referer='https://example.test/app')
    save(store, one, two)
    replacement = str(ObjectId())
    store.restore_references({str(two['_id']): replacement})
    with store.connect() as db:
        endpoints = [json.loads(row[0]) for row in db.execute('SELECT payload FROM service_endpoints')]
        assert len(endpoints) == 1 and endpoints[0]['capture_ids'] == [replacement]
        assert json.loads(db.execute('SELECT payload FROM service_links').fetchone()[0])['capture_ids'] == [replacement]
        assert db.execute('SELECT id FROM service_captures').fetchone()[0] == replacement
    assert not store.state()['settings']['enabled']


def test_backfill_only_reads_project_capture_metadata_and_enforces_scope(workspace, tmp_path):
    from types import SimpleNamespace
    from unittest.mock import MagicMock
    from awe_backend.service_backfill import backfill_entry_points
    from awe_backend.static_analysis.manager import analysis_manager
    from awe_backend.config import get_settings
    client, project, _, _ = workspace
    service = analysis_manager(client.app.dependency_overrides[get_settings]())
    service.context(project['id'])
    rows = [dict(capture('https://example.test/app'), project_id=project['id'], host='example.test'),
            dict(capture('https://example.test/another'), project_id='another-project', host='example.test'),
            dict(capture('https://outside.test/'), project_id=project['id'], host='outside.test')]
    collection = MagicMock()
    collection.find.return_value.sort.return_value.limit.return_value.max_time_ms.return_value = rows
    backfill_entry_points(project['id'], SimpleNamespace(traffic=lambda: collection), service)
    projection = collection.find.call_args.args[1]
    assert not any('body' in key for key in projection)
    assert service.context(project['id'])[0].service_stats()['endpoints'] == 1


def test_custom_technology_result_round_trips_and_retains_endpoint_identity(tmp_path):
    from containers.results.models import TechnologyResult, result_from_dict
    from awe_backend.technology import adapt_technology_output
    from dataclasses import asdict
    one = TechnologyResult(name='nginx', version='1.24.0', url='https://example.test/app?one=1', evidence=[{'field': 'header', 'value': 'nginx/1.24.0'}])
    two = TechnologyResult(name='NGINX', version='1.24.0', url='https://example.test/app?two=2', categories=['Web servers'], confidence=.95)
    assert one.key == two.key
    other = TechnologyResult(name='nginx', version='1.24.0', url='https://example.test/another-service')
    assert one.key != other.key
    one.merge(two)
    assert one.confidence == .95 and one.categories == ['Web servers']
    restored = result_from_dict('technology', asdict(one), ['custom'])
    assert isinstance(restored, TechnologyResult) and restored.sources == ['custom']
    observation = adapt_technology_output(asdict(restored))[0]
    assert observation.evidence[0]['field'] == 'header'
    from containers.parsers.whatweb import parse_whatweb
    (tmp_path / 'whatweb_results.json').write_text(json.dumps([{'target': 'https://example.test/', 'plugins': {'WordPress': {'version': ['6.4']}, 'PHP': [{'version': ['8.2']}]}}]))
    assert set(parse_whatweb(str(tmp_path))[0].technologies) == {'WordPress 6.4', 'PHP 8.2'}


def test_automatic_service_export_import_keeps_the_snapshot_without_the_source_capture_index(workspace, tmp_path):
    client, project, other, _ = workspace
    store = analysis_store(client, project, tmp_path)
    save(store, capture('https://example.test/app', headers={'Server': 'nginx/1.24.0'}),
         capture('https://api.example.test/data', referer='https://example.test/app'))
    row = entry(client, project, create(client, project, hosts=[]), 'https://example.test/app')
    base = f"/api/v1/projects/{project['id']}/service-networks/{row['id']}"
    response = client.get(base + '/export')
    assert response.status_code == 200, response.text
    imported = client.post(f"/api/v1/projects/{other['id']}/service-networks/import", json=response.json())
    assert imported.status_code == 201, imported.text
    snapshot = bundle(client, other, imported.json())
    assert {'https://api.example.test/data', 'nginx 1.24.0'} <= {item['label'] for item in snapshot['entities']}
    assert any(edge['kind'] == 'requested_from' for edge in snapshot['relationships'])
