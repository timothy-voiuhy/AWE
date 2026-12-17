from concurrent.futures import ThreadPoolExecutor
import json
from unittest.mock import Mock, patch

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from awe_backend.config import Settings
from awe_backend.graph_store import GraphRevisionError, InvestigationStore
from awe_backend.main import create_app
from awe_backend.schemas import GraphEntity, GraphRelationship, InvestigationCreate, NetworkEdge, NetworkGraph, NetworkNode, ServiceMembership, TransformManifest
from awe_backend.service_hosts import service_host
from awe_backend.service_networks import ServiceNetworkDocument, ServiceNetworkIngest, ServiceNetworkInput, project_service
from awe_backend.routes import graph


def inventory():
    return NetworkGraph(nodes=[
        NetworkNode(id='target:example.test', kind='target', label='example.test'),
        NetworkNode(id='subdomain:login.example.test', kind='subdomain', label='login.example.test', data={'domain': 'login.example.test'}),
        NetworkNode(id='subdomain:billing.example.test', kind='subdomain', label='billing.example.test', data={'domain': 'billing.example.test'}),
        NetworkNode(id='tech:nginx', kind='tech', label='nginx'),
        NetworkNode(id='tech:postgres', kind='tech', label='PostgreSQL'),
        NetworkNode(id='port:login:443', kind='port', label='443/tcp', data={'host': 'login.example.test', 'port': 443}),
        NetworkNode(id='endpoint:login', kind='endpoint', label='/oauth', data={'url': 'https://login.example.test/oauth'}),
        NetworkNode(id='endpoint:billing', kind='endpoint', label='/pay', data={'url': 'https://billing.example.test/pay'}),
    ], edges=[NetworkEdge(source_id=a, target_id=b, kind=kind) for a, b, kind in [
        ('target:example.test', 'subdomain:login.example.test', 'has_subdomain'),
        ('target:example.test', 'subdomain:billing.example.test', 'has_subdomain'),
        ('subdomain:login.example.test', 'tech:nginx', 'uses_tech'),
        ('subdomain:billing.example.test', 'tech:nginx', 'uses_tech'),
        ('subdomain:billing.example.test', 'tech:postgres', 'uses_tech'),
        ('subdomain:login.example.test', 'port:login:443', 'has_port'),
        ('subdomain:login.example.test', 'endpoint:login', 'serves'),
        ('subdomain:billing.example.test', 'endpoint:billing', 'serves'),
        # Even an outgoing edge from shared technology must not bridge services.
        ('tech:nginx', 'subdomain:billing.example.test', 'used_by'),
    ]])


@pytest.fixture
def workspace(tmp_path):
    client = TestClient(create_app(Settings(workspace_dir=tmp_path, auth_enabled=False)))
    project = client.post('/api/v1/projects', json={'name': 'Services', 'target': 'example.test'}).json()
    other = client.post('/api/v1/projects', json={'name': 'Other', 'target': 'other.test'}).json()
    with patch.object(graph, '_network_graph', return_value=inventory()) as source:
        yield client, project, other, source


def create(client, project, name='Identity', **membership):
    response = client.post(f"/api/v1/projects/{project['id']}/service-networks", json={'name': name, 'membership': {'hosts': ['login.example.test'], **membership}})
    assert response.status_code == 201, response.text
    return response.json()


def bundle(client, project, row):
    response = client.get(f"/api/v1/projects/{project['id']}/investigations/{row['id']}/graph")
    assert response.status_code == 200, response.text
    return response.json()


def test_independent_membership_shared_technology_and_default_overview(workspace):
    client, project, _, _ = workspace
    first = create(client, project)
    second = create(client, project, 'Billing', hosts=['billing.example.test'])
    a, b = bundle(client, project, first), bundle(client, project, second)
    a_ids, b_ids = {item['id'] for item in a['entities']}, {item['id'] for item in b['entities']}
    assert {'subdomain:login.example.test', 'port:login:443', 'endpoint:login', 'tech:nginx'} <= a_ids
    assert not {'subdomain:billing.example.test', 'endpoint:billing', 'tech:postgres', 'target:example.test'} & a_ids
    assert {'subdomain:billing.example.test', 'endpoint:billing', 'tech:nginx', 'tech:postgres'} <= b_ids
    assert 'subdomain:login.example.test' not in b_ids
    assert a['entities'][0]['kind'] == 'service' and a['entities'][0]['label'] == 'Identity'
    assert all(edge['source_id'] in a_ids and edge['target_id'] in a_ids for edge in a['relationships'])
    rows = client.get(f"/api/v1/projects/{project['id']}/investigations").json()
    default = next(row for row in rows if row['kind'] == 'investigation')
    assert {'subdomain:login.example.test', 'subdomain:billing.example.test'} <= {item['id'] for item in bundle(client, project, default)['entities']}


def test_host_normalisation_wildcards_and_no_network_activity():
    assert service_host(' HTTPS://LOGIN.Example.test:8443/path?q=1 ') == 'login.example.test'
    assert service_host('BÜCHER.example') == 'xn--bcher-kva.example'
    assert service_host('[2001:db8::1]') == '2001:db8::1'
    assert service_host('*.Example.test') == '*.example.test'
    for value in ['https://user:password@example.test', 'file:///etc/passwd', '*.com', 'bad host', 'example.test:no', '*', '*.127.0.0.1']:
        with pytest.raises(ValueError):
            service_host(value)
    with pytest.raises(ValidationError):
        ServiceNetworkInput(name='   ')


def test_exact_seeds_offline_rules_and_new_discovery(workspace):
    client, project, _, source = workspace
    row = create(client, project, hosts=['unknown.example.test'], follow_discovery=False)
    source.reset_mock()
    first = bundle(client, project, row)
    assert {item['id'] for item in first['entities']} == {'service:' + row['id'], 'subdomain:unknown.example.test'}
    source.assert_not_called()
    body = {'name': row['name'], 'membership': {**row['membership'], 'hosts': ['*.example.test'], 'follow_discovery': True}, 'expected_revision': row['revision']}
    saved = client.put(f"/api/v1/projects/{project['id']}/service-networks/{row['id']}", json=body)
    assert saved.status_code == 200, saved.text
    assert {'subdomain:login.example.test', 'subdomain:billing.example.test'} <= {item['id'] for item in bundle(client, project, row)['entities']}
    new = NetworkNode(id='subdomain:new.example.test', kind='subdomain', label='new.example.test', data={'domain': 'new.example.test'})
    source.return_value = inventory().model_copy(update={'nodes': [*inventory().nodes, new]})
    assert new.id in {item['id'] for item in bundle(client, project, row)['entities']}


def test_unavailable_evidence_still_opens_saved_service_but_blocks_incomplete_export(workspace):
    client, project, _, source = workspace
    row = create(client, project)
    source.side_effect = ConnectionError('Fixture source offline')
    data = bundle(client, project, row)
    assert data['warnings'] and 'subdomain:login.example.test' in {item['id'] for item in data['entities']}
    response = client.get(f"/api/v1/projects/{project['id']}/service-networks/{row['id']}/export")
    assert response.status_code == 409
    assert 'sources are unavailable' in response.json()['detail']


def test_manual_entities_selection_exclusions_restore_and_project_isolation(workspace):
    client, project, other, _ = workspace
    row = create(client, project)
    base = f"/api/v1/projects/{project['id']}/service-networks/{row['id']}"
    manual = client.post(f"/api/v1/projects/{project['id']}/investigations/{row['id']}/entities", json={'kind': 'tech', 'label': 'Custom gateway'}).json()
    assert manual['id'] in {item['id'] for item in bundle(client, project, row)['entities']}
    selection = client.post(base + '/selection', json={'targets': [{'kind': 'url', 'value': 'https://billing.example.test/pay', 'surface': 'history', 'source_id': 'capture-1'}]})
    assert selection.status_code == 200, selection.text
    selected = next(item for item in bundle(client, project, row)['entities'] if item['id'].startswith('selection:'))
    assert selected['provenance'][0]['source_id'] == 'capture-1'
    response = client.post(base + '/members', json={'action': 'exclude', 'entity_ids': ['subdomain:login.example.test']})
    assert response.status_code == 200, response.text
    ids = {item['id'] for item in bundle(client, project, row)['entities']}
    assert 'subdomain:login.example.test' not in ids and 'endpoint:login' not in ids
    assert selected['id'] in ids and manual['id'] in ids
    assert client.post(base + '/members', json={'action': 'restore'}).status_code == 200
    assert 'subdomain:login.example.test' in {item['id'] for item in bundle(client, project, row)['entities']}
    assert client.get(base.replace(project['id'], other['id'])).status_code == 404
    assert client.post(base.replace(project['id'], other['id']) + '/selection', json={'targets': [{'kind': 'url', 'value': 'https://example.test'}]}).status_code == 404


def test_ingestion_idempotency_relationship_validation_conflicts_and_analyst_edits(workspace):
    client, project, _, _ = workspace
    row = create(client, project, hosts=[], follow_discovery=False)
    base = f"/api/v1/projects/{project['id']}/service-networks/{row['id']}"
    batch = {'source': 'architecture-analysis', 'source_id': 'run-one', 'entities': [
        {'external_id': 'host', 'kind': 'subdomain', 'label': 'login.example.test', 'value': 'login.example.test'},
        {'external_id': 'tech', 'kind': 'tech', 'label': 'Keycloak', 'value': 'Keycloak'}],
        'relationships': [{'source_id': 'host', 'target_id': 'tech', 'kind': 'uses_tech'}]}
    first = client.post(base + '/ingest', json=batch)
    assert first.status_code == 200, first.text
    second = client.post(base + '/ingest', json=batch)
    assert second.json()['revision'] == first.json()['revision']
    data = bundle(client, project, row)
    tech = next(item for item in data['entities'] if item['label'] == 'Keycloak')
    assert tech['provenance'][0] == {'source': 'architecture-analysis', 'source_id': 'run-one', 'record_id': 'tech'}
    assert client.put(f"/api/v1/projects/{project['id']}/investigations/{row['id']}/entities/{tech['id']}/identity", json={'aliases': ['Identity engine'], 'confidence': .7}).status_code == 200
    assert client.post(base + '/ingest', json=batch).status_code == 200
    refreshed = next(item for item in bundle(client, project, row)['entities'] if item['id'] == tech['id'])
    assert refreshed['aliases'] == ['Identity engine'] and refreshed['confidence'] == .7
    invalid = {**batch, 'relationships': [{'source_id': 'host', 'target_id': 'missing', 'kind': 'uses_tech'}]}
    before = client.get(base).json()['revision']
    assert client.post(base + '/ingest', json=invalid).status_code == 422
    assert client.get(base).json()['revision'] == before
    assert client.put(base, json={'name': 'Stale edit', 'expected_revision': row['revision']}).status_code == 409
    with pytest.raises(ValidationError):
        ServiceNetworkIngest(**{**batch, 'entities': [*batch['entities'], batch['entities'][0]]})


def test_membership_copies_existing_graph_facts_and_connections(workspace):
    client, project, _, _ = workspace
    default = client.get(f"/api/v1/projects/{project['id']}/investigations").json()[0]
    row = create(client, project, hosts=[], follow_discovery=False)
    response = client.post(f"/api/v1/projects/{project['id']}/service-networks/{row['id']}/members", json={'action': 'add', 'source_investigation_id': default['id'], 'entity_ids': ['subdomain:login.example.test']})
    assert response.status_code == 200, response.text
    data = bundle(client, project, row)
    assert {'subdomain:login.example.test', 'tech:nginx', 'endpoint:login', 'port:login:443'} <= {item['id'] for item in data['entities']}
    assert 'subdomain:billing.example.test' not in {item['id'] for item in data['entities']}
    assert any(edge['kind'] == 'uses_tech' for edge in data['relationships'])


def test_portable_documents_duplicate_layouts_and_delete_only_selected_network(workspace):
    client, project, other, _ = workspace
    first = create(client, project)
    second = create(client, project, 'Billing', hosts=['billing.example.test'])
    base = f"/api/v1/projects/{project['id']}/service-networks/{first['id']}"
    layout = {'positions': {'service:' + first['id']: {'x': 24, 'y': 54}}, 'view': {'magnifierEnabled': True}}
    assert client.put(f"/api/v1/projects/{project['id']}/investigations/{first['id']}/preferences", json={'preferences': layout, 'revision': first['revision']}).status_code == 200
    document = client.get(base + '/export')
    assert document.status_code == 200, document.text
    assert document.json()['format'] == 'awe-service-network'
    imported = client.post(f"/api/v1/projects/{other['id']}/service-networks/import", json=document.json())
    assert imported.status_code == 201, imported.text
    imported_row = imported.json()
    assert imported_row['project_id'] == other['id'] and imported_row['id'] != first['id']
    assert imported_row['preferences']['positions']['service:' + imported_row['id']] == {'x': 24, 'y': 54}
    copied = client.post(base + '/duplicate')
    assert copied.status_code == 201
    assert copied.json()['preferences']['view']['magnifierEnabled'] is True
    current = client.get(base).json()
    assert client.delete(base, params={'expected_revision': first['revision']}).status_code == 409
    assert client.delete(base, params={'expected_revision': current['revision']}).status_code == 204
    assert client.get(base).status_code == 404
    assert bundle(client, project, second)['investigation']['name'] == 'Billing'
    with pytest.raises(ValidationError):
        ServiceNetworkDocument(**{**document.json(), 'relationships': [{'id': 'bad', 'source_id': 'missing', 'target_id': 'missing', 'kind': 'link'}]})


def test_service_transform_output_ingestion_is_atomic_and_stays_in_its_network(workspace, tmp_path):
    client, project, _, _ = workspace
    row = create(client, project)
    directory = next(path for path in tmp_path.iterdir() if path.is_dir() and path.name == project['id'])
    repository = Mock()
    manifest = TransformManifest(id='test:tech', tool_key='local-analysis', display_name='Local analysis', output_types=['technology'])
    graph._ingest_graph_results(project['id'], directory, row['id'], 'example.test', lambda _: repository, manifest,
                                [{'result_type': 'technology', 'value': 'Example engine'}], 'subdomain:login.example.test', 'analysis-run')
    assert any(item['source'] == 'transform' for item in bundle(client, project, row)['entities'])
    graph_store = InvestigationStore(directory)
    before = graph_store.get(project['id'], row['id']).revision
    graph._ingest_graph_results(project['id'], directory, row['id'], 'example.test', lambda _: repository, manifest,
                                [{'result_type': 'technology', 'value': 'Example engine'}], 'subdomain:login.example.test', 'analysis-run')
    assert graph_store.get(project['id'], row['id']).revision == before


def test_concurrent_service_writes_merge_and_stale_metadata_conflicts(tmp_path):
    from awe_backend.routes.service_networks import _new_row
    store = InvestigationStore(tmp_path)
    row = store.create_record(_new_row('project', ServiceNetworkInput(name='Concurrent')))
    def append(index):
        incoming = GraphEntity(id=f'manual:{index}', kind='tech', label=str(index), source='manual')
        return InvestigationStore(tmp_path).edit('project', row.id, lambda current, entities, edges: (current, [*entities, incoming], edges))
    with ThreadPoolExecutor(max_workers=6) as executor:
        list(executor.map(append, range(24)))
    assert len(store.entities(row)) == 24
    with pytest.raises(GraphRevisionError):
        store.edit('project', row.id, lambda current, entities, edges: (current.model_copy(update={'name': 'Stale'}), entities, edges), row.revision)
    assert store.get('project', row.id).name == 'Concurrent'
    assert json.loads(store.path.read_text())['investigations'][0]['revision'] == 25


def test_passive_analysis_flows_into_only_matching_services_and_keeps_triage(workspace, tmp_path):
    from awe_backend.static_analysis.store import AnalysisStore
    client, project, _, _ = workspace
    directory = tmp_path / project['id']
    analysis = AnalysisStore(directory)
    state = analysis.state()
    observed = {'id': 'observation-one', 'rule_id': 'reflection', 'kind': 'reflection', 'title': 'Captured reflection',
                'description': 'Observed text, not a verified vulnerability', 'url': 'https://login.example.test/oauth?next=value',
                'method': 'GET', 'confidence': 'high', 'severity': 'info', 'details': {'parameter': 'next', 'value': 'value'},
                'evidence': [{'capture_id': 'captured-request', 'section': 'response.body', 'snippet': 'value'}]}
    assert analysis.checkpoint(state['generation'], '0001', {'findings': [observed]})
    identity = create(client, project, include_related=False)
    billing = create(client, project, 'Billing', hosts=['billing.example.test'])
    first = bundle(client, project, identity)
    observation = next(item for item in first['entities'] if item['kind'] == 'observation')
    assert observation['label'] == 'Captured reflection' and observation['data']['details']['value'] == 'value'
    assert any(source.get('capture_id') == 'captured-request' for source in observation['provenance'])
    assert any(item['kind'] == 'param' and item['label'] == 'next' for item in first['entities'])
    assert all(item['kind'] != 'observation' for item in bundle(client, project, billing)['entities'])
    from awe_backend.static_analysis.models import Review
    analysis.review(observed['id'], Review(status='dismissed', notes='Expected reflection'))
    assert all(item['kind'] != 'observation' for item in bundle(client, project, identity)['entities'])


def test_failed_service_commit_preserves_previous_document(tmp_path, monkeypatch):
    from awe_backend.routes.service_networks import _new_row
    store = InvestigationStore(tmp_path)
    row = store.create_record(_new_row('project', ServiceNetworkInput(name='Durable')))
    old = store.path.read_bytes()
    original = type(store.path).replace
    def fail(path, target):
        if target == store.path:
            raise OSError('Disk full')
        return original(path, target)
    monkeypatch.setattr(type(store.path), 'replace', fail)
    with pytest.raises(OSError):
        store.edit('project', row.id, lambda current, entities, edges: (current.model_copy(update={'name': 'Lost'}), entities, edges))
    assert store.path.read_bytes() == old
    assert store.get('project', row.id).name == 'Durable'


def test_service_components_partial_metadata_and_manual_graph_edits(workspace):
    client, project, _, _ = workspace
    row = create(client, project, follow_discovery=False)
    base = f"/api/v1/projects/{project['id']}"
    network = base + '/service-networks/' + row['id']
    renamed = client.put(network, json={'name': 'Identity boundary', 'expected_revision': row['revision']})
    assert renamed.status_code == 200, renamed.text
    assert renamed.json()['membership']['hosts'] == ['login.example.test']
    assert renamed.json()['membership']['follow_discovery'] is False
    component = client.post(base + '/investigations/' + row['id'] + '/entities', json={'kind': 'service', 'label': 'Login gateway', 'value': 'gateway'}).json()
    engine = client.post(base + '/investigations/' + row['id'] + '/entities', json={'kind': 'tech', 'label': 'Local engine'}).json()
    relationship = client.post(base + '/investigations/' + row['id'] + '/relationships', json={'source_id': component['id'], 'target_id': engine['id'], 'kind': 'uses_tech'})
    assert relationship.status_code == 201, relationship.text
    assert component['id'] in {item['id'] for item in bundle(client, project, row)['entities']}
    before = client.get(network).json()['revision']
    assert client.delete(base + '/investigations/' + row['id'] + '/relationships/' + relationship.json()['id']).status_code == 204
    assert client.get(network).json()['revision'] == before + 1
    duplicate = client.post(base + '/investigations/' + row['id'] + '/entities', json={'kind': 'tech', 'label': 'Engine alias'}).json()
    merged = client.post(base + '/investigations/' + row['id'] + '/entities/' + duplicate['id'] + '/merge', json={'target_id': engine['id']})
    assert merged.status_code == 200, merged.text
    assert 'Engine alias' in merged.json()['entity']['aliases']
    assert client.delete(base + '/investigations/' + row['id'] + '/entities/' + engine['id']).status_code == 204
    assert engine['id'] not in {item['id'] for item in bundle(client, project, row)['entities']}
    document = client.get(network + '/export').json()
    assert any(item['kind'] == 'service' and item['id'] == component['id'] for item in document['entities'])
    restored = client.post(base + '/service-networks/import', json=document)
    assert restored.status_code == 201, restored.text
    assert component['id'] in {item['id'] for item in bundle(client, project, restored.json())['entities']}
