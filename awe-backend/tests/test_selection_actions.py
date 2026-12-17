from types import SimpleNamespace
from unittest.mock import Mock
import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from awe_backend.selection import SelectionTarget, SelectionTransformInput, selection_entities
from awe_backend.graph_store import InvestigationStore, InvestigationNotFoundError
from awe_backend.schemas import InvestigationCreate, NetworkGraph, DockerOperation, TransformStart
from awe_backend.config import Settings
from awe_backend.routes import graph

KINDS = ['url', 'endpoint', 'domain', 'subdomain', 'ip']

def target(value, kind='url', source='one'):
    return SelectionTarget(kind=kind, value=value, surface='results', source_id=source)


def test_normalization_preserves_exact_urls_and_deduplicates_provenance():
    values = [target('http://a.test:8080/Admin?Q=One'), target('http://a.test:8080/Admin?Q=One', source='two'), target('http://a.test:8080/admin?Q=One'), target('b.test', 'subdomain')]
    entities = selection_entities(values, KINDS)
    assert [entity.value for entity in entities] == ['http://a.test:8080/Admin?Q=One', 'http://a.test:8080/admin?Q=One', 'b.test']
    assert len(entities[0].provenance) == 2
    assert selection_entities(values, KINDS)[0].id == entities[0].id


@pytest.mark.parametrize('value,kind', [('ftp://a.test/', 'url'), ('https://user:pass@a.test/', 'url'), ('https://a.test:99999/', 'url'), ('https://a.test\\bad/', 'url'), ('-bad.test', 'domain'), ('bad.test/path', 'domain'), ('bad.test?query', 'domain'), ('user@a.test', 'domain')])
def test_invalid_targets_are_rejected(value, kind):
    with pytest.raises(ValueError):
        selection_entities([target(value, kind)], KINDS)


def test_no_partial_selection_and_bounded_schema():
    with pytest.raises(ValueError, match='does not accept'):
        selection_entities([target('https://a.test/'), target('b.test', 'subdomain')], ['url'])
    with pytest.raises(ValidationError):
        SelectionTransformInput(transform_id='x', targets=[target('https://a.test/')] * 1001)
    with pytest.raises(ValidationError):
        target('https://a.test/\n--option')
    assert len(TransformStart(transform_id='x', entity_ids=['x'] * 1000).entity_ids) == 1000
    assert selection_entities([target('[::1]:8080', 'ip')], ['ip'])[0].kind == 'ip'


def test_atomic_selection_upsert_preserves_edits_and_project_isolation(tmp_path):
    store = InvestigationStore(tmp_path)
    row = store.create('one', InvestigationCreate(name='Selection actions'))
    entities = selection_entities([target('https://a.test/')], KINDS)
    store.upsert_selection(row, entities)
    edited = entities[0].model_copy(update={'label': 'Analyst label', 'bookmarked': True})
    store.update_entity(row, edited)
    store.upsert_selection(row, selection_entities([target('https://a.test/', source='two')], KINDS))
    saved = store.entities(row)
    assert len(saved) == 1 and saved[0].bookmarked and saved[0].label == 'Analyst label'
    assert len(saved[0].provenance) == 2
    assert store.get('one', row.id).revision == 3  # initial revision is 1
    assert store.list('two') == []
    with pytest.raises(InvestigationNotFoundError):
        store.upsert_selection(row.model_copy(update={'project_id': 'two'}), entities)


def fixture(monkeypatch, tmp_path):
    store = Mock(); store.get.return_value = SimpleNamespace(target='a.test'); store.project_dir.return_value = tmp_path
    manifests = graph._graph_transforms(Settings())
    monkeypatch.setattr(graph, '_graph_transforms', lambda *_: manifests)
    monkeypatch.setattr(graph, '_network_graph', lambda *_: NetworkGraph())
    service = Mock()
    return store, service


def test_approval_and_readiness_failures_do_not_mutate_graph(monkeypatch, tmp_path):
    store, service = fixture(monkeypatch, tmp_path)
    payload = SelectionTransformInput(transform_id='composite:probe_403_bypass', targets=[target('http://a.test:8080/private')])
    with pytest.raises(HTTPException) as error:
        graph.start_selection_transform('one', payload, store, Settings(), Mock(), service, Mock())
    assert error.value.status_code == 409
    assert not (tmp_path / InvestigationStore.filename).exists()
    monkeypatch.setattr(graph, '_selected_transform_preflight', lambda *_: {'ready': False, 'tools': []})
    with pytest.raises(HTTPException):
        graph.start_selection_transform('one', payload.model_copy(update={'approved': True}), store, Settings(), Mock(), service, Mock())
    assert not (tmp_path / InvestigationStore.filename).exists()


def test_preflight_is_read_only_and_uses_exact_selected_values(monkeypatch, tmp_path):
    store, service = fixture(monkeypatch, tmp_path)
    selected = Mock(return_value={'ready': True, 'tools': []})
    monkeypatch.setattr(graph, '_selected_transform_preflight', selected)
    payload = SelectionTransformInput(transform_id='composite:probe_403_bypass', targets=[target('http://a.test:8080/Admin?Q=One'), target('b.test', 'subdomain')])
    assert graph.selection_preflight('one', payload, store, Settings(), service)['ready']
    assert [entity.value for entity in selected.call_args.args[2]] == [row.value for row in payload.targets]
    assert not (tmp_path / InvestigationStore.filename).exists()


def test_selection_launch_reuses_transform_pipeline_and_all_targets(monkeypatch, tmp_path):
    store, service = fixture(monkeypatch, tmp_path)
    monkeypatch.setattr(graph, '_selected_transform_preflight', lambda *_: {'ready': True, 'tools': []})
    operations = Mock(); operations.start_composite.return_value = DockerOperation(id='op', kind='composite', status='queued')
    payload = SelectionTransformInput(transform_id='composite:probe_403_bypass', targets=[target('http://a.test:8080/private'), target('b.test', 'subdomain')], approved=True, parameters={'max_requests': '8'})
    job = graph.start_selection_transform('one', payload, store, Settings(), operations, service, Mock())
    assert job.operation_id == 'op' and len(job.entity_ids) == 2
    assert operations.start_composite.call_args.kwargs['seed_values'] == ['http://a.test:8080/private', 'b.test']
    graph_store = InvestigationStore(tmp_path)
    assert graph_store.get('one', job.investigation_id).name == 'Selection actions'
    assert len(graph_store.entities(graph_store.get('one', job.investigation_id))) == 2


def test_concurrent_store_instances_share_atomic_selection_updates(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    def add(index):
        store = InvestigationStore(tmp_path)
        row = store.ensure_named('one', 'Selection actions')
        store.upsert_selection(row, selection_entities([target(f'https://host-{index}.test/')], KINDS))
    with ThreadPoolExecutor(max_workers=8) as executor:
        list(executor.map(add, range(32)))
    store = InvestigationStore(tmp_path)
    rows = store.list('one')
    assert len(rows) == 1 and len(store.entities(rows[0])) == 32


def test_new_typed_transform_inputs_do_not_require_a_selection_schema_change():
    entity = selection_entities([target('user@example.test', 'email')], ['email'])[0]
    assert entity.kind == 'email' and entity.value == 'user@example.test'


@pytest.mark.skipif(__import__('os').environ.get('AWE_TEST_DOCKER') != '1', reason='Enable controlled Docker checks with AWE_TEST_DOCKER=1')
def test_selection_route_runs_real_docker_and_persists_findings(monkeypatch, tmp_path):
    """Exercise the new bridge, actual worker/container, parser and ingestion."""
    import json
    import threading
    import time
    from http.server import ThreadingHTTPServer
    import docker
    from test_forbidden_bypass import Fixture, MARKER
    from awe_backend.docker_operations import DockerOperationManager
    from awe_backend.evidence_store import EvidenceStore
    from containers.tool_registry import TOOL_REGISTRY
    instance = ThreadingHTTPServer(('127.0.0.1', 0), Fixture)
    instance.daemon_threads = True
    instance.requests, instance.flaky, instance.public = [], 0, False
    thread = threading.Thread(target=instance.serve_forever, daemon=True); thread.start()
    (tmp_path / '.awe-project.json').write_text('{}')
    client = docker.from_env()
    launched = []
    def launch(**options):
        launched.append(options['image'])
        return client.containers.run(**options, network='host')
    docker_client = SimpleNamespace(images=client.images, containers=SimpleNamespace(run=launch))
    service = SimpleNamespace(_client=lambda: docker_client)
    store = Mock(); store.get.return_value = SimpleNamespace(target='127.0.0.1'); store.project_dir.return_value = tmp_path
    repo = Mock()
    monkeypatch.setattr(graph, '_network_graph', lambda *_: NetworkGraph())
    manager = DockerOperationManager()
    urls = [f'http://127.0.0.1:{instance.server_port}/{mode}/private' for mode in ['header', 'candidate']]
    payload = SelectionTransformInput(transform_id='composite:probe_403_bypass', targets=[target(url, source=str(index)) for index, url in enumerate(urls)], approved=True,
        parameters={'families': 'headers', 'marker': MARKER, 'max_requests': '20', 'max_findings': '1', 'delay': '0', 'timeout': '1'})
    operation_id = ''
    try:
        report = graph.selection_preflight('one', payload, store, Settings(), service)
        assert report['ready'] and [tool['tool_key'] for tool in report['tools']] == ['awe_403_bypass']
        job = graph.start_selection_transform('one', payload, store, Settings(), manager, service, lambda _: repo)
        operation_id = job.operation_id
        deadline = time.monotonic() + 40
        while manager.get(operation_id).status not in {'completed', 'failed', 'cancelled'} and time.monotonic() < deadline:
            time.sleep(.1)
        operation = manager.get(operation_id)
        assert operation.status == 'completed', operation.logs
        assert operation.result['ingested_count'] == 2
        assert launched == ['awe/403-bypasser:1']
        output = __import__('pathlib').Path(operation.result['output_dir'])
        handed = (output / '_stage_inputs/stage_2/input.txt').read_text().splitlines()
        assert sorted(handed) == sorted(urls)
        writes = repo._db.results.bulk_write.call_args.args[0]
        assert sum(write._filter['category'] == 'vuln' for write in writes) == 2
        investigation_store = InvestigationStore(tmp_path)
        investigation = investigation_store.get('one', job.investigation_id)
        entities = investigation_store.entities(investigation)
        assert len([entity for entity in entities if entity.kind == 'vuln']) == 2
        assert len(EvidenceStore(tmp_path).list('one', source_id=job.id)) == 1
        assert any(artifact['name'].endswith('403-bypass-report.json') for artifact in manager._outputs[operation_id].collect(list(TOOL_REGISTRY['awe_403_bypass'].artifact_paths)))
        assert MARKER not in json.dumps(operation.logs)
    finally:
        if operation_id and manager.get(operation_id).status not in {'completed', 'failed', 'cancelled'}:
            manager.cancel(operation_id)
        for container in manager._containers.get(operation_id, []):
            container.remove(force=True)
        client.close(); instance.shutdown(); instance.server_close(); thread.join()
