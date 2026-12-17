"""URL reuse across enumeration metadata, mixed lists, preflight, and resumes."""
import json
from types import SimpleNamespace
from unittest.mock import Mock, patch

import docker
import pytest
from awe_backend.config import Settings
from awe_backend.docker_operations import DockerOperationManager
from awe_backend.routes.transform_catalog import _graph_transforms, _transform_input_values, _transform_seed
from awe_backend.schemas import DockerOperation, GraphEntity, TransformManifest
from containers.target_inputs import target_values, partition_http_inputs
from containers.results.models import LiveHost


def workflow():
    return next(row for row in _graph_transforms(Settings()) if row.id == 'composite:probe_403_bypass')


def test_live_enumeration_metadata_preserves_both_schemes_ports_and_paths():
    entity = GraphEntity(id='live', kind='subdomain', label='one.lab', value='one.lab',
                         data={'live': True, 'urls': ['http://one.lab:8080/private', 'https://one.lab:8443/Case?q=One']})
    assert _transform_input_values(entity, workflow()) == entity.data['urls']
    assert _transform_seed(entity, 'url') == 'http://one.lab:8080/private'
    domains = TransformManifest(id='domains', tool_key='subfinder', display_name='Domains', input_types=['domain', 'subdomain'])
    assert _transform_input_values(entity, domains) == ['one.lab']
    assert target_values({'domain': 'one.lab', 'url': 'http://one.lab:8080/private'}) == ['http://one.lab:8080/private']
    assert target_values({'request': {'endpoint': 'https://api.lab/v1/private'}}) == ['https://api.lab/v1/private']


def test_explicit_endpoint_wins_over_unrelated_url_metadata():
    entity = GraphEntity(id='endpoint', kind='endpoint', label='endpoint', value='http://one.lab/exact', data={'urls': ['https://other.lab/']})
    assert _transform_input_values(entity, workflow()) == ['http://one.lab/exact']


def test_mixed_inputs_only_probe_hosts_without_a_matching_known_url():
    urls, hosts = partition_http_inputs(['http://one.lab:8080/private', 'one.lab:8080', 'two.lab', 'https://three.lab/', 'three.lab', 'one.lab:9000'])
    assert urls == ['http://one.lab:8080/private', 'https://three.lab/']
    assert hosts == ['two.lab', 'one.lab:9000']


def test_mixed_input_merge_preserves_case_sensitive_paths_and_query_values():
    manager = DockerOperationManager()
    urls = ['http://one.lab/Admin?q=One', 'http://one.lab/admin?q=One', 'http://one.lab/admin?q=one']
    rows = [LiveHost(url=url) for url in urls]
    rows.append(LiveHost(url=urls[0], sources=['input']))
    result = manager._merge_http_results(rows)
    assert [row.url for row in result] == urls
    assert result[0].sources == ['input']


def test_graph_launcher_passes_every_discovered_url_instead_of_only_hostnames(monkeypatch, tmp_path):
    from awe_backend.routes import graph
    manifest = workflow()
    entities = [GraphEntity(id='one', kind='subdomain', label='one.lab', value='one.lab', data={'urls': ['http://one.lab:8080/', 'https://one.lab:8443/']}),
                GraphEntity(id='two', kind='subdomain', label='two.lab', value='two.lab')]
    monkeypatch.setattr(graph, '_graph_bundle', lambda *_: SimpleNamespace(entities=entities))
    operations = Mock()
    graph._launch_graph_transform_operation('project', tmp_path, 'one.lab', 'inv', manifest, ['one', 'two'], 'one', {}, 'job', operations, Mock(), Mock())
    assert operations.start_composite.call_args.kwargs['seed_values'] == ['http://one.lab:8080/', 'https://one.lab:8443/', 'two.lab']


@pytest.mark.parametrize('mixed', [False, True])
def test_adaptive_stage_skips_or_limits_discovery_and_resumes_without_reprobing(tmp_path, mixed):
    manager = DockerOperationManager()
    manifest = workflow()
    stages = [stage.model_dump() for stage in manifest.stages]
    seeds = ['http://known.lab:8080/private', 'new.lab' if mixed else 'https://known.lab:8443/private']
    manager._items['first'] = DockerOperation(id='first', kind='composite.probe_403_bypass', status='queued', progress_total=2)
    calls = []
    def execute(oid, key, params, output, service, inputs, *args):
        calls.append(key)
        output.mkdir(parents=True, exist_ok=True)
        values = (inputs / 'input.txt').read_text().splitlines()
        if key == 'httpx':
            assert values == ['new.lab']
            (output / 'httpx_results.txt').write_text(json.dumps({'url': 'http://new.lab/private'}) + '\n')
            return [LiveHost(url='http://new.lab/private')], 'httpx'
        assert set(values) == {'http://known.lab:8080/private', 'http://new.lab/private' if mixed else 'https://known.lab:8443/private'}
        (output / '403-bypass-report.json').write_text(json.dumps({'schema_version': 1, 'tool': 'awe_403_bypass', 'requests': [], 'findings': []}))
        return [], 'bypass'
    with patch.object(manager, '_run_tool_sync', side_effect=execute):
        manager._run_composite('first', manifest.tool_key, stages, {}, tmp_path, Mock(), seed_values=seeds)
    assert manager.get('first').status == 'completed'
    assert calls == (['httpx', 'awe_403_bypass'] if mixed else ['awe_403_bypass'])
    manager._items['resume'] = DockerOperation(id='resume', kind='composite.probe_403_bypass', status='queued', progress_total=2)
    with patch.object(manager, '_run_tool_sync') as rerun:
        manager._run_composite('resume', manifest.tool_key, stages, {}, tmp_path, Mock(), resume=True, seed_values=seeds)
    assert manager.get('resume').status == 'completed'
    rerun.assert_not_called()


def test_default_stage_field_does_not_invalidate_existing_checkpoints():
    old = [{'name': 'Probe', 'tool_keys': ['httpx'], 'input_source': 'seed', 'parameters': {}}]
    new = [{**old[0], 'input_mode': 'all'}]
    assert DockerOperationManager._checkpoint_signature('tool', old, {}) == DockerOperationManager._checkpoint_signature('tool', new, {})


def test_preflight_does_not_require_httpx_when_only_known_urls_are_selected():
    from awe_backend.image_readiness import transform_preflight
    client = Mock()
    def image(reference):
        if reference == 'projectdiscovery/httpx:latest':
            raise docker.errors.ImageNotFound('not installed')
        return SimpleNamespace(id='sha256:fixture', attrs={'Config': {'Labels': {}}})
    client.images.get.side_effect = image
    service = SimpleNamespace(_client=lambda: client)
    report = transform_preflight(workflow(), service, input_values=['http://known.lab:8080/'])
    assert report['ready'] and [tool['tool_key'] for tool in report['tools']] == ['awe_403_bypass']
    assert transform_preflight(workflow(), service, input_values=['raw.lab'])['ready'] is False


def test_selected_preflight_uses_enumeration_urls_from_graph_metadata(monkeypatch, tmp_path):
    from awe_backend.routes import graph
    from awe_backend.projects import ProjectStore
    from awe_backend.schemas import ProjectCreate
    store = ProjectStore(tmp_path)
    project = store.create(ProjectCreate(name='Known URL input', target='https://known.lab'))
    entity = GraphEntity(id='known', kind='subdomain', label='known.lab', value='known.lab', data={'urls': ['http://known.lab:8080/private']}, provenance=[{'transform_job_id': 'enumeration'}])
    monkeypatch.setattr(graph, '_graph_transforms', lambda *_: [workflow()])
    monkeypatch.setattr(graph, '_graph_bundle', lambda *_: SimpleNamespace(entities=[entity]))
    preflight = Mock(return_value={'ready': True, 'tools': []})
    monkeypatch.setattr('awe_backend.image_readiness.transform_preflight', preflight)
    assert graph.get_transform_preflight(project.id, workflow().id, store=store, settings=Settings(), docker_service=Mock(), repositories=Mock(), investigation_id='inv', input_selection='job:enumeration')['ready']
    assert preflight.call_args.kwargs['input_values'] == ['http://known.lab:8080/private']
