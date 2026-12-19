"""Batch target isolation and the actual Docker/transform list handoff."""
import hashlib
import json
import os
import subprocess
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest
from test_forbidden_bypass import Fixture, MARKER, ROOT, server, config

sys.path.insert(0, str(ROOT / 'dockerfiles'))
from forbidden_bypass.batch import normalize, run, source_rows
from containers.tool_registry import TOOL_REGISTRY
from containers.parsers import PARSERS
from containers.results.models import LiveHost, EndpointResult


def settings(server, **kwargs):
    return {**config(server), 'max_requests': 20, 'max_findings': 1,
            'targets': [f'http://127.0.0.1:{server.server_port}/header/private',
                        f'http://127.0.0.1:{server.server_port}/candidate/private'], **kwargs}


@pytest.fixture
def other_server():
    instance = ThreadingHTTPServer(('127.0.0.1', 0), Fixture)
    instance.daemon_threads = True
    instance.requests, instance.flaky, instance.public = [], 0, False
    thread = threading.Thread(target=instance.serve_forever, daemon=True); thread.start()
    yield instance
    instance.shutdown(); instance.server_close(); thread.join()


def test_multiple_urls_have_independent_controls_artifacts_and_typed_findings(server, tmp_path):
    report = run(settings(server), tmp_path)
    assert report['schema_version'] == 2 and len(report['targets']) == 2
    assert len(report['findings']) == 2
    assert len(report['requests']) == 14
    assert len({record['id'] for record in report['requests']}) == 14
    assert all(target['request_count'] == 7 for target in report['targets'])
    for target in report['targets']:
        child = json.loads((tmp_path / target['report']).read_text())
        assert child['findings'] and len(child['requests']) == 7
        assert sum(row['purpose'] == 'baseline' for row in child['requests']) == 1
    parsed = PARSERS['awe_403_bypass'](tmp_path)
    assert len(parsed) == 2 and len({row.key for row in parsed}) == 2
    assert {row.url for row in parsed} == {target['url'] for target in report['targets']}
    assert MARKER not in (tmp_path / '403-bypass-report.json').read_text()


def test_jsonl_plain_hosts_and_duplicates_do_not_silently_add_first_seed(server, tmp_path):
    base = f'http://127.0.0.1:{server.server_port}'
    source = tmp_path / 'input.txt'
    source.write_text('\n'.join([
        '# upstream discovery', json.dumps({'url': base + '/header/private', 'status_code': 403}),
        json.dumps({'request': {'endpoint': base + '/candidate/private'}}),
        f'127.0.0.1:{server.server_port}/header/private', 'not a valid target', '',
    ]))
    report = run(settings(server, input_file=str(source), default_scheme='http', url=base + '/do-not-scan', targets=''), tmp_path / 'output')
    assert report['input']['duplicates'] == 1 and report['input']['rejected'] == 1
    assert len(report['targets']) == 2 and len(report['findings']) == 2
    assert all('/do-not-scan' not in row['target'] for row in server.requests)
    assert not report['complete']


def test_structured_enumeration_rows_reuse_all_urls_including_http_custom_ports(server, tmp_path):
    base = f'http://127.0.0.1:{server.server_port}'
    records = [{'kind': 'subdomain', 'value': '127.0.0.1', 'data': {'live': True, 'urls': [base + '/header/private', base + '/candidate/private']}},
               {'kind': 'endpoint', 'value': base + '/notblocked/private', 'data': {'urls': ['https://do-not-request.invalid/']}}]
    report = run(settings(server, targets=records), tmp_path)
    assert len(report['targets']) == 3 and len(report['findings']) == 2
    assert {target['url'] for target in report['targets']} == {base + '/header/private', base + '/candidate/private', base + '/notblocked/private'}


@pytest.mark.parametrize('key,value', [('max_targets', 1), ('max_batch_requests', 7), ('max_batch_findings', 1)])
def test_whole_batch_caps_are_explicit(server, tmp_path, key, value):
    report = run(settings(server, **{key: value}), tmp_path)
    assert len(report['targets']) == 1 and len(report['requests']) == 7
    assert report['coverage']['planned'] == 2
    assert report['coverage']['stop_reason'] == 'batch_limit' and not report['complete']


def test_public_and_unreachable_targets_do_not_stop_later_targets(server, tmp_path):
    base = f'http://127.0.0.1:{server.server_port}'
    report = run(settings(server, targets=['http://127.0.0.1:1/unreachable', base + '/notblocked/private', base + '/header/private']), tmp_path)
    assert [target['outcome'] for target in report['targets']] == ['inconclusive', 'not_applicable', 'findings']
    assert len(report['findings']) == 1 and not report['complete']


def test_complete_batch_of_public_targets_is_not_an_error(server, tmp_path):
    base = f'http://127.0.0.1:{server.server_port}'
    report = run(settings(server, targets=[base + '/notblocked/one', base + '/notblocked/two']), tmp_path)
    assert report['outcome'] == 'no_findings' and report['complete']
    assert len(report['requests']) == 4


def test_shared_credentials_are_origin_bound_and_per_origin_contexts_are_independent(server, other_server, tmp_path):
    first = f'http://127.0.0.1:{server.server_port}'
    second = f'http://127.0.0.1:{other_server.server_port}'
    options = settings(server, targets=[first + '/header/private', second + '/header/private'],
                       request_context={'headers': {'Authorization': 'Bearer first-secret', 'X-Research-Private': 'first-private'}},
                       header_payloads=[{'X-Secret-Probe': 'first-probe-secret'}])
    report = run(options, tmp_path / 'shared')
    assert report['findings']
    assert any(row['headers'].get('Authorization') == 'Bearer first-secret' for row in server.requests)
    assert all('Authorization' not in row['headers'] and 'X-Research-Private' not in row['headers'] and 'X-Secret-Probe' not in row['headers'] for row in other_server.requests)
    server.requests.clear(); other_server.requests.clear()
    report = run({**options, 'header_payloads': '', 'target_contexts': {second: {'headers': {'Authorization': 'Bearer second-secret'}}}}, tmp_path / 'scoped')
    assert len(report['findings']) == 2
    assert all(row['headers'].get('Authorization') != 'Bearer second-secret' for row in server.requests)
    assert all(row['headers'].get('Authorization') == 'Bearer second-secret' for row in other_server.requests)
    output = (tmp_path / 'scoped/403-bypass-report.json').read_text()
    assert 'first-secret' not in output and 'second-secret' not in output


@pytest.mark.parametrize('extra', [
    {'url': '', 'request_context': {'headers': {'Authorization': 'Bearer do-not-log'}}},
    {'input_file': '/does-not-exist'}, {'max_targets': 0}, {'max_batch_requests': 3},
    {'max_batch_duration': 0}, {'max_batch_findings': 0}, {'default_scheme': 'file'},
    {'target_contexts': {'http://lab.invalid/private': {}}}, {'targets': ['file:///etc/passwd']},
])
def test_bad_batch_configuration_sends_no_requests(server, tmp_path, extra):
    report = run(settings(server, **extra), tmp_path)
    assert report['outcome'] == 'inconclusive' and not server.requests
    assert 'do-not-log' not in (tmp_path / '403-bypass-report.json').read_text()


def test_normalization_preserves_path_and_query_case_and_default_ports():
    assert normalize('EXAMPLE.test/path?token=A') == 'https://example.test/path?token=A'
    assert normalize('https://EXAMPLE.test:443/Case?q=Secret#fragment') == 'https://example.test/Case?q=Secret'
    assert normalize('[::1]:8000/private', 'http') == 'http://[::1]:8000/private'
    with pytest.raises(ValueError): normalize('WordPress')


def test_ipv6_plaintext_lists_are_distinguished_from_json_arrays():
    assert source_rows({'targets': '[::1]:8080/private\nhttps://example.test/private'}) == ['[::1]:8080/private', 'https://example.test/private']
    assert source_rows({'targets': '["https://example.test/private"]'}) == ['https://example.test/private']


def test_downstream_handoff_prefers_actual_urls_and_new_preset_is_discoverable():
    from awe_backend.docker_operations import DockerOperationManager
    from awe_backend.routes.transform_catalog import _graph_transforms
    from awe_backend.config import Settings
    manager = DockerOperationManager()
    result = LiveHost(url='http://one.lab/private', host='one.lab', title='Do not scan the title')
    result.add_source('httpx')
    assert manager._handoff_values([result], ['awe_403_bypass']) == ['http://one.lab/private']
    manifest = next(row for row in _graph_transforms(Settings()) if row.id == 'composite:probe_403_bypass')
    assert manifest.requires_approval and manifest.output_types == ['vuln']
    assert [stage.tool_keys for stage in manifest.stages] == [['httpx'], ['awe_403_bypass']]


def test_selected_graph_outputs_are_all_written_and_forwarded_to_batch_config(tmp_path):
    from awe_backend.docker_operations import DockerOperationManager
    from awe_backend.schemas import DockerOperation
    manager = DockerOperationManager()
    manager._items['batch'] = DockerOperation(id='batch', kind='tool.awe_403_bypass', status='queued')
    captured = {}
    def execute_unit(oid, key, params, output, service, input_dir, *args):
        captured.update(json.loads(TOOL_REGISTRY[key].build_environment(**params)['AWE_403_BYPASS_CONFIG']))
        assert (input_dir / 'input.txt').read_text().splitlines() == ['one.lab', 'two.lab']
        output.mkdir(exist_ok=True)
        (output / 'report.json').write_text('{}')
        return [], 'fixture'
    with patch.object(manager, '_run_tool_sync', side_effect=execute_unit):
        manager._run_tool('batch', 'awe_403_bypass', {'url': 'https://one.lab', 'input_file': ''}, tmp_path, Mock(), seed_values=['one.lab', 'two.lab'])
    assert manager.get('batch').status == 'completed'
    assert captured['input_file'] == '/input/input.txt'


def test_batch_findings_link_to_their_own_input_url_entities(server, tmp_path):
    from awe_backend.graph_store import InvestigationStore
    from awe_backend.routes.graph import _ingest_graph_results
    from awe_backend.routes.transform_catalog import _graph_transforms
    from awe_backend.schemas import InvestigationCreate, GraphEntity
    from awe_backend.config import Settings
    options = settings(server)
    run(options, tmp_path / 'output')
    parsed = PARSERS['awe_403_bypass'](tmp_path / 'output')
    graph = InvestigationStore(tmp_path)
    investigation = graph.create('project', InvestigationCreate(name='Batch lab'), [])
    for index, url in enumerate(options['targets']):
        graph.add_entity(investigation, GraphEntity(id=f'url-{index}', kind='url', label=url, value=url))
    manifest = next(row for row in _graph_transforms(Settings()) if row.id == 'docker:awe_403_bypass')
    assert _ingest_graph_results('project', tmp_path, investigation.id, 'lab', Mock(), manifest, parsed, 'url-0', 'batch-job') == 2
    relationships = graph.relationships(graph.get('project', investigation.id))
    assert {edge.source_id for edge in relationships} == {'url-0', 'url-1'}


def test_chaining_binds_inherited_credentials_to_their_source_origin(monkeypatch, tmp_path):
    from awe_backend.config import Settings
    from awe_backend.projects import ProjectStore
    from awe_backend.routes import graph
    from awe_backend.routes.transform_catalog import _graph_transforms
    from awe_backend.schemas import ProjectCreate, TransformStart, DockerOperation, GraphEntity
    store = ProjectStore(tmp_path)
    project = store.create(ProjectCreate(name='Batch chaining', target='https://new.lab'))
    manifest = next(row for row in _graph_transforms(Settings()) if row.id == 'docker:awe_403_bypass')
    monkeypatch.setattr(graph, '_graph_transforms', lambda *_: [manifest])
    monkeypatch.setattr(graph, '_graph_store', lambda *_: SimpleNamespace(get=lambda *_: SimpleNamespace(id='investigation')))
    monkeypatch.setattr(graph, '_graph_bundle', lambda *_: SimpleNamespace(entities=[GraphEntity(id='new-host', kind='subdomain', label='new.lab', value='new.lab')]))
    monkeypatch.setattr(graph, '_GRAPH_TRANSFORM_JOBS', {})
    monkeypatch.setattr(graph, '_GRAPH_TRANSFORM_SECRETS', {'source-job': {'url': 'https://old.lab/private', 'request_context': '{"headers":{"Authorization":"Bearer old-secret"}}', 'targets': 'old.lab'}})
    monkeypatch.setattr('awe_backend.image_readiness.transform_preflight', lambda *_: {'ready': True, 'tools': []})
    launch = Mock(return_value=DockerOperation(id='operation', kind='tool.awe_403_bypass', status='queued'))
    monkeypatch.setattr(graph, '_launch_graph_transform_operation', launch)
    result = graph.start_graph_transform(project.id, TransformStart(transform_id=manifest.id, entity_ids=['new-host'], investigation_id='investigation', source_job_id='source-job', approved=True),
        store=store, settings=Settings(workspace_dir=tmp_path), docker_operations=Mock(), docker_service=Mock(), repositories=Mock())
    parameters = launch.call_args.args[7]
    assert parameters['url'] == 'https://new.lab'
    assert parameters['context_origin'] == 'https://old.lab/private'
    assert 'targets' not in parameters
    assert result.parameters['context_origin'] == parameters['context_origin']
    assert result.parameters['request_context'] == parameters['request_context']


def test_single_url_cli_remains_backward_compatible_and_batch_cli_reads_file(server, tmp_path):
    source = tmp_path / 'targets.txt'
    source.write_text('\n'.join(settings(server)['targets']))
    env = {**os.environ, 'AWE_403_BYPASS_CONFIG': json.dumps(settings(server, targets=''))}
    result = subprocess.run([sys.executable, str(ROOT / 'dockerfiles/forbidden_bypass/cli.py'), '--input-file', str(source), '--output', str(tmp_path / 'output')], env=env, text=True, capture_output=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert 'Target 2/2:' in result.stdout and MARKER not in result.stdout
    assert len(PARSERS['awe_403_bypass'](tmp_path / 'output')) == 2


@pytest.mark.skipif(os.environ.get('AWE_TEST_DOCKER') != '1', reason='Enable controlled Docker checks with AWE_TEST_DOCKER=1')
def test_real_docker_batch_consumes_mounted_tool_output_and_exposes_every_report(server, tmp_path):
    import docker
    tool = TOOL_REGISTRY['awe_403_bypass']
    inputs = tmp_path / 'input'; inputs.mkdir()
    output = tmp_path / 'output'; output.mkdir()
    (inputs / 'input.txt').write_text('\n'.join(settings(server)['targets']))
    client = docker.from_env()
    container = client.containers.run(tool.image, entrypoint=['sh'], command=['-c', tool.build_command()],
        volumes=tool.get_volumes(str(output), str(inputs)), network='host', detach=True,
        environment=tool.build_environment(**settings(server, input_file='/input/input.txt')))
    try:
        assert container.wait(timeout=30)['StatusCode'] == 0, container.logs().decode()
        report = json.loads((output / '403-bypass-report.json').read_text())
        assert len(report['targets']) == 2 and len(PARSERS[tool.key](output)) == 2
        for target in report['targets']:
            artifact = output / target['report']
            assert artifact.stat().st_uid == os.getuid() and artifact.stat().st_mode & 0o777 == 0o600
            assert json.loads(artifact.read_text())['schema_version'] == 1
        assert 'Target 2/2:' in container.logs().decode()
        assert MARKER not in container.logs().decode()
    finally:
        container.remove(force=True); client.close()


@pytest.mark.skipif(os.environ.get('AWE_TEST_DOCKER') != '1', reason='Enable controlled Docker checks with AWE_TEST_DOCKER=1')
@pytest.mark.parametrize('input_kind', ['raw', 'known', 'mixed'])
def test_real_httpx_to_bypasser_composite_persists_results_graph_and_artifacts(tmp_path, input_kind):
    import docker
    from awe_backend.config import Settings
    from awe_backend.docker_operations import DockerOperationManager
    from awe_backend.graph_store import InvestigationStore
    from awe_backend.routes.graph import _complete_graph_transform
    from awe_backend.routes.transform_catalog import _graph_transforms, _transform_input_values
    from awe_backend.schemas import DockerOperation, GraphEntity, InvestigationCreate
    class RootFixture(Fixture):
        def do_GET(self):
            if self.path == '/':
                self.path = '/header/private'
            return super().do_GET()
    servers, threads = [], []
    for _ in range(2):
        instance = ThreadingHTTPServer(('127.0.0.1', 0), RootFixture)
        instance.daemon_threads = True
        instance.requests, instance.flaky, instance.public = [], 0, False
        thread = threading.Thread(target=instance.serve_forever, daemon=True); thread.start()
        servers.append(instance); threads.append(thread)
    client = docker.from_env()
    project = tmp_path / 'project'; project.mkdir()
    (project / '.awe-project.json').write_text('{}')
    graph = InvestigationStore(project)
    investigation = graph.create('project', InvestigationCreate(name='Real host handoff'), [])
    seeds = [f'127.0.0.1:{instance.server_port}' for instance in servers]
    manifest = next(row for row in _graph_transforms(Settings()) if row.id == 'composite:probe_403_bypass')
    sources = []
    for index, seed in enumerate(seeds):
        known = input_kind == 'known' or (input_kind == 'mixed' and index == 0)
        entity = GraphEntity(id=f'host-{index}', kind='subdomain', label=seed, value=seed,
                             data={'live': True, 'urls': ['http://' + seed + '/']} if known else {})
        graph.add_entity(investigation, entity)
        sources.append(entity)
    seeds = [value for entity in sources for value in _transform_input_values(entity, manifest)]
    operation = 'a123456789abcdef12345678'
    manager = DockerOperationManager()
    manager._items[operation] = DockerOperation(id=operation, kind='composite.probe_403_bypass', status='queued', progress_total=2)
    params = settings(servers[0], targets='', input_file='', request_context=json.dumps({'headers': {'Authorization': 'Bearer composite-private-secret'}}))
    repo = Mock()
    checked = []
    def launch(**options):
        # Stored parameters remain inspectable throughout a composite run.
        metadata = manager._outputs[operation].metadata()
        assert metadata['parameters']['request_context'] == params['request_context']
        checked.append(options['image'])
        return client.containers.run(**options, network='host')
    service_client = SimpleNamespace(images=client.images, containers=SimpleNamespace(run=launch))
    service = SimpleNamespace(_client=lambda: service_client)
    output = project / 'runs' / operation
    def complete(parsed, directory):
        return _complete_graph_transform('project', project, 'http://127.0.0.1', investigation.id, manifest,
            ['host-0', 'host-1'], 'host-0', params, operation, lambda _: repo, parsed, directory)
    try:
        manager._run_composite(operation, manifest.tool_key, [stage.model_dump() for stage in manifest.stages], params, output, service, complete, seed_values=seeds)
        result = manager.get(operation)
        assert result.status == 'completed', result.logs
        assert result.result['parsed_count'] == 2
        assert result.result['ingested_count'] == 2
        assert result.result['result_count'] == {'raw': 4, 'known': 2, 'mixed': 3}[input_kind]
        assert checked == (['awe/403-bypasser:1'] if input_kind == 'known' else ['projectdiscovery/httpx:latest', 'awe/403-bypasser:1'])
        if input_kind == 'mixed':
            assert (output / '_stage_inputs/stage_1/input.txt').read_text().splitlines() == [f'127.0.0.1:{servers[1].server_port}']
        handed = (output / '_stage_inputs/stage_2/input.txt').read_text().splitlines()
        assert len(handed) == 2 and all(value.startswith('http://127.0.0.1:') for value in handed)
        assert {edge.source_id for edge in graph.relationships(graph.get('project', investigation.id))} == {'host-0', 'host-1'}
        writes = repo._db.results.bulk_write.call_args.args[0]
        assert sum(write._filter['category'] == 'vuln' for write in writes) == 2
        record = manager._outputs[operation]
        artifacts = record.collect(list(TOOL_REGISTRY['awe_403_bypass'].artifact_paths))
        assert sum(artifact['name'].endswith('403-bypass-report.json') for artifact in artifacts) == 3
        assert all(row['headers'].get('Authorization') != 'Bearer composite-private-secret' for row in servers[1].requests)
    finally:
        for container in manager._containers.get(operation, []):
            container.remove(force=True)
        client.close()
        for instance, thread in zip(servers, threads):
            instance.shutdown(); instance.server_close(); thread.join()
