"""Controlled HTTP fixtures, standalone/Docker execution, and transform contracts."""
import json
import os
import subprocess
import sys
import threading
import time
import ssl
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import Mock
from urllib.parse import unquote, urlsplit

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'dockerfiles'))
sys.path.insert(0, str(ROOT / 'src'))
from forbidden_bypass.engine import execute, configuration
from forbidden_bypass.payloads import FAMILIES, generate
from forbidden_bypass.transport import context, origin
from containers.tool_registry import TOOL_REGISTRY
from containers.parsers import PARSERS

MARKER = 'owned-private-content-canary'


class Fixture(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.requests.append({'target': self.path, 'method': self.command, 'version': self.request_version, 'headers': dict(self.headers)})
        path = urlsplit(self.path).path
        mode = unquote(path).split('/')[1] if len(path.split('/')) > 1 else ''
        private = path.endswith('/private')
        mutation = self.headers.get('X-Forwarded-For') == '127.0.0.1'
        status, body = 403, b'Access denied'
        if mode == 'notblocked':
            status, body = 200, b'Public content'
        elif mode in {'header', 'candidate', 'unauthorized'} and private and mutation:
            status, body = 200, MARKER.encode()
        elif mode == 'path' and path == '/path/private;':
            status, body = 200, MARKER.encode()
        elif mode == 'encoding' and unquote(path) == '/encoding/private' and '%' in path:
            status, body = 200, MARKER.encode()
        elif mode == 'rewrite' or self.headers.get('X-Original-URL', '').startswith('/rewrite/'):
            rewritten = self.headers.get('X-Original-URL')
            if rewritten:
                status, body = (200, MARKER.encode()) if rewritten == '/rewrite/private' else (404, b'Not found')
        elif mode == 'method' and private and self.command == 'POST':
            status, body = 200, MARKER.encode()
        elif mode == 'protocol' and private and self.request_version == 'HTTP/1.0' and not self.headers.get('Host'):
            status, body = 200, MARKER.encode()
        elif mode == 'query' and private and self.path.endswith('?/'):
            status, body = 200, MARKER.encode()
        elif mode == 'wildcard' and (mutation or not private):
            status, body = 200, b'Generic welcome page'
        elif mode == 'login' and private and mutation:
            status, body = 200, b'<form><input type="password"></form>'
        elif mode == 'echo' and mutation:
            status, body = 200, f'Unknown resource {self.path}'.encode()
        elif mode == 'flaky' and private and mutation:
            self.server.flaky += 1
            status, body = (200, MARKER.encode()) if self.server.flaky % 2 else (403, b'Access denied')
        elif mode == 'state' and private and mutation:
            self.server.public = True
            status, body = 200, MARKER.encode()
        elif mode == 'state' and private and self.server.public:
            status, body = 200, MARKER.encode()
        elif mode == 'redirect' and private and mutation:
            status, body = 302, b''
        elif mode == 'rate' and private and mutation:
            status, body = 429, b'Slow down'
        elif mode == 'oversized' and private and mutation:
            status, body = 200, b'x' * 10000
        elif mode == 'custom' and 'owned-token' in path:
            status, body = 200, MARKER.encode()
        if mode == 'unauthorized' and status == 403:
            status = 401
        if 'awe-not-found-' in path and mode not in {'wildcard', 'echo'}:
            status, body = 404, b'Not found'
        self.send_response(status)
        self.send_header('Content-Type', 'text/html')
        self.send_header('Content-Length', str(len(body)))
        if status == 302:
            self.send_header('Location', f'http://127.0.0.1:{self.server.server_port}/outside/private')
        self.end_headers()
        if mode == 'slow':
            try:
                for byte in body:
                    self.wfile.write(bytes([byte])); self.wfile.flush(); time.sleep(.08)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        if self.command != 'HEAD':
            self.wfile.write(body)

    do_HEAD = do_GET
    do_OPTIONS = do_GET
    do_TRACE = do_GET
    do_POST = do_GET


@pytest.fixture
def server():
    server = ThreadingHTTPServer(('127.0.0.1', 0), Fixture)
    server.daemon_threads = True
    server.requests, server.flaky, server.public = [], 0, False
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown(); server.server_close(); thread.join()


def config(server, mode='header', **kwargs):
    return {'url': f'http://127.0.0.1:{server.server_port}/{mode}/private', 'delay': 0,
            'max_requests': 256, 'families': 'headers', 'marker': MARKER, **kwargs}


@pytest.mark.parametrize('mode,family', [
    ('header', 'headers'), ('path', 'paths'), ('encoding', 'encodings'), ('rewrite', 'rewrite'),
    ('method', 'methods'), ('protocol', 'protocol'), ('query', 'query'), ('unauthorized', 'headers'),
])
def test_each_family_confirms_private_content_and_retains_redacted_evidence(server, tmp_path, mode, family):
    settings = config(server, mode, families=family, allow_state_change=mode == 'method')
    settings['request_context'] = json.dumps({'headers': {'Authorization': 'Bearer credential-value', 'Cookie': 'session=cookie-value'}})
    settings['url'] += '?token=query-secret' if mode != 'query' else ''
    report = execute(settings, tmp_path)
    assert report['findings'], report
    assert all(finding['verification'] == 'verified_behavior' for finding in report['findings'])
    assert all(finding['facts']['negative_control_passed'] for finding in report['findings'])
    assert len(report['requests']) <= 256
    assert all(len(finding['evidence_ids']) == 7 for finding in report['findings'])
    serialized = (tmp_path / '403-bypass-report.json').read_text() + (tmp_path / '403-bypass-evidence.jsonl').read_text()
    for secret in (MARKER, 'credential-value', 'cookie-value', 'query-secret'):
        assert secret not in serialized
    parsed = PARSERS['awe_403_bypass'](tmp_path)
    assert len(parsed) == len(report['findings'])
    assert all(result.sources == ['awe_403_bypass'] and result.evidence['requests'] for result in parsed)
    if mode == 'encoding':
        assert any('%' in row['target'] for row in server.requests)
    if mode == 'protocol':
        assert any(row['version'] == 'HTTP/1.0' and row['headers'] == {} for row in server.requests)


@pytest.mark.parametrize('mode', ['closed', 'wildcard', 'login', 'echo', 'flaky', 'state', 'redirect'])
def test_negative_controls_suppress_false_positives_and_do_not_follow_redirects(server, tmp_path, mode):
    report = execute(config(server, mode), tmp_path)
    assert not report['findings'], report
    assert not any(request['target'].startswith('/outside/') for request in server.requests)
    if mode == 'state':
        assert report['coverage']['stop_reason'] == 'baseline_changed'


def test_without_private_marker_findings_remain_candidates(server, tmp_path):
    report = execute(config(server, marker=''), tmp_path)
    assert report['findings']
    assert all(finding['verification'] == 'candidate' for finding in report['findings'])


def test_default_methods_do_not_write_and_opt_in_empty_post_works(server, tmp_path):
    report = execute(config(server, 'method', families='methods'), tmp_path)
    assert not report['findings']
    assert not any(request['method'] == 'POST' for request in server.requests)
    report = execute(config(server, 'method', families='methods', allow_state_change=True), tmp_path)
    assert report['findings']


def test_budget_caps_include_controls_and_all_families_get_early_coverage(server, tmp_path):
    report = execute(config(server, 'closed', families='all', max_requests=10), tmp_path)
    assert len(report['requests']) == len(server.requests) == 10
    assert set(report['coverage']['families']) == set(FAMILIES)
    assert all(value['tested'] == 1 for value in report['coverage']['families'].values())
    assert not report['complete'] and report['outcome'] == 'inconclusive'


def test_rate_limits_truncation_and_not_blocked_outcomes(server, tmp_path):
    report = execute(config(server, 'rate'), tmp_path)
    assert report['coverage']['stop_reason'] == 'rate_limit_or_service_unavailable'
    assert len(report['requests']) == 4 and not report['findings']
    report = execute(config(server, 'oversized', max_response_bytes=1024), tmp_path)
    assert not report['findings'] and report['outcome'] == 'inconclusive'
    assert any(request.get('truncated') for request in report['requests'])
    report = execute(config(server, 'notblocked'), tmp_path)
    assert report['outcome'] == 'not_applicable' and len(report['requests']) == 2


@pytest.mark.parametrize('extra', [
    {'url': 'file:///etc/passwd'}, {'url': 'https://user:secret@host/'},
    {'max_requests': 'NaN'}, {'timeout': 'inf'}, {'delay': -1}, {'max_duration': 0},
    {'max_requests': 3}, {'max_response_bytes': 1023}, {'max_findings': 0},
    {'families': 'not-a-family'}, {'blocked_statuses': '200'}, {'marker': 'short'},
    {'path_tokens': ['bad\r\nHeader: value']}, {'path_tokens': ['bad/path']},
    {'header_payloads': '[invalid'}, {'header_payloads': [{'Content-Length': '0'}]},
    {'header_payloads': [{'Transfer-Encoding': 'chunked'}]},
    {'header_payloads': [{'X-HTTP-Method-Override': 'DELETE'}]},
    {'header_payloads': [{'X-Test': 'value\r\nInjected: secret'}]},
    {'request_context': '{"private":"malformed-secret"'},
    {'request_context': {'headers': {'X-Test': 'one\r\nInjected: secret'}}},
    {'request_context': {'url': 'https://outside.invalid/'}},
    {'request_context': {'method': 'DELETE'}}, {'allow_state_change': 'true'},
])
def test_bad_configs_do_not_send_requests_or_leak_values(server, tmp_path, extra):
    report = execute(config(server, **extra), tmp_path)
    assert report['outcome'] == 'inconclusive' and not server.requests
    assert 'malformed-secret' not in (tmp_path / '403-bypass-report.json').read_text()


def test_raw_capture_keeps_selected_target_and_headers_but_never_copies_framing(server, tmp_path):
    raw = 'GET /old-target HTTP/1.1\r\nHost: old.test\r\nAuthorization: Bearer capture-secret\r\nContent-Length: 999\r\nTransfer-Encoding: chunked\r\n\r\n'
    report = execute(config(server, request_context=json.dumps({'raw_request': raw})), tmp_path)
    assert report['findings']
    baseline = server.requests[0]
    assert baseline['target'] == '/header/private'
    assert baseline['headers']['Authorization'] == 'Bearer capture-secret'
    assert 'Transfer-Encoding' not in baseline['headers'] and 'Content-Length' not in baseline['headers']
    assert 'capture-secret' not in (tmp_path / '403-bypass-report.json').read_text()


def test_payloads_are_unique_same_origin_targets_and_do_not_normalize_paths():
    probes = list(generate('/api/private', '/api/not-found', 'token=keep', allow_writes=True, tokens=['owned-token']))
    assert len(probes) > 100
    assert all(probe.target.startswith('/') and probe.control.startswith('/') for probe in probes)
    assert any('/../' in probe.target for probe in probes)
    assert any('%252f' in probe.target for probe in probes)
    assert any('owned-token' in probe.target for probe in probes)
    assert all('token=keep' in probe.target for probe in probes)
    with pytest.raises(ValueError): context({'raw_request': 'GET https://outside.invalid/ HTTP/1.1\r\n\r\n'}, 'http://lab.invalid/')


def test_registry_transform_and_parameter_inspection_contracts(tmp_path):
    from awe_backend.config import Settings
    from awe_backend.routes.transform_catalog import _graph_transforms, _transform_params, _transform_seed
    from awe_backend.schemas import GraphEntity
    tool = TOOL_REGISTRY['awe_403_bypass']
    assert tool.category == 'vuln' and Path(tool.dockerfile).is_file()
    assert tool.execution_mode == 'active' and tool.execution_timeout > 600
    assert '403-bypass-report.json' in tool.artifact_paths
    environment = tool.build_environment(url='https://lab.invalid/?token=secret', request_context='private-context', marker=MARKER)
    assert 'private-context' in environment['AWE_403_BYPASS_CONFIG']
    assert all(secret not in tool.build_command(**{}) for secret in (MARKER, 'private-context', 'secret'))
    manifest = next(value for value in _graph_transforms(Settings()) if value.tool_key == tool.key)
    assert manifest.id == 'docker:awe_403_bypass' and manifest.requires_approval
    assert manifest.input_types == ['url', 'endpoint', 'domain', 'subdomain'] and manifest.output_types == ['vuln']
    assert manifest.relationship_types == ['has_finding']
    public, private = _transform_params(manifest, {'url': 'https://lab.invalid/?token=secret', 'request_context': 'private-context', 'marker': MARKER})
    assert public == {'url': 'https://lab.invalid/?token=secret', 'request_context': 'private-context', 'marker': MARKER}
    assert private['marker'] == MARKER
    assert _transform_seed(GraphEntity(id='target', kind='url', label='Denied', value='https://lab.invalid/private'), 'url') == 'https://lab.invalid/private'


def test_findings_ingest_into_graph_with_evidence(server, tmp_path):
    from awe_backend.config import Settings
    from awe_backend.graph_store import InvestigationStore
    from awe_backend.routes.graph import _ingest_graph_results
    from awe_backend.routes.transform_catalog import _graph_transforms
    from awe_backend.schemas import InvestigationCreate
    execute(config(server), tmp_path / 'output')
    parsed = PARSERS['awe_403_bypass'](tmp_path / 'output')
    graph = InvestigationStore(tmp_path)
    investigation = graph.create('project', InvestigationCreate(name='Bypass lab'), ['target:lab'])
    manifest = next(value for value in _graph_transforms(Settings()) if value.tool_key == 'awe_403_bypass')
    count = _ingest_graph_results('project', tmp_path, investigation.id, 'lab', Mock(), manifest, parsed, source_id='target:lab', provenance_id='bypass-job')
    assert count == len(parsed)
    entities = graph.entities(graph.get('project', investigation.id))
    assert all(entity.kind == 'vuln' and entity.data['verification'] == 'verified_behavior' for entity in entities)
    assert all(entity.data['evidence']['requests'] for entity in entities)
    assert graph.relationships(graph.get('project', investigation.id))


def test_cli_retains_report_on_invalid_config_without_printing_secrets(tmp_path):
    environment = {**os.environ, 'AWE_403_BYPASS_CONFIG': '{"secret":"do-not-log"'}
    result = subprocess.run([sys.executable, str(ROOT / 'dockerfiles/forbidden_bypass/cli.py'), '--output', str(tmp_path)], env=environment, capture_output=True, text=True)
    assert result.returncode == 2
    assert 'do-not-log' not in result.stdout + result.stderr + (tmp_path / '403-bypass-report.json').read_text()


def test_custom_header_probes_replace_existing_headers_and_keep_values_secret(server, tmp_path):
    settings = config(server, 'rewrite', families='headers', max_requests=10,
                      header_payloads=json.dumps([{'X-Original-URL': '{path}'}]),
                      blocked_statuses='401,403,404',
                      request_context={'headers': {'x-original-url': '/old-private-secret'}})
    report = execute(settings, tmp_path)
    assert report['findings'][0]['id'] == 'headers:custom-0'
    assert any(record['headers'].get('X-Original-URL') == '/rewrite/private' for record in server.requests)
    assert 'old-private-secret' not in (tmp_path / '403-bypass-report.json').read_text()


def test_public_marker_cannot_be_used_as_verification(server, tmp_path):
    report = execute(config(server, marker='Access denied'), tmp_path)
    assert report['outcome'] == 'inconclusive' and not report['findings']
    assert len(report['requests']) == 3


def test_overall_and_slow_drip_deadlines_are_bounded(server, tmp_path):
    start = time.monotonic()
    report = execute(config(server, 'slow', timeout=.15), tmp_path)
    assert report['outcome'] == 'inconclusive' and not report['findings']
    assert time.monotonic() - start < 2
    start = time.monotonic()
    report = execute(config(server, 'closed', delay=5, max_duration=1), tmp_path)
    assert report['outcome'] == 'inconclusive' and len(report['requests']) == 1
    assert time.monotonic() - start < 2


def test_tls_validation_and_explicit_test_environment_override(tmp_path):
    certificate, key = tmp_path / 'cert.pem', tmp_path / 'key.pem'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(key), '-out', str(certificate), '-days', '1', '-subj', '/CN=localhost'], check=True, capture_output=True)
    server = ThreadingHTTPServer(('127.0.0.1', 0), Fixture)
    server.daemon_threads = True
    server.requests, server.flaky, server.public = [], 0, False
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(certificate, key)
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    try:
        settings = config(server); settings['url'] = settings['url'].replace('http:', 'https:', 1)
        report = execute(settings, tmp_path / 'strict')
        assert report['outcome'] == 'inconclusive' and not server.requests
        assert report['requests'][0]['error'] == 'TLS certificate verification failed'
        report = execute({**settings, 'insecure_tls': True}, tmp_path / 'lab')
        assert report['findings']
    finally:
        server.shutdown(); server.server_close(); thread.join()


def test_parser_rejects_unverified_or_unsupported_reports(tmp_path):
    report = {'schema_version': 99, 'tool': 'awe_403_bypass'}
    destination = tmp_path / '403-bypass-report.json'
    destination.write_text(json.dumps(report))
    with pytest.raises(ValueError): PARSERS['awe_403_bypass'](tmp_path)
    report.update(schema_version=1, requests=[], findings=[{'verification': 'confirmed'}])
    destination.write_text(json.dumps(report))
    with pytest.raises(ValueError): PARSERS['awe_403_bypass'](tmp_path)


def test_coverage_catalog_includes_the_dedicated_bypass_transform():
    from awe_backend.config import Settings
    from awe_backend.routes.coverage import transform_coverage
    data = transform_coverage(Settings())
    row = next(row for row in data['rows'] if row['id'] == '403_bypass')
    assert row['verification'] == 'fixture_verified'
    assert row['registered_tool_keys'] == ['awe_403_bypass']


@pytest.mark.skipif(os.environ.get('AWE_TEST_DOCKER') != '1', reason='Enable isolated Docker checks with AWE_TEST_DOCKER=1')
@pytest.mark.parametrize('mode,family', [('header', 'headers'), ('path', 'paths'), ('encoding', 'encodings'), ('rewrite', 'rewrite'), ('method', 'methods'), ('protocol', 'protocol'), ('query', 'query')])
def test_real_docker_runner(server, tmp_path, mode, family):
    from containers.docker_manager import DockerManager
    tool = TOOL_REGISTRY['awe_403_bypass']
    settings = config(server, mode, families=family, allow_state_change=mode == 'method')
    manager = DockerManager()
    container = manager.run_container(tool.image, '', tool.container_name(), tool.get_volumes(str(tmp_path)), tool.build_environment(**settings), network='host')
    try:
        assert container.wait(timeout=30)['StatusCode'] == 0, container.logs().decode()
        assert PARSERS[tool.key](tmp_path)
        assert MARKER not in container.logs().decode()
        assert (tmp_path / '403-bypass-report.json').stat().st_uid == os.getuid()
        assert (tmp_path / '403-bypass-report.json').stat().st_mode & 0o777 == 0o600
    finally:
        container.remove(force=True)


@pytest.mark.skipif(os.environ.get('AWE_TEST_DOCKER') != '1', reason='Enable isolated Docker checks with AWE_TEST_DOCKER=1')
def test_production_operation_runner_executes_and_parses_real_container(server, tmp_path):
    import docker
    from types import SimpleNamespace
    from awe_backend.docker_operations import DockerOperationManager
    from awe_backend.schemas import DockerOperation
    client = docker.from_env()
    # Only the fixture's network is changed; use the production runner's shell,
    # tool configuration, output mounts, logging, exit handling, and parser.
    service_client = SimpleNamespace(images=client.images, containers=SimpleNamespace(run=lambda **options: client.containers.run(**options, network='host')))
    service = SimpleNamespace(_client=lambda: service_client)
    manager = DockerOperationManager()
    manager._items['fixture'] = DockerOperation(id='fixture', kind='tool.awe_403_bypass', status='running')
    parsed, _ = manager._run_tool_sync('fixture', 'awe_403_bypass', config(server), tmp_path, service)
    assert parsed and all(row.verification == 'verified_behavior' for row in parsed)
    assert MARKER not in '\n'.join(manager.get('fixture').logs)
    client.close()
