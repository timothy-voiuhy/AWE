"""Original values remain available through inspection and data exports."""
import pytest
from cryptography.fernet import InvalidToken
from awe_backend.crawler.engine import CrawlEngine
from awe_backend.crawler.manager import CrawlManager, export_request
from awe_backend.crawler.models import CrawlOptions, Persona
from awe_backend.crawler.store import CrawlStore
from awe_backend.config import Settings
from awe_backend.routes.transform_catalog import _transform_params
from awe_backend.schemas import ProjectCreate, TransformManifest


def test_saved_settings_read_original_config_after_restart_and_reconfigure(tmp_path):
    options = CrawlOptions(
        seeds=['https://example.test/?token=original%2fvalue&token=other#fragment'],
        personas=[Persona(password='original-password', headers={'X-Custom': 'header-value'},
                          params={'token': 'query-value'}, totp_secret='totp-value',
                          storage_state={'cookies': [{'name': 'session', 'value': 'cookie-value'}]},
                          steps=[{'action': 'fill', 'selector': '#password', 'value': 'fill-value'}])],
        field_values={'password': 'form-value'},
        definitions=[{'name': 'definition', 'document': '{"token":"definition-value"}'}],
    )
    store = CrawlStore(tmp_path, 'test-key')
    identifier = store.create(options, {})['id']
    # Model an older run with incomplete display metadata and intact config.
    store.update(identifier, options={'personas': [{'name': 'Anonymous'}]})
    restored = CrawlStore(tmp_path, 'test-key')
    visible = restored.get(identifier)['options']
    assert visible['personas'][0]['password'] == 'original-password'
    assert visible['personas'][0]['steps'][0]['value'] == 'fill-value'
    assert visible['personas'][0]['storage_state'] == options.personas[0].storage_state
    assert visible['field_values'] == options.field_values
    assert visible['definitions'] == options.definitions
    assert visible['seeds'] == options.seeds
    options.personas[0].password = 'updated-password'
    assert restored.reconfigure(identifier, options)['options']['personas'][0]['password'] == 'updated-password'
    assert b'original-password' not in store.path.read_bytes()
    assert b'updated-password' not in store.path.read_bytes()


def test_exports_preserve_exact_urls_duplicate_headers_and_body_without_mutation():
    record = {
        'url': 'https://user:password@example.test/a?token=%2f&token=two+words#fragment',
        'headers': [['Set-Cookie', 'session=one'], ['Set-Cookie', 'session=two']],
        'request_headers': [['Authorization', 'Bearer original'], ['X-Custom', 'value']],
        'body': 'AAH/', 'request_body': 'original-body',
    }
    assert export_request(record) == record
    omitted = export_request(record, include_bodies=False)
    assert omitted['body'] == omitted['request_body'] == ''
    assert omitted['body_omitted'] is True
    assert record['request_body'] == 'original-body' and record['body'] == 'AAH/'


def test_comparison_distinguishes_sensitive_query_values(tmp_path):
    manager = CrawlManager(Settings(workspace_dir=tmp_path, secret_key='fixture'))
    project = manager.projects.create(ProjectCreate(name='Comparison', target='https://example.test'))
    store = manager.store(project.id)
    options = CrawlOptions(seeds=['https://example.test'])
    left, right = [store.create(options, {})['id'] for _ in range(2)]
    for run, token in ((left, 'first'), (right, 'second')):
        store.request(run, 0, {'url': f'https://example.test/?token={token}', 'method': 'GET', 'status': 200})
    comparison = manager.compare(project.id, left, right)
    assert [row['url'] for row in comparison['removed']] == ['https://example.test/?token=first']
    assert [row['url'] for row in comparison['added']] == ['https://example.test/?token=second']
    assert not comparison['changed']


def test_run_parameter_inspection_keeps_all_secret_field_styles():
    manifest = TransformManifest(id='fixture', tool_key='fixture', display_name='Fixture', parameters=[
        {'key': 'token', 'type': 'secret'}, {'key': 'password', 'default': 'secret'},
        {'key': 'url', 'type': 'text', 'sensitive': True},
    ])
    params = {'token': 'original-token', 'password': 'original-password',
              'url': 'https://example.test/?key=%2f#fragment', 'count': 3}
    stored, credentials = _transform_params(manifest, params)
    assert stored == params and stored is not params
    assert credentials == {key: params[key] for key in ('token', 'password', 'url')}


def test_crawler_diagnostics_retain_original_values():
    message = ValueError('https://example.test/?token=original#fragment password=original-password')
    assert CrawlEngine.diagnostic_message(None, message) == str(message)


def test_recovery_can_update_status_without_decrypting_settings(tmp_path):
    store = CrawlStore(tmp_path, 'original-key')
    run = store.create(CrawlOptions(seeds=['https://example.test']), {})
    locked = CrawlStore(tmp_path, 'different-key')
    locked.recover_all()
    assert locked.get(run['id'], include_options=False)['status'] == 'interrupted'
    with pytest.raises(InvalidToken):
        locked.get(run['id'])
    assert store.get(run['id'])['options']['seeds'] == ['https://example.test']
