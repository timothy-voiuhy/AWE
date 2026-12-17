import base64
import json
import socket

from bson import ObjectId
import pytest

from awe_backend.static_analysis.engine import analyze
from awe_backend.static_analysis.models import AnalysisSettings


def capture(body, mime='text/html', url='https://example.test/search?q=hello-world', request_body='', request_type=''):
    return {'_id': ObjectId(), 'request': {'url': url, 'method': 'GET', 'headers': {'Content-Type': request_type}, 'body': request_body},
            'response': {'headers': {'Content-Type': mime}, 'body': body}}


def run(body, mime='text/html', **kwargs):
    return analyze(capture(body, mime, **kwargs), AnalysisSettings(), 'test-key', lambda url: url.startswith('https://example.test/'))


def kinds(result, kind):
    return [item for item in result['findings'] if item['kind'] == kind]


def test_reflection_records_capture_context_and_encoded_forms():
    c = capture('<p>hello-world</p><script>"hello-world"</script>')
    result = analyze(c, AnalysisSettings(), 'key', lambda _: True)
    items = kinds(result, 'reflection')
    assert {i['details']['context'] for i in items} == {'HTML text', 'script'}
    assert all(i['evidence'][0]['capture_id'] == str(c['_id']) for i in items)
    result = run('<p>&lt;hello&gt;</p>', url='https://example.test/?q=%3Chello%3E')
    assert kinds(result, 'reflection')[0]['details']['encoding'] == 'HTML-escaped'


def test_url_inputs_cover_query_json_and_forms_without_claiming_ssrf():
    result = run('', url='https://example.test/?callback=https%3A%2F%2Fother.test&name=ordinary', request_type='application/json', request_body=json.dumps({'config': {'endpoint': 'http://internal.test'}, 'password': 'not-for-output'}))
    inputs = kinds(result, 'url-input')
    assert {i['details']['parameter'] for i in inputs} == {'callback', 'config.endpoint'}
    assert all(i['details']['server_fetch_verified'] is False for i in inputs)
    password = next(i for i in kinds(result, 'parameter') if i['details']['parameter'] == 'password')
    assert password['details']['value'] == 'not-for-output'
    assert kinds(run('', request_type='application/x-www-form-urlencoded', request_body='url=hello-world'), 'url-input')[0]['confidence'] == 'low'


def test_ast_extracts_templates_endpoints_parameters_and_local_flow():
    code = '''// fetch('/not-a-real-endpoint')
const params = new URLSearchParams(location.search);
const query = params.get('query');
const alias = query;
node.innerHTML = alias;
fetch('/api/users?limit=10', {method: 'POST'});
fetch(`/api/users/${query}`);
fetch(query);
'''
    result = run(code, 'application/javascript')
    endpoints = kinds(result, 'endpoint')
    assert not any('not-a-real' in json.dumps(i) for i in endpoints)
    assert any(i['details']['method'] == 'POST' for i in endpoints)
    assert any(i['details']['dynamic'] for i in endpoints)
    assert kinds(result, 'parameter')[1 if kinds(result, 'parameter')[0]['rule_id'] == 'discovery' else 0]['details']['parameter'] == 'query'
    flow = kinds(result, 'dom-flow')[0]
    assert flow['evidence'][0]['line'] == 5
    assert flow['details']['sources'][0]['line'] == 2
    assert kinds(result, 'request-url-control')
    assert not result['warnings']


@pytest.mark.parametrize('code', [
    'const q=location.hash; node.textContent=q;',
    'let q=location.hash; q="safe"; node.innerHTML=q;',
    'const q=DOMPurify.sanitize(location.hash); node.innerHTML=q;',
    'function render(location){node.innerHTML=location.hash;}',
    'const location={hash:"safe"}; node.innerHTML=location.hash;',
    'function other(){const q=location.hash;} node.innerHTML=q;',
])
def test_no_flow_for_safe_sinks_overwrites_sanitizer_or_shadowed_sources(code):
    assert not kinds(run(code, 'application/javascript'), 'dom-flow')


def test_inline_script_offsets_are_response_coordinates_with_unicode():
    body = '<p>世界</p>\n<script>\nnode.innerHTML=location.hash;\n</script>'
    flow = kinds(run(body), 'dom-flow')[0]
    assert flow['evidence'][0]['line'] == 3
    assert body[flow['evidence'][0]['offset']:].startswith('node.innerHTML')


def test_credentials_and_evidence_retain_original_values_even_if_rule_disabled():
    secret = 'ghp_' + 'AbCd1234' * 5
    private = '-----BEGIN PRIVATE KEY-----\n' + 'MIIabCDef0123456789' * 70 + '\n-----END PRIVATE KEY-----'
    body = f'<p>hello-world</p><script>const token="{secret}";</script>\n{private}'
    c = capture(body)
    result = analyze(c, AnalysisSettings(), 'key', lambda _: True)
    serialized = json.dumps(result)
    assert secret in serialized and 'MIIabCDef0123456789' in serialized
    assert len(kinds(result, 'credential')) == 2
    assert kinds(result, 'credential')[0]['details']['value'] == secret
    for item in result['findings']:
        for evidence in item['evidence']:
            if evidence['section'] != 'response.body':
                continue
            start = evidence['snippet_start']
            assert evidence['snippet'] == body[start:start + len(evidence['snippet'])]
    assert '[redacted' not in serialized
    other = analyze(c, AnalysisSettings(disabled_rules=['secrets']), 'key', lambda _: True)
    assert not kinds(other, 'credential') and secret in json.dumps(other)


def test_binary_truncation_malformed_js_and_rule_controls():
    c = capture(base64.b64encode(b'\x00binary').decode(), 'application/octet-stream')
    c['response']['body_encoding'] = 'base64'
    assert not kinds(analyze(c, AnalysisSettings(), 'key', lambda _: True), 'reflection')
    c = capture('A' * 20000)
    result = analyze(c, AnalysisSettings(max_body_bytes=16384), 'key', lambda _: True)
    assert result['coverage'] == 'partial'
    assert run('const invalid = {', 'application/javascript')['coverage'] == 'partial'
    assert not kinds(analyze(capture('hello-world'), AnalysisSettings(disabled_rules=['reflection']), 'key', lambda _: True), 'reflection')


def test_html_api_inventory_and_captured_map_only():
    result = run('<form action="/submit" method="post"><input name="account"></form><a href="https://outside.test/admin">outside</a>')
    assert any(i['details'].get('parameter') == 'account' for i in result['findings'])
    assert any(i['details'].get('in_scope') is False for i in kinds(result, 'endpoint'))
    result = run(json.dumps({'openapi': '3.0.0', 'paths': {'/users/{id}': {'get': {'parameters': [{'name': 'id'}]}}}}), 'application/json')
    assert kinds(result, 'endpoint')[0]['details']['parameters'] == ['id']
    result = run(json.dumps({'version': 3, 'sources': ['webpack:///app.js'], 'sourcesContent': ['const x = 1;']}), 'application/json')
    assert kinds(result, 'source-map')[0]['details']['embedded_sources'] == 1


def test_analysis_is_offline(monkeypatch):
    def blocked(*args, **kwargs):
        raise AssertionError('Analysis must not open network sockets')
    monkeypatch.setattr(socket, 'socket', blocked)
    result = run('<script src="https://external.test/script.js"></script>\n//# sourceMappingURL=https://external.test/app.map')
    assert kinds(result, 'endpoint') and kinds(result, 'source-map')


def test_fetch_json_and_axios_request_fields_are_inventory_only():
    result = run('''fetch('/api/save', {method: 'POST', body: JSON.stringify({account: input, password: value})});
axios({url: '/api/search', method: 'GET', params: {query: value}});
axios.post('/api/create', {name: value});''', 'application/javascript')
    parameters = {i['details']['parameter'] for i in kinds(result, 'parameter')}
    assert {'account', 'password', 'query', 'name'} <= parameters
    endpoints = [i for i in kinds(result, 'endpoint') if i['details']['endpoint'].endswith('/api/save')]
    assert len(endpoints) == 1 and endpoints[0]['details']['method'] == 'POST'


def test_json_script_is_not_javascript_and_named_passwords_remain_visible():
    result = run('<p>hello-world</p><script type="application/ld+json">{"password":"a secret phrase"}</script>')
    assert 'a secret phrase' in json.dumps(result)
    assert result['coverage'] == 'complete'


def test_long_identifiers_do_not_cause_unbounded_regex_backtracking():
    import time
    start = time.monotonic()
    result = run('a' * 500000, 'text/plain')
    assert time.monotonic() - start < 5
    assert result['coverage'] == 'complete'


@pytest.mark.parametrize('definition,expected', [
    ({'openapi': '3.0.0', 'servers': [{'url': '/api/v2'}]}, 'https://example.test/api/v2/users'),
    ({'swagger': '2.0', 'host': 'api.example.test', 'basePath': '/v1', 'schemes': ['https']}, 'https://api.example.test/v1/users'),
])
def test_api_server_and_base_path_are_respected(definition, expected):
    definition['paths'] = {'/users': {'parameters': [{'name': 'tenant'}], 'get': {'parameters': [{'name': 'limit'}]}}}
    endpoints = kinds(run(json.dumps(definition), 'application/json'), 'endpoint')
    assert endpoints[0]['details']['endpoint'] == expected
    assert set(endpoints[0]['details']['parameters']) == {'tenant', 'limit'}


def test_original_url_query_encoding_userinfo_and_fragment_are_retained():
    url = 'https://user:pass@example.test/path?query=a%20b&token=real-value#section'
    result = run('<p>a b c</p>', url=url)
    assert result['findings'] and all(item['url'] == url for item in result['findings'])
    result = run('fetch("/api?token=actual-token&filter=a%20b#state")', 'application/javascript')
    assert kinds(result, 'endpoint')[0]['details']['endpoint'] == 'https://example.test/api?token=actual-token&filter=a%20b#state'
    assert '[redacted' not in json.dumps(result)


def test_url_inputs_cookies_and_sensitive_reflections_show_captured_values():
    result = run('<p>actual-token</p>', url='https://example.test/?token=actual-token&callback=https%3A%2F%2Finternal.test%2Fcallback%3Fkey%3Dabc')
    assert kinds(result, 'reflection')[0]['details']['parameter'] == 'token'
    candidate = kinds(result, 'url-input')[0]
    assert candidate['details']['value'] == 'https://internal.test/callback?key=abc'
    assert 'https://internal.test/callback?key=abc' in candidate['evidence'][0]['snippet']
    c = capture('')
    cookie = 'session=actual-cookie; Path=/'
    c['response']['headers']['Set-Cookie'] = cookie
    result = analyze(c, AnalysisSettings(), 'key', lambda _: True)
    assert kinds(result, 'cookie-flags')[0]['evidence'][0]['snippet'] == 'Set-Cookie: ' + cookie


def test_original_value_display_keeps_legacy_observation_ids():
    import hashlib
    import hmac
    result = run('fetch("/api?token=actual-token")', 'application/javascript')
    source_identity = 'https://example.test/search?q=%5Bredacted%5D'
    endpoint_identity = 'https://example.test/api?token=%5Bredacted%5D'
    endpoint = kinds(result, 'endpoint')[0]
    legacy_key = '\n'.join(('javascript', 'endpoint', 'GET', source_identity, endpoint_identity + ':GET'))
    assert endpoint['id'] == hmac.new(b'test-key', legacy_key.encode(), hashlib.sha256).hexdigest()[:32]
    parameter = next(item for item in kinds(result, 'parameter') if item['rule_id'] == 'javascript')
    legacy_key = '\n'.join(('javascript', 'parameter', 'GET', source_identity, 'URL query:' + endpoint_identity + ':token'))
    assert parameter['id'] == hmac.new(b'test-key', legacy_key.encode(), hashlib.sha256).hexdigest()[:32]
