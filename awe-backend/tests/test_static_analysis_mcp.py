from test_mcp import instance, rpc, call


def test_static_analysis_module_is_discoverable_and_preserves_project_and_permission_grants(instance):
    app, client, first, second, grant, csrf = instance
    token = grant(modules=['static-analysis'], permissions=['read'], allow_global=False)['token']
    tools = rpc(client, token, 'tools/list')['tools']
    names = {tool['name'] for tool in tools}
    assert 'awe.static-analysis.status' in names and 'awe.static-analysis.findings' in names
    assert 'awe.static-analysis.settings' not in names and 'awe.static-analysis.clear' not in names
    skill = rpc(client, token, 'resources/read', {'uri': 'awe://skills/static-analysis/SKILL.md'})['contents'][0]['text']
    assert 'No target traffic' in skill and 'verified vulnerabilities' in skill
    status = call(client, token, 'awe.static-analysis.status', {'path': {'project_id': first}})
    assert not status.get('isError') and status['structuredContent']['data']['passive_only']
    denied = call(client, token, 'awe.static-analysis.status', {'path': {'project_id': second}})
    assert denied['structuredContent']['status'] == 403
    denied = call(client, token, 'awe.static-analysis.clear', {'path': {'project_id': first}})
    assert denied['structuredContent']['status'] == 403
    assert app.state.mcp.catalog.capabilities['awe.static-analysis.clear'].permission == 'admin'
