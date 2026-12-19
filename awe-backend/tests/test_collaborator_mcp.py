from test_mcp import instance, rpc, call


def test_collaborator_discovery_read_write_and_project_grants(instance):
    app, client, first, second, grant, csrf = instance
    reader = grant(modules=['collaborator'], permissions=['read'], allow_global=False)['token']
    tools = {tool['name'] for tool in rpc(client, reader, 'tools/list')['tools']}
    assert 'awe.collaborator.status' in tools and 'awe.collaborator.interactions' in tools
    assert 'awe.collaborator.import_interactions' not in tools
    skill = rpc(client, reader, 'resources/read', {'uri': 'awe://skills/collaborator/SKILL.md'})['contents'][0]['text']
    assert 'exact provider reference' in skill
    assert not call(client, reader, 'awe.collaborator.status', {'path': {'project_id': first}}).get('isError')
    assert call(client, reader, 'awe.collaborator.status', {'path': {'project_id': second}})['structuredContent']['status'] == 403
    args = {'path': {'project_id': first, 'provider_id': 'manual'}, 'body': {'events': [{'external_id': 'saved-event', 'protocol': 'dns', 'occurred_at': '2026-12-18T10:00:00Z'}]}}
    assert call(client, reader, 'awe.collaborator.import_interactions', args)['structuredContent']['status'] == 403
    writer = grant(modules=['collaborator'], permissions=['read', 'write'], allow_global=False)['token']
    imported = call(client, writer, 'awe.collaborator.import_interactions', args)
    assert imported['structuredContent']['data']['inserted'] == 1
    assert app.state.mcp.catalog.capabilities['awe.collaborator.import_interactions'].permission == 'write'
    assert app.state.mcp.catalog.capabilities['awe.collaborator.prune_expired'].permission == 'admin'
