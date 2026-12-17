from test_mcp import instance, rpc, call


def test_service_network_ingestion_obeys_network_grants_and_project_boundary(instance):
    _, client, first, second, grant, _ = instance
    token = grant(modules=['network'], permissions=['read', 'write'], allow_global=False)['token']
    names = {tool['name'] for tool in rpc(client, token, 'tools/list')['tools']}
    assert 'awe.network.create_service_network' in names
    assert 'awe.network.ingest_service_network' in names
    created = call(client, token, 'awe.network.create_service_network', {
        'path': {'project_id': first}, 'body': {'name': 'Identity', 'membership': {'follow_discovery': False}}})
    assert not created.get('isError'), created
    row = created['structuredContent']['data']
    path = {'project_id': first, 'network_id': row['id']}
    ingested = call(client, token, 'awe.network.ingest_service_network', {
        'path': path, 'body': {'source': 'local-analysis', 'source_id': 'one',
                             'entities': [{'external_id': 'gateway', 'kind': 'component', 'label': 'Identity gateway'}]}})
    assert not ingested.get('isError'), ingested
    assert len(ingested['structuredContent']['data']['entity_ids']) == 1
    denied = call(client, token, 'awe.network.get_service_network', {
        'path': {**path, 'project_id': second}})
    assert denied['structuredContent']['status'] == 403
    reader = grant(modules=['network'], permissions=['read'], allow_global=False)['token']
    denied = call(client, reader, 'awe.network.ingest_service_network', {
        'path': path, 'body': {'source': 'local-analysis', 'source_id': 'two'}})
    assert denied['structuredContent']['status'] == 403


def test_entry_point_and_technology_contracts_are_available_without_execution_grants(instance, monkeypatch):
    from awe_backend import service_backfill
    monkeypatch.setattr(service_backfill, 'backfill_entry_points', lambda *args: None)
    _, client, first, second, grant, _ = instance
    token = grant(modules=['network', 'static-analysis'], permissions=['read', 'write'], allow_global=False)['token']
    names = {tool['name'] for tool in rpc(client, token, 'tools/list')['tools']}
    assert 'awe.network.mark_service_entry_points' in names
    assert 'awe.static-analysis.ingest_technology_outputs' in names
    row = call(client, token, 'awe.network.create_service_network', {'path': {'project_id': first}, 'body': {'name': 'Automatic'}})['structuredContent']['data']
    marked = call(client, token, 'awe.network.mark_service_entry_points', {'path': {'project_id': first, 'network_id': row['id']},
                  'body': {'targets': [{'kind': 'url', 'value': 'https://example.test/app'}]}})
    assert not marked.get('isError'), marked
    assert marked['structuredContent']['data']['membership']['auto_discover'] is True
    body = {'source': 'local-provider', 'source_id': 'fixture', 'observations': [{'name': 'Fixture engine', 'url': 'https://example.test/app'}]}
    imported = call(client, token, 'awe.static-analysis.ingest_technology_outputs', {'path': {'project_id': first}, 'body': body})
    assert not imported.get('isError'), imported
    assert imported['structuredContent']['data']['changed'] == 1
    denied = call(client, token, 'awe.static-analysis.technology_outputs', {'path': {'project_id': second}})
    assert denied['structuredContent']['status'] == 403
    reader = grant(modules=['network', 'static-analysis'], permissions=['read'], allow_global=False)['token']
    denied = call(client, reader, 'awe.static-analysis.ingest_technology_outputs', {'path': {'project_id': first}, 'body': body})
    assert denied['structuredContent']['status'] == 403
