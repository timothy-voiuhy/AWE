import base64
import io
import json
from pathlib import Path
import zipfile

import pytest
from fastapi.testclient import TestClient

from awe_backend.config import Settings
from awe_backend.main import create_app
from awe_backend.notebook import NotebookError, NoteConflict, NoteNotFound, NotebookStore
from awe_backend.notebook_schemas import NoteCreate, NoteUpdate
from awe_backend.projects import ProjectStore
from awe_backend.schemas import ProjectCreate


@pytest.fixture
def notebook(tmp_path):
    projects = ProjectStore(tmp_path)
    project = projects.create(ProjectCreate(name='Notebook', target='https://example.test'))
    return NotebookStore(projects.project_dir(project.id))


def edit(store, note, **changes):
    current = store.get(note['id'])
    values = {key:current[key] for key in NoteCreate.model_fields if key in current}
    values.update(changes)
    return store.update(note['id'], NoteUpdate(**values, expected_revision=current['revision']))


def test_attachment_deletion_checks_references_revision_and_preserves_notes(notebook):
    attachment = notebook.upload('evidence.png', b'\x89PNG\xff\x00\x81')
    other = notebook.upload('keep.txt', b'Keep this attachment')
    source = notebook.create(NoteCreate(title='Evidence', folder='Research/Web', content=f"![proof](../../{attachment['path']}#preview)"))
    trashed = notebook.create(NoteCreate(title='Old evidence', content=f"[[{attachment['path']}]]"))
    notebook.trash(trashed['id'], trashed['revision'])
    code = notebook.create(NoteCreate(title='Code', content=f"`[example]({attachment['path']})`"))
    info = notebook.attachment_info(attachment['id'])
    assert {n['id'] for n in info['references']} == {source['id'], trashed['id']}
    with pytest.raises(NoteConflict, match='reference'):
        notebook.delete_attachment(attachment['id'], info['revision'])
    with pytest.raises(NoteConflict, match='changed'):
        notebook.delete_attachment(attachment['id'], '0'*64, True)
    notebook.delete_attachment(attachment['id'], info['revision'], True)
    assert not (notebook.root/attachment['path']).exists()
    assert [a['id'] for a in notebook.index()['attachments']] == [other['id']]
    assert notebook.get(source['id']) == source
    assert notebook.get(code['id']) == code
    assert notebook.get(trashed['id'], True)['content'] == trashed['content']
    with pytest.raises(NoteNotFound):
        notebook.attachment_info(attachment['id'])
    with pytest.raises(NoteNotFound):
        notebook.delete_attachment('../outside', info['revision'])


def test_attachment_delete_rolls_back_binary_file_and_index(notebook, monkeypatch):
    attachment = notebook.upload('binary.png', b'\x89PNG\xff\x00\x81')
    info = notebook.attachment_info(attachment['id'])
    atomic = notebook._atomic
    def fail_index(path, raw):
        if path == notebook.index_file:
            raise OSError('Disk full')
        atomic(path, raw)
    monkeypatch.setattr(notebook, '_atomic', fail_index)
    with pytest.raises(OSError):
        notebook.delete_attachment(attachment['id'], info['revision'])
    monkeypatch.setattr(notebook, '_atomic', atomic)
    assert notebook.attachment(attachment['id'])[0].read_bytes() == b'\x89PNG\xff\x00\x81'
    assert notebook.attachment_info(attachment['id']) == info
    assert not (notebook.state/'pending.json').exists()


def test_binary_attachment_recovers_after_interrupted_delete(notebook):
    raw = b'\x89PNG\xff\x00\x81'
    attachment = notebook.upload('binary.png', raw)
    path, _ = notebook.attachment(attachment['id'])
    path.unlink()
    (notebook.state/'pending.json').write_text(json.dumps({'version':2, 'before':[{'path':path.relative_to(notebook.project).as_posix(), 'content_base64':base64.b64encode(raw).decode()}]}))
    assert notebook.attachment(attachment['id'])[0].read_bytes() == raw


def test_legacy_migration_preserves_original_and_old_api(tmp_path):
    projects = ProjectStore(tmp_path)
    project = projects.create(ProjectCreate(name='Legacy', target='example.test'))
    folder = projects.project_dir(project.id)
    (folder/'notes.md').write_text('# Existing notes\n\nKeep this evidence.')
    store = NotebookStore(folder)
    first = store.index()['notes'][0]
    assert first['title'] == 'Project notes'
    assert store.get(first['id'])['content'] == '# Existing notes\n\nKeep this evidence.'
    assert store.index()['notes'][0]['id'] == first['id']
    projects.put_notes(project.id, 'Updated through legacy API')
    assert projects.get_notes(project.id) == 'Updated through legacy API'
    assert len(store.index()['notes']) == 1
    assert (folder/'notes.md').read_text() == '# Existing notes\n\nKeep this evidence.'


def test_nested_folders_wikilinks_markdown_aliases_and_rename_rewrite(notebook):
    target = notebook.create(NoteCreate(title='Authentication', folder='Research/Web', aliases=['Auth'], tags=['web/auth']))
    source = notebook.create(NoteCreate(title='Findings', content='[[Auth#Cookies|session notes]]\n[Read](Research/Web/Authentication.md#Cookies)\n`[[Auth]]`\n\n```md\n[[Auth]]\n```'))
    index = notebook.index()
    summary = next(note for note in index['notes'] if note['id'] == target['id'])
    assert summary['backlinks'] == [source['id']]
    assert len(next(note for note in index['notes'] if note['id'] == source['id'])['links']) == 2
    renamed = edit(notebook, target, title='Session management', folder='Findings')
    content = notebook.get(source['id'])['content']
    assert '[[Findings/Session management#Cookies|session notes]]' in content
    assert '(Findings/Session%20management.md#Cookies)' in content
    assert '`[[Auth]]`' in content and '```md\n[[Auth]]\n```' in content
    assert renamed['id'] == target['id']
    assert len(notebook.versions(source['id'])) == 1
    notebook.move_folder('Findings', 'Reports/Identity')
    assert notebook.get(target['id'])['folder'] == 'Reports/Identity'
    assert '[[Reports/Identity/Session management#Cookies|session notes]]' in notebook.get(source['id'])['content']


def test_save_conflicts_history_restore_trash_and_no_silent_overwrite(notebook):
    original = notebook.create(NoteCreate(title='Log', content='First version'))
    latest = edit(notebook, original, content='Second version', properties={'status':'reviewed', 'risk':4, 'confirmed':True})
    with pytest.raises(NoteConflict):
        notebook.update(original['id'], NoteUpdate(title='Log', content='Stale edit', expected_revision=original['revision']))
    assert notebook.get(original['id'])['content'] == 'Second version'
    history = notebook.versions(original['id'])
    restored = notebook.restore_version(original['id'], history[0]['revision'], latest['revision'])
    assert restored['content'] == 'First version'
    notebook.trash(restored['id'], restored['revision'])
    assert notebook.index()['notes'][0]['deleted_at']
    notebook.create(NoteCreate(title='Log', content='A different note'))
    with pytest.raises(NoteConflict):
        notebook.restore(restored['id'])
    recovered = notebook.restore(restored['id'], name='Recovered log')
    assert recovered['id'] == original['id'] and recovered['content'] == 'First version'


def test_folder_delete_requires_confirmation_and_restores_members(notebook):
    first = notebook.create(NoteCreate(title='One', folder='Investigation/Subfolder', content='Data'))
    with pytest.raises(NoteConflict):
        notebook.delete_folder('Investigation')
    notebook.delete_folder('Investigation', True)
    assert notebook.get(first['id'], True)['deleted_at']
    notebook.restore(first['id'])
    assert 'Investigation/Subfolder' in notebook.index()['folders']


def test_search_tags_properties_templates_daily_and_markdown_import_export(notebook):
    template = notebook.create(NoteCreate(title='My template', folder='Templates', content='# {{title}}\n\n{{date}} [[Index]]', tags=['research'], properties={'status':'draft'}, is_template=True))
    note = notebook.create(NoteCreate(title='Example', folder='Research', template_id=template['id']))
    assert note['content'].startswith('# Example') and '{{date}}' not in note['content']
    assert note['tags'] == ['research'] and note['properties']['status'] == 'draft'
    result = notebook.index('tag:research path:Research "Example" -missing')
    assert [item['id'] for item in result['notes'] if item['matches']] == [note['id']]
    assert notebook.daily('2026-11-29')['id'] == notebook.daily('2026-11-29')['id']
    imported = notebook.import_markdown('External.md', b'---\ntags: [imported]\naliases: [Outside]\nreviewed: true\ndate: 2026-11-29\n---\n# External content')
    assert imported['tags'] == ['imported'] and imported['properties']['date'] == '2026-11-29'
    exported, name = notebook.export(imported['id'])
    assert name == 'External.md' and '# External content' in exported.read_text()
    archive, _ = notebook.export()
    with zipfile.ZipFile(archive) as files:
        assert 'Research/Example.md' in files.namelist()
        assert 'Templates/My template.md' in files.namelist()
    assert 'External content' in notebook.report_text()
    assert '{{title}}' not in notebook.report_text()


def test_attachment_links_remain_valid_when_note_moves(notebook):
    attachment = notebook.upload('evidence.txt', b'Captured observation')
    note = notebook.create(NoteCreate(title='Evidence', content=f"[Evidence]({attachment['path']})"))
    moved = edit(notebook, note, folder='Research/Subfolder')
    assert '../../.attachments/' in moved['content']
    assert notebook.attachment(attachment['id'])[0].read_bytes() == b'Captured observation'
    archive, _ = notebook.export()
    with zipfile.ZipFile(archive) as files:
        assert attachment['path'] in files.namelist()
    assert notebook.duplicate(note['id'])['content'] == moved['content']


@pytest.mark.parametrize('value', ['../escape', '/absolute', 'one//two', 'one/../two', 'one\\two', '.hidden', 'CON'])
def test_unsafe_paths_are_rejected(notebook, value):
    with pytest.raises(NotebookError):
        notebook.create(NoteCreate(title='Note', folder=value))


def test_symlinks_external_changes_and_atomic_rollback(notebook, tmp_path, monkeypatch):
    note = notebook.create(NoteCreate(title='Safe', content='Original'))
    path = notebook.root/'Safe.md'
    path.write_text(path.read_text() + '\nExternally edited')
    with pytest.raises(NoteConflict):
        notebook.update(note['id'], NoteUpdate(title='Safe', content='Stale', expected_revision=note['revision']))
    current = notebook.get(note['id'])
    original_atomic = notebook._atomic
    failed = False
    def fail_index(path, content):
        nonlocal failed
        if path == notebook.index_file and not failed:
            failed = True
            raise OSError('Disk full')
        return original_atomic(path, content)
    monkeypatch.setattr(notebook, '_atomic', fail_index)
    with pytest.raises(OSError):
        edit(notebook, current, title='Renamed', content='Changed')
    assert notebook.get(note['id'])['content'] == current['content']
    assert path.exists() and not (notebook.root/'Renamed.md').exists()
    outside = tmp_path/'external.md';outside.write_text('Outside')
    path.unlink();path.symlink_to(outside)
    with pytest.raises(NotebookError):
        notebook.get(note['id'])


def test_notebook_http_round_trip_is_project_scoped_and_authenticated(tmp_path):
    settings = Settings(workspace_dir=tmp_path, auth_enabled=False)
    client = TestClient(create_app(settings))
    first = client.post('/api/v1/projects', json={'name':'First', 'target':'example.test'}).json()
    second = client.post('/api/v1/projects', json={'name':'Second', 'target':'example.test'}).json()
    base = f"/api/v1/projects/{first['id']}/notebook"
    created = client.post(base+'/notes', json={'title':'HTTP note', 'content':'Original', 'tags':['research']})
    assert created.status_code == 201, created.text
    note = created.json()
    saved = client.put(base+'/notes/'+note['id'], json={'title':'HTTP note', 'content':'Updated', 'expected_revision':note['revision']})
    assert saved.status_code == 200, saved.text
    assert client.put(base+'/notes/'+note['id'], json={'title':'HTTP note', 'content':'Stale', 'expected_revision':note['revision']}).status_code == 409
    assert client.get(f"/api/v1/projects/{second['id']}/notebook/notes/{note['id']}").status_code == 404
    uploaded = client.post(base+'/attachments', files={'upload':('evidence.txt', b'Evidence', 'text/plain')})
    assert uploaded.status_code == 201, uploaded.text
    attachment = client.get(base+'/attachments/'+uploaded.json()['id'])
    assert attachment.content == b'Evidence' and attachment.headers['x-content-type-options'] == 'nosniff'
    exported = client.get(base+'/export')
    with zipfile.ZipFile(io.BytesIO(exported.content)) as archive:
        assert 'HTTP note.md' in archive.namelist()
    assert client.delete(base+'/notes/'+note['id'], params={'revision':saved.json()['revision']}).status_code == 204
    assert client.post(base+'/notes/'+note['id']+'/restore', json={}).status_code == 200
    authenticated = TestClient(create_app(settings.model_copy(update={'auth_enabled':True, 'auth_file':tmp_path/'account.json'})))
    assert authenticated.get(base).status_code == 401
    setup = authenticated.post('/api/v1/auth/setup', json={'username':'owner', 'password':'notebook-test-password'})
    assert setup.status_code == 201
    assert authenticated.post(base+'/notes', json={'title':'No CSRF'}).status_code == 403


def test_templates_relocate_attachment_links_and_keep_external_properties(notebook):
    attachment = notebook.upload('screenshot.png', b'fake-image-data')
    original = notebook.create(NoteCreate(title='Finding', content=f"![Evidence]({attachment['path']})\n[[Other]]"))
    template = notebook.duplicate(original['id'], name='Finding template', parent='Templates', is_template=True)
    assert '../.attachments/' in template['content']
    created = notebook.create(NoteCreate(title='Investigation', folder='Research/Web', template_id=template['id']))
    assert '../../.attachments/' in created['content']
    note = notebook.create(NoteCreate(title='Other'))
    path = notebook.root/'Finding.md'
    path.write_text(path.read_text().replace('"tags": []', '"tags": ["external"]'))
    edit(notebook, note, title='Renamed other')
    assert notebook.get(original['id'])['tags'] == ['external']
    assert '[[Renamed other]]' in notebook.get(original['id'])['content']


def test_interrupted_transaction_recovers_previous_markdown_and_index(notebook):
    note = notebook.create(NoteCreate(title='Durable', content='Saved content'))
    path = notebook.root/'Durable.md'
    original = path.read_text()
    journal = notebook.state/'pending.json'
    journal.write_text(json.dumps({'version':1, 'before':[{'path':'notes/Durable.md', 'content':original}]}))
    path.write_text('Partially written update')
    restored = NotebookStore(notebook.project)
    assert restored.get(note['id'])['content'] == 'Saved content'
    assert not journal.exists()
    journal.write_text(json.dumps({'version':1, 'before':[{'path':'../outside', 'content':'Unsafe'}]}))
    with pytest.raises(NotebookError):
        restored.index()


def test_unclosed_code_blocks_do_not_create_or_rewrite_links(notebook):
    target = notebook.create(NoteCreate(title='Literal'))
    source = notebook.create(NoteCreate(title='Code', content='```markdown\n[[Literal]]'))
    assert next(item for item in notebook.index()['notes'] if item['id'] == source['id'])['links'] == []
    edit(notebook, target, title='New literal')
    assert notebook.get(source['id'])['content'] == '```markdown\n[[Literal]]'


def test_template_variables_apply_to_typed_properties(notebook):
    template = notebook.create(NoteCreate(title='Property template', folder='Templates', content='{{project}} / {{title}}', properties={'date':'{{date}}', 'project':'{{project}}', 'confirmed':False}, is_template=True))
    note = notebook.create(NoteCreate(title='Instantiated', template_id=template['id']))
    assert note['content'] == 'Notebook / Instantiated'
    assert note['properties']['project'] == 'Notebook'
    assert note['properties']['confirmed'] is False
    assert len(note['properties']['date']) == 10


def test_interrupted_trash_restore_recovers_the_trashed_file(notebook):
    note = notebook.create(NoteCreate(title='Recovery', content='Keep this note'))
    notebook.trash(note['id'], note['revision'])
    trash = notebook.state/'trash'/f"{note['id']}.md"
    original = trash.read_text()
    original_index = notebook.index_file.read_text()
    active = notebook.root/'Recovery.md'
    trash.rename(active)
    data = json.loads(original_index);data['notes'][note['id']]['deleted_at'] = None
    notebook.index_file.write_text(json.dumps(data))
    (notebook.state/'pending.json').write_text(json.dumps({'version':1,'before':[
        {'path':'notes/Recovery.md','content':None},
        {'path':f".awe-notebook/trash/{note['id']}.md",'content':original},
        {'path':'.awe-notebook/index.json','content':original_index},
    ]}))
    restored = NotebookStore(notebook.project).get(note['id'], True)
    assert restored['deleted_at'] and restored['content'] == 'Keep this note'
    assert trash.exists() and not active.exists()


def test_read_snapshot_blocks_writes_until_copy_finishes(notebook):
    from concurrent.futures import ThreadPoolExecutor
    import threading
    note = notebook.create(NoteCreate(title='Snapshot', content='Before export'))
    entered = threading.Event()
    def change():
        entered.set()
        return edit(NotebookStore(notebook.project), note, content='After export')
    with ThreadPoolExecutor(max_workers=1) as executor:
        with notebook.snapshot():
            future = executor.submit(change)
            assert entered.wait(3)
            assert not future.done()
            assert 'Before export' in (notebook.root/'Snapshot.md').read_text()
        assert future.result(timeout=5)['content'] == 'After export'


def test_json_import_pretty_prints_without_rounding_numbers(notebook):
    raw = b'{"openapi":"3.0.0","id":9007199254740993,"value":1.234567890123456789,"id":1e+30,"paths":{}}'
    note = notebook.import_markdown('swagger.json', raw)
    assert note['title'] == 'swagger'
    assert note['content'].startswith('```json\n{\n  "openapi": "3.0.0"')
    assert '"id": 9007199254740993' in note['content']
    assert '"value": 1.234567890123456789' in note['content']
    assert '"id": 1e+30' in note['content']
    assert not notebook.index()['attachments']
    with pytest.raises(NotebookError, match='Invalid JSON'):
        notebook.import_markdown('bad.json', b'{"paths":')
    assert len(notebook.index()['notes']) == 1


def test_large_json_import_keeps_document_as_linked_attachment(notebook):
    raw = json.dumps({'swagger':'2.0', 'description':'evidence ' * 120_000, 'paths':{}}).encode()
    assert len(raw) > 1_000_000
    note = notebook.import_markdown('swagger.json', raw, 'API/Specs')
    attachment = notebook.index()['attachments'][0]
    assert note['folder'] == 'API/Specs'
    assert note['content'] == f"[swagger.json](../../{attachment['path']})\n"
    path, _ = notebook.attachment(attachment['id'])
    assert json.loads(path.read_text()) == json.loads(raw)
    assert '\n  "swagger": "2.0"' in path.read_text()
    assert notebook.get(note['id'])['content'] == note['content']


def test_json_attachment_edits_validate_and_detect_concurrent_changes(notebook):
    attachment = notebook.upload('swagger.json', b'{"openapi":"3.0.0","id":9007199254740993}')
    original = notebook.json_attachment(attachment['id'])
    content = '{\n  "openapi": "3.1.0",\n  "id": 9007199254740993\n}'
    updated = notebook.update_json_attachment(attachment['id'], content, original['revision'])
    assert updated['content'] == content
    assert updated['attachment']['id'] == attachment['id']
    assert updated['attachment']['path'] == attachment['path']
    assert updated['attachment']['size'] == len(content.encode())
    assert updated['revision'] != original['revision']
    with pytest.raises(NoteConflict):
        notebook.update_json_attachment(attachment['id'], '{"stale":true}', original['revision'])
    for invalid in ['{"partial":', '{"value":NaN}', '{"value":Infinity}']:
        with pytest.raises(NotebookError, match='Invalid JSON'):
            notebook.update_json_attachment(attachment['id'], invalid, updated['revision'])
    assert notebook.attachment(attachment['id'])[0].read_text() == content
    assert notebook.update_json_attachment(attachment['id'], content, updated['revision']) == updated
    text = notebook.upload('evidence.txt', b'Other evidence')
    with pytest.raises(NotebookError, match='Only JSON attachments'):
        notebook.json_attachment(text['id'])
    with pytest.raises(NotebookError, match='20 MiB'):
        notebook.update_json_attachment(attachment['id'], 'x' * (20 * 1024 * 1024 + 1), updated['revision'])


def test_json_attachment_failed_write_rolls_back_file_and_metadata(notebook, monkeypatch):
    attachment = notebook.upload('spec.json', b'{"original":true}')
    original = notebook.json_attachment(attachment['id'])
    atomic = notebook._atomic
    failed = False
    def fail_index(path, raw):
        nonlocal failed
        if path == notebook.index_file and not failed:
            failed = True
            raise OSError('Disk full')
        return atomic(path, raw)
    monkeypatch.setattr(notebook, '_atomic', fail_index)
    with pytest.raises(OSError):
        notebook.update_json_attachment(attachment['id'], '{"updated":true}', original['revision'])
    assert notebook.json_attachment(attachment['id']) == original
    assert not (notebook.state/'pending.json').exists()


def test_json_edit_http_routes_are_project_scoped_and_require_csrf(tmp_path):
    settings = Settings(workspace_dir=tmp_path, auth_enabled=False)
    client = TestClient(create_app(settings))
    project = client.post('/api/v1/projects', json={'name':'JSON editor', 'target':'example.test'}).json()
    other = client.post('/api/v1/projects', json={'name':'Other project', 'target':'example.test'}).json()
    base = f"/api/v1/projects/{project['id']}/notebook"
    attachment = client.post(base+'/attachments', files={'upload':('api.json', b'{"original":true}', 'application/json')}).json()
    url = base+'/attachments/'+attachment['id']+'/json'
    opened = client.get(url)
    assert opened.status_code == 200
    assert opened.headers['cache-control'] == 'private, no-store'
    initial = opened.json()
    values = {'content':'{"updated":true}', 'expected_revision':initial['revision']}
    assert client.put(url, json=values).status_code == 200
    assert client.put(url, json=values).status_code == 409
    assert client.put(url, json={'content':'invalid', 'expected_revision':initial['revision']}).status_code == 400
    assert client.get(url.replace(project['id'], other['id'])).status_code == 404
    assert client.put(url.replace(project['id'], other['id']), json=values).status_code == 404
    assert client.get(base+'/attachments/'+attachment['id']).content == b'{"updated":true}'
    authenticated = TestClient(create_app(settings.model_copy(update={'auth_enabled':True, 'auth_file':tmp_path/'json-account.json'})))
    assert authenticated.get(url).status_code == 401
    assert authenticated.put(url, json=values).status_code == 401
    metadata_url = url.removesuffix('/json')+'/metadata'
    metadata = client.get(metadata_url)
    assert metadata.status_code == 200 and metadata.headers['cache-control'] == 'private, no-store'
    revision = metadata.json()['revision']
    delete_url = url.removesuffix('/json')+'?revision='+revision
    assert authenticated.get(metadata_url).status_code == 401
    assert authenticated.delete(delete_url).status_code == 401
    assert client.get(metadata_url.replace(project['id'], other['id'])).status_code == 404
    assert client.delete(delete_url.replace(project['id'], other['id'])).status_code == 404
    assert authenticated.post('/api/v1/auth/setup', json={'username':'owner', 'password':'json-editor-test-password'}).status_code == 201
    assert authenticated.put(url, json=values).status_code == 403
    assert authenticated.delete(delete_url).status_code == 403
    assert client.delete(delete_url).status_code == 204
    assert client.get(metadata_url).status_code == 404
    assert client.get(url.removesuffix('/json')).status_code == 404
