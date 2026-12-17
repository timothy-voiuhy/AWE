from bson import ObjectId

from awe_backend.schemas import ProjectCreate
from awe_backend.static_analysis.engine import analyze
from awe_backend.static_analysis.manager import AnalysisManager
from awe_backend.static_analysis.models import AnalysisSettings, Review
from awe_backend.static_analysis.store import AnalysisStore
from test_backups import backup, mongo, inspect  # Dedicated test-container fixtures.


def test_analysis_backup_roundtrip_remaps_evidence_preserves_review_and_pauses(backup):
    service = AnalysisManager(backup.settings)
    project = backup.store.create(ProjectCreate(name='Portable analysis', target='https://example.test'))
    store, state, *_ = service.context(project.id)
    capture = {'_id': ObjectId(), 'project_id': project.id, 'host': 'example.test',
               'request': {'url': 'https://example.test/?q=hello-world'}, 'response': {'headers': {'Content-Type': 'text/html'}, 'body': 'hello-world'}}
    backup.client.awe_proxy_traffic.traffic.insert_one(capture)
    data = analyze(capture, AnalysisSettings(), backup.settings.secret_key, lambda _: True)
    store.checkpoint(state['generation'], str(capture['_id']), data)
    identifier = data['findings'][0]['id']
    store.review(identifier, Review(status='reviewed', notes='Portable review'))
    archive, _ = backup.export(project_id=project.id)
    preview = inspect(backup, archive)
    imported = backup.import_project(preview['token'])
    restored = service.context(imported.id)[0]
    assert restored.state()['settings']['enabled'] is False
    assert restored.state()['imported']
    item = restored.get(identifier)
    assert item['notes'] == 'Portable review' and item['status'] == 'reviewed'
    new_capture = backup.client.awe_proxy_traffic.traffic.find_one({'project_id': imported.id})
    assert item['evidence'][0]['capture_id'] == str(new_capture['_id'])
    assert item['evidence'][0]['capture_id'] != str(capture['_id'])
    resumed = restored.configure(AnalysisSettings())
    assert resumed['generation'] != state['generation'] and resumed['cursor'] == ''
    assert restored.count() == 0  # Historical counts cannot be double-counted on resumed work.
