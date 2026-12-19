from bson import ObjectId
from awe_backend.collaborator import CollaboratorStore, CorrelationInput, EventBatch, EventReview
from awe_backend.schemas import ProjectCreate
from test_backups import backup, mongo, inspect


def test_collaborator_project_backup_roundtrip(backup):
    project = backup.store.create(ProjectCreate(name='Portable inbox', target='example.test'))
    capture = ObjectId()
    backup.client.awe_proxy_traffic.traffic.insert_one({'_id': capture, 'project_id': project.id, 'host': 'example.test'})
    inbox = CollaboratorStore(backup.store.project_dir(project.id))
    inbox.save_correlation(CorrelationInput(provider_id='manual', external_reference='saved-ref', label='Portable reference', capture_id=str(capture)))
    identifier = inbox.ingest('manual', EventBatch(events=[{'external_id': 'saved-event', 'external_reference': 'saved-ref', 'protocol': 'http',
                              'occurred_at': '2026-12-18T10:00:00Z', 'request': 'original evidence'}]))['ids'][0]
    inbox.review(identifier, EventReview(expected_revision=1, status='reviewed', notes='Retain my notes'))
    archive, _ = backup.export(project_id=project.id)
    restored_project = backup.import_project(inspect(backup, archive)['token'])
    restored = CollaboratorStore(backup.store.project_dir(restored_project.id))
    row = restored.get(identifier)
    assert row['notes'] == 'Retain my notes' and row['request'] == 'original evidence'
    assert row['correlation']['capture_id'] != str(capture)
    assert backup.client.awe_proxy_traffic.traffic.find_one({'_id': ObjectId(row['correlation']['capture_id']), 'project_id': restored_project.id})
    assert restored.status()['total'] == 1
