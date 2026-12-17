from bson import ObjectId
from pydantic import ValidationError
import pytest

from awe_backend.static_analysis.engine import analyze
from awe_backend.static_analysis.models import AnalysisSettings, Review
from awe_backend.static_analysis.store import AnalysisStore


def result(identifier=None):
    capture = {'_id': identifier or ObjectId(), 'request': {'url': 'https://example.test/?q=hello-world'}, 'response': {'headers': {'Content-Type': 'text/html'}, 'body': '<p>hello-world</p>'}}
    return str(capture['_id']), analyze(capture, AnalysisSettings(), 'key', lambda _: True)


def test_checkpoint_is_atomic_idempotent_and_survives_restart(tmp_path):
    store = AnalysisStore(tmp_path)
    state = store.synchronize('scope')
    identifier, data = result()
    assert store.checkpoint(state['generation'], identifier, data)
    assert not store.checkpoint(state['generation'], identifier, data)
    restarted = AnalysisStore(tmp_path)
    assert restarted.state()['cursor'] == identifier
    assert restarted.state()['processed'] == 1
    assert all(i['count'] == 1 for i in restarted.listing()['items'])
    assert 'evidence' not in restarted.listing()['items'][0]
    assert restarted.get(data['findings'][0]['id'])['evidence']


def test_dedupe_bounded_samples_and_review_survive_reanalysis(tmp_path):
    store = AnalysisStore(tmp_path)
    state = store.synchronize('scope')
    for _ in range(30):
        capture_id, data = result()
        assert store.checkpoint(state['generation'], capture_id, data)
    identifier = data['findings'][0]['id']
    assert store.get(identifier)['count'] == 30
    assert len(store.get(identifier)['evidence']) == 20
    store.review(identifier, Review(status='reviewed', notes='Analyst note'))
    reset = store.reset()
    assert store.listing()['total'] == 0
    store.checkpoint(reset['generation'], capture_id, data)
    item = store.get(identifier)
    assert item['status'] == 'reviewed' and item['notes'] == 'Analyst note'
    assert item['count'] == 1 and len(item['evidence']) == 1


def test_scope_reset_pause_and_clear_reject_inflight_results(tmp_path):
    store = AnalysisStore(tmp_path)
    state = store.synchronize('old-scope')
    identifier, data = result()
    store.synchronize('narrowed-scope')
    assert not store.checkpoint(state['generation'], identifier, data)
    current = store.state()
    store.configure(AnalysisSettings(enabled=False))
    assert not store.checkpoint(current['generation'], identifier, data)
    store.configure(AnalysisSettings())
    assert store.checkpoint(current['generation'], identifier, data)
    store.reset(clear=True)
    assert not store.state()['settings']['enabled']
    assert not store.checkpoint(current['generation'], identifier, data)
    assert store.count() == 0


def test_rule_or_body_changes_reset_cursor_delay_does_not(tmp_path):
    store = AnalysisStore(tmp_path)
    state = store.synchronize('scope')
    identifier, data = result()
    store.checkpoint(state['generation'], identifier, data)
    assert store.configure(AnalysisSettings(delay_ms=2000))['cursor'] == identifier
    reset = store.configure(AnalysisSettings(disabled_rules=['reflection']))
    assert reset['cursor'] == '' and reset['generation'] != state['generation']


def test_discovery_revision_changes_only_for_new_observations(tmp_path):
    store = AnalysisStore(tmp_path)
    state = store.synchronize('scope')
    assert state['observation_revision'] == ''
    identifier, data = result()
    store.checkpoint(state['generation'], identifier, data)
    revision = store.state()['observation_revision']
    assert revision
    next_identifier, repeated = result()
    store.checkpoint(state['generation'], next_identifier, repeated)
    assert store.state()['observation_revision'] == revision
    extra = dict(repeated['findings'][0], id='different-observation')
    store.checkpoint(state['generation'], str(ObjectId()), dict(findings=[extra]))
    assert store.state()['observation_revision'] != revision


def test_filters_paging_export_and_project_isolation(tmp_path):
    one = tmp_path / 'one'; one.mkdir()
    two = tmp_path / 'two'; two.mkdir()
    store, other = AnalysisStore(one), AnalysisStore(two)
    state = store.synchronize('scope')
    identifier, data = result()
    store.checkpoint(state['generation'], identifier, data)
    assert other.listing()['total'] == 0
    assert store.listing(category='reflections')['total'] == 1
    assert store.listing(search='hello-world')['total'] == 2  # Original values are searchable in both reflections and input inventory.
    assert store.listing(status='dismissed')['total'] == 0
    assert store.listing(confidence='low')['total'] == 0
    assert store.listing(page_size=1)['items']
    assert len(store.listing(page=2, page_size=1)['items']) == 1
    assert len(store.listing(export=True)['items']) == 2
    assert store.listing(category='unknown')['total'] == 0


def test_limits_and_failures_are_visible_and_validated(tmp_path, monkeypatch):
    import awe_backend.static_analysis.store as module
    monkeypatch.setattr(module, 'MAX_FINDINGS', 1)
    store = AnalysisStore(tmp_path)
    state = store.synchronize('scope')
    identifier, data = result()
    store.checkpoint(state['generation'], identifier, data)
    assert store.count() == 1 and store.state()['limited'] == 1
    store.checkpoint(state['generation'], str(ObjectId()), dict(findings=[], coverage='partial', warnings=['Test failure']), failed=True)
    assert store.state()['failed'] == 1 and store.state()['partial'] == 1
    assert store.state()['last_warnings'] == ['Test failure']
    with pytest.raises(ValidationError):
        AnalysisSettings(delay_ms=0)
