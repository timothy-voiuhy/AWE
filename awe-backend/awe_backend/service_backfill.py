"""Bounded indexing of existing capture metadata when a service is marked."""
from pymongo.errors import PyMongoError
from pymongo import timeout

from .routes.traffic_helpers import _traffic_belongs_to_project, _traffic_project_query


def backfill_entry_points(project_id, repositories, analysis):
    store, state, matcher, project, scope = analysis.context(project_id)
    try:
        projection = {'_id': 1, 'project_id': 1, 'host': 1, 'method': 1, 'status_code': 1, 'tool_source': 1,
                      'request.url': 1, 'request.method': 1, 'request.headers': 1, 'request.initiator_url': 1,
                      'response.status_code': 1, 'response.headers': 1, 'initiator_url': 1}
        with timeout(2):
            rows = list(repositories.traffic().find(_traffic_project_query(project_id, project.target, scope), projection)
                        .sort('_id', -1).limit(2001).max_time_ms(1500))
        captures = [row for row in rows[:2000] if _traffic_belongs_to_project(row, project_id, project.target, scope)
                    and matcher.matches(str((row.get('request') or {}).get('url') or ''))]
        store.index_service_metadata(state['generation'], captures)
        store.service_backfill_status(state['generation'], 'Initial service indexing used the latest 2,000 captures. Older captures continue through passive analysis.' if len(rows) > 2000 else '')
    except (PyMongoError, OSError, ValueError, AttributeError, TypeError):
        store.service_backfill_status(state['generation'], 'Existing capture metadata is unavailable. The passive analysis worker will continue building this network as captures become available.')
