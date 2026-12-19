"""Isolated results/scope API fixture with an in-memory result repository."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'awe-backend'))
from fastapi import Body
import uvicorn
from awe_backend.config import Settings
from awe_backend.main import create_app
from awe_backend.routes.dependencies import get_repository_factory


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--port', type=int, required=True)
    parser.add_argument('--workspace', type=Path, required=True)
    args = parser.parse_args()
    app = create_app(Settings(workspace_dir=args.workspace, auth_enabled=False))
    saved = {}

    class Repository:
        def __init__(self, project): self.project = project
        def get_results_project(self, category=None):
            return [row for row in saved.get(self.project, []) if not category or row['category'] == category]
        def get_reviewed_keys(self, category): return set()
        def get_session(self, session):
            return dict(id=session) if session in {'one', 'two'} else None
        def get_results(self, session, category=None, limit=1000):
            return [row for row in self.get_results_project(category) if row['session_id'] == session][:limit]
        def list_sessions(self, limit):
            return [dict(id=value, source_key='fixture', name='Session ' + value, started_at='2026-12-18T10:00:00Z', completed_at=None, target='example.test', status='completed') for value in ['one', 'two']]

    app.dependency_overrides[get_repository_factory] = lambda: lambda directory: Repository(directory.name)

    @app.post('/__fixture/{project_id}/results')
    def seed(project_id: str, payload: dict = Body()):
        saved[project_id] = payload['rows']
        return dict(saved=len(payload['rows']))

    uvicorn.run(app, host='127.0.0.1', port=args.port, lifespan='off', log_level='warning')
