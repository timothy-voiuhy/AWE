"""Local inbox integration fixture. No MongoDB, live proxy or external providers."""
import argparse
from pathlib import Path
import sys
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'awe-backend'))
from bson import ObjectId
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
    captures = []

    class Traffic:
        def find_one(self, query, projection=None):
            return next((row for row in captures if all(row.get(k) == v for k, v in query.items())), None)

    app.dependency_overrides[get_repository_factory] = lambda: SimpleNamespace(traffic=lambda: Traffic())

    @app.post('/__fixture/{project_id}/captures')
    def seed(project_id: str, payload: dict = Body()):
        row = dict(_id=ObjectId(), project_id=project_id, **payload)
        captures.append(row)
        return dict(id=str(row['_id']))

    uvicorn.run(app, host='127.0.0.1', port=args.port, lifespan='off', log_level='warning')
