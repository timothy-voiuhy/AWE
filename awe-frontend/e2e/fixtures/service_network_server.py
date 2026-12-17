"""Isolated API fixture: local JSON graphs, no Mongo, proxy or tool execution."""
import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'awe-backend'))

from awe_backend.config import Settings
from awe_backend.main import create_app
from awe_backend.routes import graph
from awe_backend.schemas import NetworkEdge, NetworkGraph, NetworkNode
from awe_backend.routes.dependencies import get_repository_factory
from awe_backend.static_analysis.manager import analysis_manager
from awe_backend.static_analysis.engine import analyze
from awe_backend.static_analysis.models import AnalysisSettings
from fastapi import Body
from bson import ObjectId
from types import SimpleNamespace
import uvicorn


def evidence(directory, target, repositories):
    return NetworkGraph(nodes=[
        NetworkNode(id='target:' + target, kind='target', label=target),
        NetworkNode(id='subdomain:login.example.test', kind='subdomain', label='login.example.test', data={'domain': 'login.example.test'}),
        NetworkNode(id='subdomain:billing.example.test', kind='subdomain', label='billing.example.test', data={'domain': 'billing.example.test'}),
        NetworkNode(id='tech:nginx', kind='tech', label='nginx'),
        NetworkNode(id='tech:postgres', kind='tech', label='PostgreSQL'),
        NetworkNode(id='port:login:443', kind='port', label='443/tcp', data={'host': 'login.example.test', 'port': 443}),
    ], edges=[NetworkEdge(source_id=a, target_id=b, kind=kind) for a, b, kind in [
        ('target:' + target, 'subdomain:login.example.test', 'has_subdomain'),
        ('target:' + target, 'subdomain:billing.example.test', 'has_subdomain'),
        ('subdomain:login.example.test', 'tech:nginx', 'uses_tech'),
        ('subdomain:billing.example.test', 'tech:nginx', 'uses_tech'),
        ('subdomain:billing.example.test', 'tech:postgres', 'uses_tech'),
        ('subdomain:login.example.test', 'port:login:443', 'has_port'),
    ]])


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--port', type=int, required=True)
    parser.add_argument('--workspace', type=Path, required=True)
    args = parser.parse_args()
    graph._network_graph = evidence
    settings = Settings(workspace_dir=args.workspace, auth_enabled=False)
    app = create_app(settings)
    captures = []
    class Cursor:
        def __init__(self, rows): self.rows = rows
        def sort(self, *args): self.rows.sort(key=lambda row: row['_id'], reverse=True); return self
        def limit(self, count): self.rows = self.rows[:count]; return self
        def max_time_ms(self, *args): return self
        def __iter__(self): return iter(self.rows)
    class Captures:
        def find(self, query, projection=None):
            return Cursor([{**row, 'request': {k: v for k, v in row['request'].items() if k != 'body'}, 'response': {k: v for k, v in row['response'].items() if k != 'body'}} for row in captures])
    app.dependency_overrides[get_repository_factory] = lambda: SimpleNamespace(traffic=lambda: Captures())
    @app.post('/__fixture/{project_id}/captures')
    def seed_captures(project_id: str, payload: dict = Body()):
        store, state, *_ = analysis_manager(settings).context(project_id)
        for item in payload['captures']:
            row = {'_id': ObjectId(), 'project_id': project_id, 'host': item['url'].split('/')[2],
                   'request': {'url': item['url'], 'method': 'GET', 'headers': {'Referer': item['referer']} if item.get('referer') else {}},
                   'response': {'status_code': item.get('status_code', 200), 'headers': {'Content-Type': 'text/html', **item.get('headers', {})}, 'body': item.get('body', '')}}
            captures.append(row)
            if payload.get('analyze', True):
                store.checkpoint(state['generation'], str(row['_id']), analyze(row, AnalysisSettings(), 'fixture', lambda _: True))
        if payload.get('analyze_backlog'):
            for row in sorted((row for row in captures if row['project_id'] == project_id), key=lambda item: item['_id']):
                store.checkpoint(state['generation'], str(row['_id']), analyze(row, AnalysisSettings(), 'fixture', lambda _: True))
        return {'saved': len(payload['captures'])}
    # Suppress application background services; this fixture only serves saved data.
    uvicorn.run(app, host='127.0.0.1', port=args.port, lifespan='off', log_level='warning')
