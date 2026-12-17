"""Read already-recorded passive observations into service graphs."""
import hashlib
from contextlib import closing
import json
from pathlib import Path
import sqlite3
from urllib.parse import urlsplit

from .schemas import GraphEntity, GraphRelationship
from .service_hosts import host_matches, service_host, service_endpoint
from .service_networks import seed_entity
from .static_analysis.service_facts import endpoint_id as service_endpoint_id


def service_analysis_records(project_id: str, directory: Path, patterns: list[str] | None = None, urls: set[str] | None = None):
    path = directory / '.awe-static-analysis.sqlite3'
    if not path.is_file() or not (patterns or urls):
        return [], []
    def matches(url):
        try:
            return service_endpoint(url) in (urls or set()) or host_matches(service_host(urlsplit(url).hostname or '', wildcard=False), patterns or [])
        except ValueError:
            return False
    technologies = []
    entities, edges = {}, {}
    def connect(source, target, kind):
        identifier = 'analysis-link:' + hashlib.sha256((source + '\0' + target + '\0' + kind).encode()).hexdigest()[:32]
        edges[identifier] = GraphRelationship(id=identifier, source_id=source, target_id=target, kind=kind, source='derived')
    with closing(sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True, timeout=1)) as db:
        db.row_factory = sqlite3.Row
        state = db.execute('SELECT value FROM state WHERE id=1').fetchone()
        if not state:
            return [], []
        generation = json.loads(state['value']).get('generation', '')
        for raw in db.execute("SELECT id,payload,status,notes FROM findings WHERE generation=? AND status<>'dismissed' ORDER BY last_seen DESC LIMIT 10000", (generation,)):
            finding = json.loads(raw['payload'])
            url = str(finding.get('url', ''))
            try:
                host = service_host(urlsplit(url).hostname or '', wildcard=False)
            except ValueError:
                continue
            if not matches(url):
                continue
            if finding.get('kind') == 'technology':
                details = finding.get('details') or {}
                if isinstance(details.get('name'), str):
                    technologies.append(dict(name=details['name'], version=details.get('version', ''), url=url, categories=details.get('categories', []),
                        confidence=details.get('confidence', .5), evidence=finding.get('evidence', [])[:20],
                        provenance=[{'source': 'awe-passive', 'observation_id': raw['id'], 'project_id': project_id},
                                    *({'source': 'capture', 'capture_id': e['capture_id']} for e in finding.get('evidence', []) if e.get('capture_id'))]))
                continue
            parent = seed_entity(host)
            entities.setdefault(parent.id, parent)
            endpoint_id = service_endpoint_id(service_endpoint(url))
            entities.setdefault(endpoint_id, GraphEntity(id=endpoint_id, kind='endpoint', label=url[:500], value=url[:4096], source='derived', data={'url': url, 'method': finding.get('method', 'GET')}, provenance=[{'source': 'static-analysis', 'project_id': project_id}]))
            connect(parent.id, endpoint_id, 'serves')
            identifier = 'analysis:' + raw['id']
            entities[identifier] = GraphEntity(id=identifier, kind='observation', label=str(finding.get('title', finding.get('kind', 'Observation')))[:500], value=url[:4096], source='derived',
                confidence={'high': .9, 'medium': .6, 'low': .3}.get(finding.get('confidence'), .5), severity=str(finding.get('severity', 'info')),
                data={**finding, 'analysis_id': raw['id'], 'review_status': raw['status'], 'notes': raw['notes']},
                provenance=[{'source': 'static-analysis', 'observation_id': raw['id'], 'project_id': project_id}, *({'source': 'capture', 'capture_id': evidence['capture_id']} for evidence in finding.get('evidence', []) if isinstance(evidence, dict) and evidence.get('capture_id'))])
            connect(endpoint_id, identifier, 'has_observation')
            details = finding.get('details') or {}
            if isinstance(details, dict) and isinstance(details.get('parameter'), str):
                parameter = details['parameter']
                parameter_id = 'analysis-param:' + hashlib.sha256((url + '\0' + parameter).encode()).hexdigest()[:32]
                entities.setdefault(parameter_id, GraphEntity(id=parameter_id, kind='param', label=parameter[:500], value=parameter[:4096], source='derived', data={'url': url, 'name': parameter}, provenance=[{'source': 'static-analysis', 'observation_id': raw['id']}]))
                connect(endpoint_id, parameter_id, 'has_param'); connect(parameter_id, identifier, 'has_observation')
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='technology_outputs'").fetchone():
            for raw in db.execute('SELECT payload FROM technology_outputs ORDER BY id LIMIT 10000'):
                item = json.loads(raw['payload'])
                if matches(item.get('url', '')):
                    technologies.append(item)
    if technologies:
        from .technology import technology_graph
        tech_nodes, tech_edges = technology_graph(technologies)
        for node in tech_nodes:
            nodes_host = urlsplit(node.data.get('url', '')).hostname
            if node.kind == 'endpoint' and nodes_host:
                host_node = seed_entity(nodes_host)
                entities.setdefault(host_node.id, host_node)
                connect(host_node.id, node.id, 'serves')
            entities[node.id] = node
        edges.update({edge.id: edge for edge in tech_edges})
    return list(entities.values()), list(edges.values())
