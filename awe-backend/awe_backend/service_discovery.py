"""Bounded graph traversal of saved traffic relationships, anchored to service entry points."""
from collections import deque
from contextlib import closing
import json
import sqlite3
from urllib.parse import urlsplit

from .schemas import GraphEntity, GraphRelationship
from .service_hosts import host_matches
from .service_networks import seed_entity
from .static_analysis.service_facts import endpoint_id

MAX_SERVICE_ENDPOINTS = 1500
MAX_SERVICE_LINKS = 4000


def discovered_service(directory, row):
    membership = row.membership
    if not membership.auto_discover or not membership.entry_points:
        return [], [], set(), {}
    urls, endpoint_data, links = set(), {}, {}
    blocked = set(membership.excluded_entity_ids)
    def allowed(url):
        return endpoint_id(url) not in blocked and not host_matches(urlsplit(url).hostname or '', membership.excluded_hosts)
    entries = [url for url in membership.entry_points if allowed(url)]
    urls.update(entries)
    path = directory / '.awe-static-analysis.sqlite3'
    coverage = dict(entry_points=len(entries), observed_endpoints=0, referenced_endpoints=0, relationships=0,
                    max_endpoints=MAX_SERVICE_ENDPOINTS, max_relationships=MAX_SERVICE_LINKS, truncated=False,
                    attribution='Captured referrers, initiator metadata, redirects and source references; shared-host traffic without a relationship is not attributed.')
    if path.is_file():
        with closing(sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True, timeout=1)) as db:
            db.row_factory = sqlite3.Row
            tables = {item[0] for item in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if {'state', 'service_endpoints', 'service_links'} <= tables:
                state = json.loads(db.execute('SELECT value FROM state WHERE id=1').fetchone()[0])
                generation = state['generation']
                coverage['indexing_notice'] = state.get('service_backfill_warning', '')
                conditions, values = [], [generation]
                for entry in entries:
                    conditions.append('url=?'); values.append(entry)
                    if membership.entry_path_prefix:
                        prefix = entry.rstrip('/') + '/'
                        conditions.append("url LIKE ? ESCAPE '\\'")
                        values.append(prefix.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%')
                if conditions:
                    for item in db.execute('SELECT url,payload FROM service_endpoints WHERE generation=? AND (' + ' OR '.join(conditions) + ') ORDER BY url LIMIT ?', [*values, MAX_SERVICE_ENDPOINTS + 1]):
                        if allowed(item['url']):
                            if len(urls) >= MAX_SERVICE_ENDPOINTS:
                                coverage['truncated'] = True; break
                            urls.add(item['url']); endpoint_data[item['url']] = json.loads(item['payload'])
                queue = deque((url, 0) for url in sorted(urls))
                visited = set()
                while queue and len(links) < MAX_SERVICE_LINKS:
                    current, depth = queue.popleft()
                    if current in visited:
                        continue
                    visited.add(current)
                    if depth >= membership.discovery_depth:
                        if db.execute("SELECT 1 FROM service_links WHERE generation=? AND json_extract(payload,'$.source')=? LIMIT 1", (generation, current)).fetchone():
                            coverage['truncated'] = True
                        continue
                    for raw in db.execute("SELECT id,payload FROM service_links WHERE generation=? AND json_extract(payload,'$.source')=? ORDER BY id LIMIT ?", (generation, current, MAX_SERVICE_LINKS - len(links) + 1)):
                        item = json.loads(raw['payload'])
                        if item['kind'] == 'references' and not membership.include_references:
                            continue
                        target = item['target']
                        if not allowed(target):
                            continue
                        if len(links) >= MAX_SERVICE_LINKS or target not in urls and len(urls) >= MAX_SERVICE_ENDPOINTS:
                            coverage['truncated'] = True; break
                        links[item['id']] = item
                        if target not in urls:
                            urls.add(target); queue.append((target, depth + 1))
                if queue:
                    coverage['truncated'] = True
                ordered = sorted(urls)
                for start in range(0, len(ordered), 300):
                    batch = ordered[start:start + 300]
                    for raw in db.execute('SELECT url,payload FROM service_endpoints WHERE generation=? AND url IN (' + ','.join('?' for _ in batch) + ')', [generation, *batch]):
                        endpoint_data[raw['url']] = json.loads(raw['payload'])
    nodes, edges = {}, {}
    for url in sorted(urls):
        item = endpoint_data.get(url, {})
        observed = bool(item)
        coverage['observed_endpoints' if observed else 'referenced_endpoints'] += 1
        identifier = endpoint_id(url)
        host = urlsplit(url).hostname or ''
        parent = seed_entity(host)
        if parent.id not in blocked:
            nodes.setdefault(parent.id, parent)
        provenance = [{'source': 'capture', 'capture_id': capture} for capture in item.get('capture_ids', [])]
        nodes[identifier] = GraphEntity(id=identifier, kind='endpoint', label=url, value=url, source='derived',
            data={**item, 'url': url, 'host': host, 'observed': observed, 'entry_point': url in entries, 'service_discovery': True},
            provenance=[{'source': 'service-discovery', 'investigation_id': row.id}, *provenance])
        if parent.id in nodes:
            edge_id = parent.id + ':serves:' + identifier
            edges[edge_id] = GraphRelationship(id=edge_id, source_id=parent.id, target_id=identifier, kind='serves', source='derived')
    for item in links.values():
        source, target = endpoint_id(item['source']), endpoint_id(item['target'])
        if source in nodes and target in nodes:
            edge_id = 'service-traffic:' + item['id']
            edges[edge_id] = GraphRelationship(id=edge_id, source_id=source, target_id=target, kind=item['kind'],
                label='Observed request' if item['observed_request'] else 'Declared reference' if item['kind'] == 'references' else 'Redirect response',
                source='derived', confidence=.6 if item['confidence'] == 'medium' else 1,
                data=item, provenance=[{'source': 'capture', 'capture_id': capture} for capture in item.get('capture_ids', [])])
    coverage['relationships'] = len(links)
    return list(nodes.values()), list(edges.values()), urls, coverage
