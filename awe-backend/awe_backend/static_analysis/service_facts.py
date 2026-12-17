"""Relationships already present in captured messages. Never performs discovery requests."""
import hashlib
import json
from html.parser import HTMLParser
from urllib.parse import urljoin

from ..service_hosts import service_endpoint
from .context import headers

MAX_ENDPOINTS = 20000
MAX_LINKS = 50000


def endpoint_id(url):
    return 'service-url:' + hashlib.sha256(url.encode()).hexdigest()[:32]


def capture_facts(ctx):
    if 'service-discovery' in ctx.disabled:
        return None
    try:
        url = service_endpoint(ctx.url)
    except ValueError:
        return None
    links = {}

    def link(source, target, kind, observed, confidence='high'):
        if len(links) >= 200 or not ctx.budget():
            return
        try:
            source = service_endpoint(urljoin(ctx.url, source))
            target = service_endpoint(urljoin(ctx.url, target))
        except ValueError:
            return
        if source == target:
            return
        identifier = hashlib.sha256((source + '\0' + target + '\0' + kind).encode()).hexdigest()[:32]
        links[identifier] = dict(id=identifier, source=source, target=target, kind=kind,
                                 observed_request=observed, confidence=confidence)

    request_headers = headers(ctx.request)
    referrer = request_headers.get('referer') or request_headers.get('referrer')
    if referrer:
        link(referrer, url, 'requested_from', True)
    elif request_headers.get('origin'):
        # Origin cannot locate a particular application path. Only an origin-root
        # entry can use this relationship; path-specific services cannot inherit it.
        link(request_headers['origin'], url, 'origin_request', True, 'medium')
    initiator = ctx.request.get('initiator_url') or ctx.capture.get('initiator_url')
    if isinstance(initiator, str):
        link(initiator, url, 'initiated_request', True)
    status = ctx.response.get('status_code', ctx.capture.get('status_code', 0))
    if isinstance(status, int) and 300 <= status < 400:
        location = headers(ctx.response).get('location')
        if location:
            link(url, location, 'redirects_to', False)

    class Resources(HTMLParser):
        count = 0

        def handle_starttag(self, tag, attributes):
            self.count += 1
            if self.count > 15000 or not ctx.budget():
                raise ValueError('Resource reference budget reached')
            attrs = dict(attributes)
            value = attrs.get('src') if tag in {'script', 'iframe', 'img', 'source'} else attrs.get('action') if tag == 'form' else attrs.get('href') if tag == 'link' and set((attrs.get('rel') or '').lower().split()) & {'stylesheet', 'preload', 'modulepreload', 'manifest'} else None
            if value and not value.startswith(('#', 'data:', 'javascript:')):
                link(url, value, 'references', False)

    if 'html' in headers(ctx.response).get('content-type', '').lower():
        try:
            parser = Resources(convert_charrefs=True)
            parser.feed(ctx.text); parser.close()
        except (ValueError, RecursionError):
            ctx.warnings.append('Service resource-reference extraction is partial.')
    for finding in ctx.findings:
        if finding['rule_id'] == 'javascript' and finding['kind'] == 'endpoint':
            details = finding['details']
            target = details.get('endpoint')
            if isinstance(target, str) and not details.get('dynamic'):
                link(url, target, 'references', False)
    return dict(endpoint=dict(url=url, sample_url=ctx.url[:4096], method=ctx.method,
                              status_code=status if isinstance(status, int) else 0, in_scope=True,
                              tool_source=str(ctx.capture.get('tool_source') or '')[:100]), links=list(links.values()))


def checkpoint_facts(db, generation, capture_id, facts, timestamp, stage='full'):
    """Commit facts and the analysis cursor in the same SQLite transaction."""
    if not facts:
        return
    indexed = db.execute('SELECT generation,stage FROM service_captures WHERE id=?', (capture_id,)).fetchone()
    previous_stage = indexed['stage'] if indexed and indexed['generation'] == generation else ''
    if previous_stage == 'full' or previous_stage and stage == 'metadata':
        return
    if not previous_stage and db.execute('SELECT COUNT(*) FROM service_captures').fetchone()[0] >= 100000:
        return
    endpoint = facts['endpoint']
    row = db.execute('SELECT payload,generation FROM service_endpoints WHERE url=?', (endpoint['url'],)).fetchone()
    previous = json.loads(row['payload']) if row and row['generation'] == generation else {}
    endpoint = {**endpoint, 'capture_ids': list(dict.fromkeys([capture_id, *previous.get('capture_ids', [])]))[:20],
                'methods': list(dict.fromkeys([endpoint['method'], *previous.get('methods', [])]))[:20],
                'count': previous.get('count', 0) + (not bool(previous_stage)), 'first_seen': previous.get('first_seen', timestamp), 'last_seen': timestamp}
    total = db.execute('SELECT COUNT(*) FROM service_endpoints').fetchone()[0]
    if row or total < MAX_ENDPOINTS:
        db.execute('INSERT INTO service_endpoints VALUES(?,?,?) ON CONFLICT(url) DO UPDATE SET generation=excluded.generation,payload=excluded.payload',
                   (endpoint['url'], generation, json.dumps(endpoint)))
    link_count = db.execute('SELECT COUNT(*) FROM service_links').fetchone()[0]
    for edge in facts['links']:
        row = db.execute('SELECT payload,generation FROM service_links WHERE id=?', (edge['id'],)).fetchone()
        old = json.loads(row['payload']) if row and row['generation'] == generation else {}
        edge = {**edge, 'capture_ids': list(dict.fromkeys([capture_id, *old.get('capture_ids', [])]))[:20],
                'count': old.get('count', 0) + (not bool(previous_stage) or edge['kind'] == 'references'), 'first_seen': old.get('first_seen', timestamp), 'last_seen': timestamp}
        if not row and link_count >= MAX_LINKS:
            break
        if not row:
            link_count += 1
        db.execute('INSERT INTO service_links VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET generation=excluded.generation,payload=excluded.payload',
                   (edge['id'], generation, json.dumps(edge)))
    db.execute('INSERT INTO service_captures VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET generation=excluded.generation,stage=excluded.stage', (capture_id, generation, stage))
