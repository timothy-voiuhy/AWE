"""Transactional project queue checkpoints and bounded capture observations."""
from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import uuid
import hashlib

from .models import AnalysisSettings, RULES

FILENAME = '.awe-static-analysis.sqlite3'
MAX_FINDINGS = 10000


def now():
    return datetime.now(timezone.utc).isoformat()


def fresh(settings=None, scope_hash=''):
    return dict(settings=settings or AnalysisSettings().model_dump(), scope_hash=scope_hash, generation=uuid.uuid4().hex,
                cursor='', processed=0, skipped=0, partial=0, failed=0, limited=0, last_capture='', last_processed_at=None,
                last_error='', last_warnings=[], observation_revision='', updated_at=now())


class AnalysisStore:
    def __init__(self, directory: Path):
        self.path = directory / FILENAME
        with self.connect() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS findings (
                  id TEXT PRIMARY KEY, generation TEXT NOT NULL, payload TEXT NOT NULL,
                  status TEXT NOT NULL DEFAULT 'new', notes TEXT NOT NULL DEFAULT '',
                  count INTEGER NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS findings_generation ON findings(generation, last_seen DESC, id);
                CREATE TABLE IF NOT EXISTS service_endpoints (url TEXT PRIMARY KEY, generation TEXT NOT NULL, payload TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS service_endpoints_generation ON service_endpoints(generation);
                CREATE TABLE IF NOT EXISTS service_links (id TEXT PRIMARY KEY, generation TEXT NOT NULL, payload TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS service_links_generation ON service_links(generation);
                CREATE INDEX IF NOT EXISTS service_links_source ON service_links(generation,json_extract(payload,'$.source'));
                CREATE TABLE IF NOT EXISTS technology_outputs (id TEXT PRIMARY KEY, payload TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS service_captures (id TEXT PRIMARY KEY, generation TEXT NOT NULL, stage TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS service_captures_generation ON service_captures(generation);
            ''')
            db.execute('INSERT OR IGNORE INTO state VALUES(1, ?)', (json.dumps(fresh()),))

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    @staticmethod
    def read(db):
        return json.loads(db.execute('SELECT value FROM state WHERE id=1').fetchone()[0])

    @staticmethod
    def write(db, state):
        state['updated_at'] = now()
        db.execute('UPDATE state SET value=? WHERE id=1', (json.dumps(state),))
        db.execute('DELETE FROM service_endpoints WHERE generation<>?', (state['generation'],))
        db.execute('DELETE FROM service_links WHERE generation<>?', (state['generation'],))
        db.execute('DELETE FROM service_captures WHERE generation<>?', (state['generation'],))

    def synchronize(self, scope_hash):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            state = self.read(db)
            if state['scope_hash'] != scope_hash:
                state = fresh(state['settings'], scope_hash)
                self.write(db, state)
            return state

    def state(self):
        with self.connect() as db:
            return self.read(db)

    def configure(self, settings: AnalysisSettings):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            state = self.read(db)
            previous = state['settings']
            data = settings.model_dump()
            if state.get('imported') and data['enabled'] or any(previous[k] != data[k] for k in ('max_body_bytes', 'disabled_rules')):
                state = fresh(data, state['scope_hash'])
            else:
                state['settings'] = data
            self.write(db, state)
            return state

    def reset(self, clear=False):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            old = self.read(db)
            state = fresh(old['settings'], old['scope_hash'])
            if clear:
                state['settings']['enabled'] = False
                db.execute('DELETE FROM findings')
            self.write(db, state)
            return state

    def error(self, generation, error):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            state = self.read(db)
            if state['generation'] == generation:
                state['last_error'] = error[:300]
                self.write(db, state)

    def checkpoint(self, generation, capture_id, result=None, skipped=False, failed=False):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            state = self.read(db)
            if state['generation'] != generation or not state['settings']['enabled']:
                return False
            if state['cursor'] and capture_id <= state['cursor']:
                return False
            timestamp = now()
            if not skipped and not failed:
                from .service_facts import checkpoint_facts
                checkpoint_facts(db, generation, capture_id, (result or {}).get('service_facts'), timestamp)
            total = db.execute('SELECT COUNT(*) FROM findings').fetchone()[0]
            for item in (result or {}).get('findings', []):
                item = dict(item)
                row = db.execute('SELECT * FROM findings WHERE id=?', (item['id'],)).fetchone()
                if row:
                    previous = json.loads(row['payload'])
                    same_generation = row['generation'] == generation
                    if not same_generation:
                        state['observation_revision'] = uuid.uuid4().hex
                    evidence = item['evidence'] + (previous.get('evidence', []) if same_generation else [])
                    # Latest sample first; bounded storage even with long-lived traffic.
                    item['evidence'] = list({json.dumps(e, sort_keys=True): e for e in evidence}.values())[:20]
                    db.execute('UPDATE findings SET generation=?,payload=?,count=?,last_seen=? WHERE id=?',
                               (generation, json.dumps(item), row['count'] + 1 if same_generation else 1, timestamp, item['id']))
                elif total < MAX_FINDINGS:
                    db.execute('INSERT INTO findings(id,generation,payload,count,first_seen,last_seen) VALUES(?,?,?,1,?,?)',
                               (item['id'], generation, json.dumps(item), timestamp, timestamp))
                    total += 1
                    state['observation_revision'] = uuid.uuid4().hex
                else:
                    state['limited'] += 1
            state['cursor'] = capture_id
            state['last_capture'] = capture_id
            state['last_processed_at'] = timestamp
            state['last_error'] = 'Capture analysis failed; see coverage.' if failed else ''
            state['skipped' if skipped else 'failed' if failed else 'processed'] += 1
            state['last_warnings'] = (result or {}).get('warnings', [])[:20]
            if (result or {}).get('coverage') == 'partial':
                state['partial'] += 1
            self.write(db, state)
            return True

    @staticmethod
    def item(row):
        return dict(**json.loads(row['payload']), status=row['status'], notes=row['notes'], count=row['count'], first_seen=row['first_seen'], last_seen=row['last_seen'])

    def listing(self, *, search='', category='', status='', confidence='', kind='', page=1, page_size=50, export=False):
        with self.connect() as db:
            state = self.read(db)
            counts = {}
            categories = {rule['id']: rule['category'] for rule in RULES}
            for row in db.execute("SELECT json_extract(payload,'$.rule_id') rule,COUNT(*) n FROM findings WHERE generation=? GROUP BY rule", (state['generation'],)):
                cat = categories.get(row['rule'], '')
                counts[cat] = counts.get(cat, 0) + row['n']
            clauses, args = ['generation=?'], [state['generation']]
            for name, value in (('status', status), ("json_extract(payload,'$.confidence')", confidence), ("json_extract(payload,'$.kind')", kind)):
                if value:
                    clauses.append(name + '=?')
                    args.append(value)
            if category:
                ids = [rule['id'] for rule in RULES if rule['category'] == category]
                clauses.append("json_extract(payload,'$.rule_id') IN (" + ','.join('?' for _ in ids) + ')')
                args.extend(ids)
            if search:
                clauses.append("(instr(lower(payload),lower(?))>0 OR instr(lower(notes),lower(?))>0)")
                args.extend([search, search])
            where = ' AND '.join(clauses)
            total = db.execute('SELECT COUNT(*) FROM findings WHERE ' + where, args).fetchone()[0]
            rows = db.execute('SELECT * FROM findings WHERE ' + where + ' ORDER BY last_seen DESC,id LIMIT ? OFFSET ?',
                              [*args, MAX_FINDINGS if export else page_size, 0 if export else (page - 1) * page_size]).fetchall()
        items = [self.item(row) for row in rows]
        if not export:
            for item in items:
                item.pop('evidence', None)
        return dict(items=items, total=total, category_counts=counts, page=page, page_size=page_size)

    def count(self):
        with self.connect() as db:
            state = self.read(db)
            return db.execute('SELECT COUNT(*) FROM findings WHERE generation=?', (state['generation'],)).fetchone()[0]

    def ingest_technologies(self, batch):
        """Tool/provider output is durable independently of capture reanalysis."""
        changed = 0
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            count = db.execute('SELECT COUNT(*) FROM technology_outputs').fetchone()[0]
            for observation in batch.observations:
                item = observation.model_dump()
                key = '\0'.join((batch.source, batch.source_id, item['url'], item['name'].casefold(), item['version'].casefold()))
                identifier = hashlib.sha256(key.encode()).hexdigest()[:32]
                payload = json.dumps({**item, 'source': batch.source, 'source_id': batch.source_id}, sort_keys=True)
                previous = db.execute('SELECT payload FROM technology_outputs WHERE id=?', (identifier,)).fetchone()
                if previous and previous['payload'] == payload:
                    continue
                if not previous and count >= MAX_FINDINGS:
                    raise ValueError('Technology output retention limit reached (10,000 records)')
                db.execute('INSERT INTO technology_outputs VALUES(?,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload', (identifier, payload))
                count += not bool(previous); changed += 1
        return changed

    def technology_outputs(self, page=1, page_size=100):
        with self.connect() as db:
            total = db.execute('SELECT COUNT(*) FROM technology_outputs').fetchone()[0]
            rows = db.execute('SELECT id,payload FROM technology_outputs ORDER BY id LIMIT ? OFFSET ?', (page_size, (page - 1) * page_size)).fetchall()
        return dict(items=[dict(id=row['id'], **json.loads(row['payload'])) for row in rows], total=total, page=page, page_size=page_size)

    def service_stats(self):
        with self.connect() as db:
            generation = self.read(db)['generation']
            return dict(endpoints=db.execute('SELECT COUNT(*) FROM service_endpoints WHERE generation=?', (generation,)).fetchone()[0],
                        relationships=db.execute('SELECT COUNT(*) FROM service_links WHERE generation=?', (generation,)).fetchone()[0],
                        technology_outputs=db.execute('SELECT COUNT(*) FROM technology_outputs').fetchone()[0])

    def index_service_metadata(self, generation, captures):
        from .context import Context
        from .service_facts import capture_facts, checkpoint_facts
        facts = []
        for capture in captures:
            ctx = Context(capture, 'service-metadata', 16384, lambda _: True)
            ctx.disabled = set()
            facts.append((str(capture['_id']), capture_facts(ctx)))
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            state = self.read(db)
            if state['generation'] != generation:
                return
            for identifier, item in facts:
                checkpoint_facts(db, generation, identifier, item, now(), stage='metadata')

    def service_backfill_status(self, generation, warning=''):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            state = self.read(db)
            if state['generation'] == generation:
                state['service_backfill_warning'] = warning
                self.write(db, state)

    def restore_references(self, capture_ids):
        """Retain portable historical observations, pause, and restart on resume."""
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            state = self.read(db)
            for row in db.execute('SELECT id,payload FROM findings').fetchall():
                item = json.loads(row['payload'])
                evidence = []
                for sample in item.get('evidence', []):
                    if sample.get('capture_id') in capture_ids:
                        evidence.append({**sample, 'capture_id': str(capture_ids[sample['capture_id']])})
                if evidence:
                    item['evidence'] = evidence
                    db.execute('UPDATE findings SET payload=? WHERE id=?', (json.dumps(item), row['id']))
                else:
                    # Unassigned captures are deliberately absent from portable archives.
                    db.execute('DELETE FROM findings WHERE id=?', (row['id'],))
            for table, identity in (('service_endpoints', 'url'), ('service_links', 'id')):
                for row in db.execute(f'SELECT {identity},payload FROM {table}').fetchall():
                    item = json.loads(row['payload'])
                    item['capture_ids'] = [str(capture_ids[value]) for value in item.get('capture_ids', []) if value in capture_ids]
                    if item['capture_ids']:
                        db.execute(f'UPDATE {table} SET payload=? WHERE {identity}=?', (json.dumps(item), row[identity]))
                    else:
                        db.execute(f'DELETE FROM {table} WHERE {identity}=?', (row[identity],))
            indexed = db.execute('SELECT id,generation,stage FROM service_captures').fetchall()
            db.execute('DELETE FROM service_captures')
            for item in indexed:
                if item['id'] in capture_ids:
                    db.execute('INSERT INTO service_captures VALUES(?,?,?)', (str(capture_ids[item['id']]), item['generation'], item['stage']))
            from ..backups import remap_references
            for row in db.execute('SELECT id,payload FROM technology_outputs').fetchall():
                item = remap_references(json.loads(row['payload']), capture_ids)
                db.execute('UPDATE technology_outputs SET payload=? WHERE id=?', (json.dumps(item, sort_keys=True), row['id']))
            state.update(cursor='', last_capture='', last_error='', imported=True)
            state['settings']['enabled'] = False
            state['last_warnings'] = ['Imported historical observations. Resume starts a fresh analysis of imported captures.']
            self.write(db, state)

    def get(self, identifier):
        with self.connect() as db:
            state = self.read(db)
            row = db.execute('SELECT * FROM findings WHERE id=? AND generation=?', (identifier, state['generation'])).fetchone()
            if row is None:
                raise KeyError(identifier)
            return self.item(row)

    def review(self, identifier, review):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            state = self.read(db)
            updated = db.execute('UPDATE findings SET status=?,notes=? WHERE id=? AND generation=?', (review.status, review.notes, identifier, state['generation'])).rowcount
            if not updated:
                raise KeyError(identifier)
        return self.get(identifier)
