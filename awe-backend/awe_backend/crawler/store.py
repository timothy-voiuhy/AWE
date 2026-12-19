"""Transactional project-local crawl journal and encrypted persistent frontier."""
from __future__ import annotations
import base64
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import secrets
import sqlite3
import threading
from cryptography.fernet import Fernet
from .models import CrawlOptions, public_options
from .rules import fingerprint

LOCKS = {}
GUARD = threading.Lock()
RUN_ID = re.compile(r'^[a-f0-9]{32}$')
ACTIVE = {'queued', 'starting', 'running', 'pausing', 'cancelling'}


def now(): return datetime.now(timezone.utc).isoformat()
def dumps(value): return json.dumps(value, ensure_ascii=True, separators=(',', ':'))


class CrawlStore:
    def __init__(self, project: Path, key: str):
        self.project = project.resolve()
        self.root = self.project / '.awe-crawler'
        if self.root.is_symlink(): raise ValueError('Crawler storage cannot be a symbolic link')
        self.root.mkdir(exist_ok=True)
        self.path = self.root / 'crawls.sqlite3'
        if self.path.is_symlink(): raise ValueError('Crawler database cannot be a symbolic link')
        self.box = Fernet(base64.urlsafe_b64encode(hashlib.sha256(key.encode()).digest()))
        with GUARD: self.lock = LOCKS.setdefault(str(self.path), threading.RLock())
        with self.connect() as db:
            if db.execute('PRAGMA user_version').fetchone()[0] >= 1: return
        with self.connect(write=True) as db:
            if db.execute('PRAGMA user_version').fetchone()[0] >= 1: return
            schema = '''
                CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY, metadata TEXT NOT NULL, config BLOB NOT NULL, scope TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS tasks(id INTEGER PRIMARY KEY, run TEXT NOT NULL, key TEXT NOT NULL, url TEXT NOT NULL,
                  persona INTEGER NOT NULL, kind TEXT NOT NULL, depth INTEGER NOT NULL, payload BLOB NOT NULL,
                  status TEXT NOT NULL DEFAULT 'queued', attempts INTEGER NOT NULL DEFAULT 0, unsafe INTEGER NOT NULL DEFAULT 0,
                  available REAL NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT '', UNIQUE(run,key));
                CREATE INDEX IF NOT EXISTS tasks_frontier ON tasks(run,status,available,depth,id);
                CREATE TABLE IF NOT EXISTS states(id INTEGER PRIMARY KEY, run TEXT NOT NULL, persona INTEGER NOT NULL,
                  url TEXT NOT NULL, signature TEXT NOT NULL, title TEXT NOT NULL, data BLOB NOT NULL, UNIQUE(run,persona,url,signature));
                CREATE TABLE IF NOT EXISTS edges(id INTEGER PRIMARY KEY, run TEXT NOT NULL, source TEXT NOT NULL, target TEXT NOT NULL,
                  kind TEXT NOT NULL, reason TEXT NOT NULL, data BLOB NOT NULL, UNIQUE(run,source,target,kind,reason));
                CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY, run TEXT NOT NULL, persona INTEGER NOT NULL, url TEXT NOT NULL,
                  method TEXT NOT NULL, status INTEGER NOT NULL, kind TEXT NOT NULL, timestamp TEXT NOT NULL, data BLOB NOT NULL);
                CREATE INDEX IF NOT EXISTS request_run ON requests(run,id);
                CREATE TABLE IF NOT EXISTS variants(run TEXT,pattern TEXT,url TEXT,PRIMARY KEY(run,pattern,url));
                CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, run TEXT NOT NULL, timestamp TEXT NOT NULL, level TEXT NOT NULL,
                  message TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS sessions(run TEXT,persona INTEGER,data BLOB,PRIMARY KEY(run,persona));
            '''
            for statement in schema.split(';'):
                if statement.strip(): db.execute(statement)
            if 'protocol' not in {row['name'] for row in db.execute('PRAGMA table_info(requests)')}:
                db.execute("ALTER TABLE requests ADD COLUMN protocol TEXT NOT NULL DEFAULT ''")
            db.execute('PRAGMA user_version=1')

    @contextmanager
    def connect(self, *, write=False):
        with self.lock:
            db = sqlite3.connect(self.path, timeout=10)
            db.row_factory = sqlite3.Row
            db.execute('PRAGMA foreign_keys=ON')
            try:
                with db:
                    # SQLite coordinates workers across processes. Reserve the
                    # writer before read/modify/write operations; the Python
                    # lock alone only serializes threads in one process.
                    db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
                    yield db
            finally: db.close()

    def seal(self, value): return self.box.encrypt(dumps(value).encode())
    def unseal(self, value): return json.loads(self.box.decrypt(value))

    def create(self, options: CrawlOptions, scope: dict):
        identifier = secrets.token_hex(16)
        metadata = {'id': identifier, 'name': options.name, 'status': 'queued', 'created_at': now(), 'updated_at': now(),
                    'message': 'Waiting to start', 'requests_sent': 0, 'elapsed_seconds': 0,
                    'last_error': '', 'auth_recoveries': 0, 'stop_reason': ''}
        with self.connect(write=True) as db:
            db.execute('INSERT INTO runs VALUES(?,?,?,?)', (identifier, dumps(metadata), self.seal(options.model_dump()), dumps(scope)))
        return self.get(identifier)

    def _row(self, db, identifier):
        if not RUN_ID.fullmatch(identifier): raise KeyError('Crawl not found')
        row = db.execute('SELECT * FROM runs WHERE id=?', (identifier,)).fetchone()
        if row is None: raise KeyError('Crawl not found')
        return row

    def get(self, identifier, *, include_options=True):
        with self.connect() as db:
            record = self._row(db, identifier)
            value = json.loads(record['metadata'])
            # Read complete settings from the encrypted config, including older
            # runs whose metadata only contains a summary of their options.
            if include_options:
                value['options'] = public_options(CrawlOptions.model_validate(self.unseal(record['config'])))
            value['tasks'] = {row['status']: row['n'] for row in db.execute('SELECT status,COUNT(*) AS n FROM tasks WHERE run=? GROUP BY status', (identifier,))}
            value['states'] = db.execute('SELECT COUNT(*) FROM states WHERE run=?', (identifier,)).fetchone()[0]
            value['responses'] = db.execute('SELECT COUNT(*) FROM requests WHERE run=?', (identifier,)).fetchone()[0]
            value['skipped'] = db.execute("SELECT COUNT(*) FROM edges WHERE run=? AND reason!=''", (identifier,)).fetchone()[0]
            return value

    def list(self, *, include_options=True):
        with self.connect() as db: identifiers = [row[0] for row in db.execute('SELECT id FROM runs ORDER BY rowid DESC LIMIT 200')]
        return [self.get(identifier, include_options=include_options) for identifier in identifiers]

    def private(self, identifier):
        with self.connect() as db:
            row = self._row(db, identifier)
            return CrawlOptions.model_validate(self.unseal(row['config'])), json.loads(row['scope'])

    def reconfigure(self, identifier, options):
        with self.connect(write=True) as db:
            self._row(db, identifier)
            db.execute('UPDATE runs SET config=? WHERE id=?', (self.seal(options.model_dump()), identifier))
        return self.update(identifier)

    def update(self, identifier, *, include_options=True, **patch):
        with self.connect(write=True) as db:
            value = json.loads(self._row(db, identifier)['metadata'])
            value.update(patch, updated_at=now())
            db.execute('UPDATE runs SET metadata=? WHERE id=?', (dumps(value), identifier))
        return self.get(identifier, include_options=include_options)

    def event(self, identifier, message, level='info'):
        with self.connect(write=True) as db:
            db.execute('INSERT INTO events(run,timestamp,level,message) VALUES(?,?,?,?)', (identifier, now(), level, message[:4000]))
            db.execute('DELETE FROM events WHERE run=? AND id < COALESCE((SELECT id FROM events WHERE run=? ORDER BY id DESC LIMIT 1 OFFSET 1999),0)', (identifier, identifier))

    def enqueue(self, identifier, payload, maximum):
        identity = {k: v for k, v in payload.items() if k in {'persona','method','body','headers','steps','start_url','form_source','index'}}
        identity['url'] = payload.get('identity_url', payload['url'])
        key = fingerprint(identity)
        with self.connect(write=True) as db:
            if db.execute('SELECT COUNT(*) FROM tasks WHERE run=?', (identifier,)).fetchone()[0] >= maximum: return False
            result = db.execute('INSERT OR IGNORE INTO tasks(run,key,url,persona,kind,depth,payload,unsafe) VALUES(?,?,?,?,?,?,?,?)',
                (identifier, key, payload['url'], payload.get('persona', 0), payload.get('kind', 'page'), payload.get('depth', 0), self.seal(payload), int(payload.get('unsafe', False))))
            return result.rowcount == 1

    def claim(self, identifier):
        import time
        with self.connect(write=True) as db:
            row = db.execute("SELECT * FROM tasks WHERE run=? AND status='queued' AND available<=? ORDER BY depth,id LIMIT 1", (identifier, time.time())).fetchone()
            if row is None: return None
            db.execute("UPDATE tasks SET status='active',attempts=attempts+1 WHERE id=?", (row['id'],))
            return {**self.unseal(row['payload']), 'id': row['id'], 'attempts': row['attempts'] + 1}

    def variant(self, identifier, pattern, url, maximum):
        with self.connect(write=True) as db:
            if db.execute('SELECT 1 FROM variants WHERE run=? AND pattern=? AND url=?', (identifier, pattern, url)).fetchone(): return True
            if db.execute('SELECT COUNT(*) FROM variants WHERE run=? AND pattern=?', (identifier, pattern)).fetchone()[0] >= maximum: return False
            db.execute('INSERT INTO variants VALUES(?,?,?)', (identifier, pattern, url))
            return True

    def complete(self, task, status='done', error='', delay=0):
        import time
        with self.connect(write=True) as db:
            db.execute('UPDATE tasks SET status=?,error=?,available=? WHERE id=?', (status, error[:2000], time.time() + delay, task['id']))

    def recover(self, identifier, uncertain=False):
        with self.connect(write=True) as db:
            self._row(db, identifier)
            db.execute("UPDATE tasks SET status=CASE WHEN unsafe=1 THEN 'uncertain' ELSE 'queued' END WHERE run=? AND status='active'", (identifier,))
            db.execute("UPDATE tasks SET status='queued',attempts=0,available=0 WHERE run=? AND status='failed' AND unsafe=0", (identifier,))
            if uncertain: db.execute("UPDATE tasks SET status='queued' WHERE run=? AND status='uncertain'", (identifier,))

    def recover_all(self):
        for item in self.list(include_options=False):
            if item['status'] in ACTIVE:
                self.recover(item['id'])
                self.update(item['id'], include_options=False, status='interrupted', message='Backend stopped. Resume to continue the saved frontier.')

    def state(self, identifier, persona, url, signature, title, data, maximum):
        with self.connect(write=True) as db:
            count = db.execute('SELECT COUNT(*) FROM states WHERE run=? AND persona=? AND url=?', (identifier, persona, url)).fetchone()[0]
            if count >= maximum: return None
            result = db.execute('INSERT OR IGNORE INTO states(run,persona,url,signature,title,data) VALUES(?,?,?,?,?,?)',
                                (identifier, persona, url, signature, title[:500], self.seal(data)))
            return result.lastrowid if result.rowcount else None

    def edge(self, identifier, source, target, kind, reason='', data=None):
        with self.connect(write=True) as db:
            db.execute('INSERT OR IGNORE INTO edges(run,source,target,kind,reason,data) VALUES(?,?,?,?,?,?)',
                       (identifier, source[:8192], target[:8192], kind[:50], reason[:100], self.seal(data or {})))

    def request(self, identifier, persona, data):
        with self.connect(write=True) as db:
            result = db.execute('INSERT INTO requests(run,persona,url,method,status,kind,timestamp,data,protocol) VALUES(?,?,?,?,?,?,?,?,?)',
                (identifier, persona, data['url'], data['method'], data.get('status', 0), data.get('kind', 'http'), data.get('timestamp',now()), self.seal(data),data.get('http_version','')))
            return result.lastrowid

    def page(self, identifier, table, offset=0, limit=100, search='', persona=None):
        if table not in {'states', 'edges', 'requests', 'events', 'tasks'}: raise ValueError('Unknown crawl dataset')
        with self.connect() as db:
            self._row(db, identifier)
            where, parameters = 'run=?', [identifier]
            if persona is not None and table in {'states', 'requests', 'tasks'}: where += ' AND persona=?'; parameters.append(persona)
            if search:
                field = 'message' if table == 'events' else 'target' if table == 'edges' else 'url'
                where += f' AND instr(lower({field}),lower(?))>0'; parameters.append(search)
            total = db.execute(f'SELECT COUNT(*) FROM {table} WHERE {where}', parameters).fetchone()[0]
            rows = [dict(row) for row in db.execute(f'SELECT * FROM {table} WHERE {where} ORDER BY id DESC LIMIT ? OFFSET ?', (*parameters, limit, offset))]
            for row in rows:
                # Full request bodies are fetched only for the selected request.
                if table == 'requests': row.pop('data', None)
                elif table == 'tasks': row.pop('payload', None)
                elif 'data' in row: row['data'] = self.unseal(row['data'])
            return {'items': rows, 'total': total, 'offset': offset, 'limit': limit}

    def request_detail(self, identifier, request_id):
        with self.connect() as db:
            self._row(db, identifier)
            row = db.execute('SELECT * FROM requests WHERE run=? AND id=?', (identifier, request_id)).fetchone()
            if row is None: raise KeyError('Request not found')
            return {**dict(row), 'data': self.unseal(row['data'])}

    def session(self, identifier, persona, value=None):
        # Encrypted session snapshots live in the same transactional database.
        with self.connect(write=value is not None) as db:
            if value is not None:
                db.execute('INSERT OR REPLACE INTO sessions VALUES(?,?,?)', (identifier, persona, self.seal(value)))
            row = db.execute('SELECT data FROM sessions WHERE run=? AND persona=?', (identifier, persona)).fetchone()
            return self.unseal(row[0]) if row else None

    def delete(self, identifier):
        with self.connect(write=True) as db:
            self._row(db, identifier)
            for table in ('tasks', 'states', 'edges', 'requests', 'events', 'variants'):
                db.execute(f'DELETE FROM {table} WHERE run=?', (identifier,))
            if db.execute("SELECT name FROM sqlite_master WHERE name='sessions'").fetchone():
                db.execute('DELETE FROM sessions WHERE run=?', (identifier,))
            db.execute('DELETE FROM runs WHERE id=?', (identifier,))
