"""Project-local inbox for imported out-of-band observations.

This module never sends requests, creates listeners or executes provider code.
Provider adapters submit the versioned event contract through authenticated API/MCP.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import secrets
import sqlite3
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

FILENAME = '.awe-collaborator.sqlite3'
MAX_EVENTS = 10000
MAX_BYTES = 64 * 1024 * 1024
Protocol = Literal['dns', 'http', 'https', 'smtp', 'tls', 'other']
Status = Literal['new', 'reviewed', 'dismissed']


def now():
    return datetime.now(timezone.utc).isoformat()


def encoded(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True, separators=(',', ':'))


class Input(BaseModel):
    model_config = ConfigDict(extra='forbid', str_strip_whitespace=True)


class ProviderInput(Input):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default='', max_length=2000)


class ProviderUpdate(ProviderInput):
    enabled: bool
    expected_revision: int = Field(ge=1)


class CorrelationInput(Input):
    provider_id: str = Field(min_length=1, max_length=64)
    external_reference: str = Field(min_length=1, max_length=256)
    label: str = Field(min_length=1, max_length=200)
    endpoint: str = Field(default='', max_length=4096)
    capture_id: str = Field(default='', max_length=128)
    service_network_id: str = Field(default='', max_length=128)
    notes: str = Field(default='', max_length=10000)

    @field_validator('external_reference', mode='before')
    @classmethod
    def exact_reference(cls, value):
        if isinstance(value, str) and (value != value.strip() or any(ord(c) < 32 for c in value)):
            raise ValueError('External references cannot contain surrounding whitespace or controls')
        return value

    @field_validator('endpoint')
    @classmethod
    def endpoint_url(cls, value):
        if value:
            from .service_hosts import service_endpoint
            # Validate without dropping the query from the user's original URL.
            if not service_endpoint(value):
                raise ValueError('Endpoint must be an HTTP(S) URL without credentials')
        return value


class CorrelationUpdate(CorrelationInput):
    expected_revision: int = Field(ge=1)


class ImportedEvent(Input):
    # Preserve whitespace in evidence, including wire-message line endings.
    model_config = ConfigDict(extra='forbid', str_strip_whitespace=False)
    external_id: str = Field(min_length=1, max_length=256)
    external_reference: str = Field(default='', max_length=256)
    protocol: Protocol
    occurred_at: datetime
    remote_address: str = Field(default='', max_length=256)
    summary: str = Field(default='', max_length=2000)
    request: str = Field(default='', max_length=32768)
    response: str = Field(default='', max_length=16384)
    details: dict = Field(default_factory=dict)

    @field_validator('occurred_at')
    @classmethod
    def aware_time(cls, value):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError('occurred_at must include a timezone')
        return value.astimezone(timezone.utc)

    @field_validator('external_id', 'external_reference')
    @classmethod
    def stable_identifier(cls, value):
        if value != value.strip() or any(ord(c) < 32 for c in value):
            raise ValueError('Identifiers cannot contain surrounding whitespace or controls')
        return value

    @model_validator(mode='after')
    def bounded(self):
        try:
            encoded(self.details)
            size = len(encoded(self.model_dump(mode='json')))
        except (ValueError, TypeError, RecursionError) as error:
            raise ValueError('Event details must be finite, bounded JSON') from error
        if size > 65536:
            raise ValueError('An event cannot exceed 64 KiB of encoded JSON')
        return self


class EventBatch(Input):
    format: Literal['awe-collaborator-events'] = 'awe-collaborator-events'
    version: Literal[1] = 1
    events: list[ImportedEvent] = Field(min_length=1, max_length=200)

    @model_validator(mode='after')
    def bounded(self):
        if len(encoded(self.model_dump(mode='json'))) > 4 * 1024 * 1024:
            raise ValueError('A batch cannot exceed 4 MiB of encoded JSON')
        return self


class EventReview(Input):
    expected_revision: int = Field(ge=1)
    status: Status
    notes: str = Field(default='', max_length=10000)
    # None preserves attribution, empty string explicitly unlinks it.
    correlation_id: str | None = Field(default=None, max_length=64)


class Retention(Input):
    retention_days: int = Field(default=90, ge=1, le=3650)
    expected_revision: int = Field(ge=1)


class Conflict(ValueError):
    pass


class Capacity(ValueError):
    pass


class CollaboratorStore:
    def __init__(self, directory: Path):
        self.directory = directory
        self.path = directory / FILENAME
        with self.connect() as db:
            db.executescript('''
              CREATE TABLE IF NOT EXISTS providers(id TEXT PRIMARY KEY, payload TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS correlations(id TEXT PRIMARY KEY, provider TEXT NOT NULL,
                reference TEXT NOT NULL, payload TEXT NOT NULL, UNIQUE(provider,reference));
              CREATE TABLE IF NOT EXISTS interactions(seq INTEGER PRIMARY KEY AUTOINCREMENT,
                id TEXT NOT NULL UNIQUE, provider TEXT NOT NULL, external_id TEXT NOT NULL,
                reference TEXT NOT NULL, protocol TEXT NOT NULL, status TEXT NOT NULL,
                correlation TEXT NOT NULL, received_at TEXT NOT NULL, payload TEXT NOT NULL,
                digest TEXT NOT NULL, bytes INTEGER NOT NULL, search TEXT NOT NULL,
                UNIQUE(provider,external_id));
              CREATE INDEX IF NOT EXISTS interactions_filter ON interactions(provider,protocol,status,seq);
              CREATE INDEX IF NOT EXISTS interactions_reference ON interactions(provider,reference);
              CREATE INDEX IF NOT EXISTS interactions_correlation ON interactions(correlation,seq);
              CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL);
            ''')
            db.execute('INSERT OR IGNORE INTO metadata VALUES(?,?)', ('instance', secrets.token_hex(12)))
            db.execute('INSERT OR IGNORE INTO metadata VALUES(?,?)', ('activity', '0'))
            db.execute('INSERT OR IGNORE INTO metadata VALUES(?,?)', ('settings', encoded(dict(retention_days=90, revision=1))))
            db.execute('INSERT OR IGNORE INTO providers VALUES(?,?)', ('manual', encoded(dict(id='manual', name='Manual imports',
                       description='Normalized observations imported by the analyst or an authenticated adapter.', enabled=True, revision=1, created_at=now()))))

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            db.execute('PRAGMA foreign_keys=ON')
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def record(db, table, identifier):
        # table is an internal constant, never an API argument.
        row = db.execute(f'SELECT payload FROM {table} WHERE id=?', (identifier,)).fetchone()
        if not row:
            raise KeyError(identifier)
        return json.loads(row['payload'])

    @staticmethod
    def check_revision(row, revision):
        if row['revision'] != revision:
            raise Conflict('Record changed; reload before saving')

    def providers(self):
        with self.connect() as db:
            return [json.loads(row[0]) for row in db.execute('SELECT payload FROM providers ORDER BY id')]

    def save_provider(self, payload, identifier=None):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if identifier:
                previous = self.record(db, 'providers', identifier)
                self.check_revision(previous, payload.expected_revision)
                row = {**previous, **payload.model_dump(exclude={'expected_revision'}), 'revision': previous['revision'] + 1}
                db.execute('UPDATE providers SET payload=? WHERE id=?', (encoded(row), identifier))
            else:
                if db.execute('SELECT COUNT(*) FROM providers').fetchone()[0] >= 100:
                    raise Capacity('A project can have at most 100 providers')
                row = dict(id=secrets.token_hex(12), **payload.model_dump(), enabled=True, revision=1, created_at=now())
                db.execute('INSERT INTO providers VALUES(?,?)', (row['id'], encoded(row)))
            return row

    def correlations(self, provider=''):
        with self.connect() as db:
            rows = db.execute('''SELECT c.payload,COUNT(i.id) AS events FROM correlations c
              LEFT JOIN interactions i ON i.correlation=c.id WHERE (?='' OR c.provider=?)
              GROUP BY c.id ORDER BY c.rowid DESC''', (provider, provider)).fetchall()
            return [{**json.loads(r['payload']), 'interaction_count': r['events']} for r in rows]

    def save_correlation(self, payload, identifier=None):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            self.record(db, 'providers', payload.provider_id)
            if identifier:
                previous = self.record(db, 'correlations', identifier)
                self.check_revision(previous, payload.expected_revision)
                if (payload.provider_id, payload.external_reference) != (previous['provider_id'], previous['external_reference']):
                    raise Conflict('Provider and external reference are immutable; create another correlation')
                row = {**previous, **payload.model_dump(exclude={'expected_revision'}), 'revision': previous['revision'] + 1}
                db.execute('UPDATE correlations SET payload=? WHERE id=?', (encoded(row), identifier))
            else:
                if db.execute('SELECT COUNT(*) FROM correlations').fetchone()[0] >= 1000:
                    raise Capacity('A project can have at most 1,000 correlations')
                row = dict(id=secrets.token_hex(12), **payload.model_dump(), revision=1, created_at=now())
                try:
                    db.execute('INSERT INTO correlations VALUES(?,?,?,?)', (row['id'], payload.provider_id, payload.external_reference, encoded(row)))
                except sqlite3.IntegrityError as error:
                    raise Conflict('This provider reference already has a correlation') from error
                # Explicit references can arrive before the analyst registers them.
                for event in db.execute("SELECT id,payload FROM interactions WHERE provider=? AND reference=? AND correlation=''",
                                        (payload.provider_id, payload.external_reference)).fetchall():
                    item = json.loads(event['payload'])
                    if item.get('attribution_locked'):
                        continue
                    item.update(correlation_id=row['id'], revision=item['revision'] + 1)
                    db.execute('UPDATE interactions SET correlation=?,payload=? WHERE id=?', (row['id'], encoded(item), event['id']))
            return row

    def ingest(self, provider, batch):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            owner = self.record(db, 'providers', provider)
            if not owner['enabled']:
                raise Conflict('Provider is disabled')
            total, used = db.execute('SELECT COUNT(*),COALESCE(SUM(bytes),0) FROM interactions').fetchone()
            inserted, duplicates = [], 0
            received = now()
            for event in batch.events:
                original = event.model_dump(mode='json')
                serialized = encoded(original)
                digest = hashlib.sha256(serialized.encode()).hexdigest()
                existing = db.execute('SELECT id,digest FROM interactions WHERE provider=? AND external_id=?', (provider, event.external_id)).fetchone()
                if existing:
                    if existing['digest'] != digest:
                        raise Conflict('Provider reused an external_id with different event data; batch was not imported')
                    duplicates += 1
                    continue
                if total + 1 > MAX_EVENTS or used + len(serialized) > MAX_BYTES:
                    raise Capacity('Inbox capacity reached; export and remove expired records before importing')
                correlation = db.execute('SELECT id FROM correlations WHERE provider=? AND reference=?', (provider, event.external_reference)).fetchone()
                item = dict(**original, id=secrets.token_hex(12), provider_id=provider, provider_name=owner['name'],
                            correlation_id=correlation[0] if correlation else '', received_at=received, revision=1, status='new', notes='', attribution_locked=False)
                search = ' '.join([event.external_id, event.external_reference, event.summary, event.remote_address]).lower()
                cursor = db.execute('''INSERT INTO interactions(id,provider,external_id,reference,protocol,status,correlation,received_at,payload,digest,bytes,search)
                  VALUES(?,?,?,?,?,?,?,?,?,?,?,?)''', (item['id'], provider, event.external_id, event.external_reference, event.protocol, 'new', item['correlation_id'], received,
                                                       encoded(item), digest, len(serialized), search))
                total += 1
                used += len(serialized)
                inserted.append(item['id'])
                db.execute("UPDATE metadata SET value=? WHERE key='activity'", (str(cursor.lastrowid),))
            return dict(inserted=len(inserted), duplicates=duplicates, ids=inserted, received=len(batch.events))

    @staticmethod
    def where(provider='', protocol='', status='', correlation='', search='', unmatched=False):
        sql, args = [], []
        for field, value in [('provider', provider), ('protocol', protocol), ('status', status), ('correlation', correlation)]:
            if value:
                sql.append(field + '=?'); args.append(value)
        if unmatched:
            sql.append("correlation=''")
        if search:
            sql.append('instr(search,?)>0'); args.append(search.lower())
        return ' AND '.join(sql) or '1=1', args

    def listing(self, page=1, page_size=50, full=False, **filters):
        where, args = self.where(**filters)
        with self.connect() as db:
            db.execute('BEGIN')
            total = db.execute('SELECT COUNT(*) FROM interactions WHERE ' + where, args).fetchone()[0]
            rows = db.execute('SELECT seq,payload FROM interactions WHERE ' + where + ' ORDER BY seq DESC LIMIT ? OFFSET ?', [*args, page_size, (page - 1) * page_size]).fetchall()
            items = [{**json.loads(row['payload']), 'sequence': row['seq']} for row in rows]
            if not full:
                items = [{k: v for k, v in row.items() if k not in {'request', 'response', 'details', 'notes'}} for row in items]
            return dict(items=items, total=total, page=page, page_size=page_size)

    def get(self, identifier):
        with self.connect() as db:
            item = self.record(db, 'interactions', identifier)
            item['correlation'] = self.record(db, 'correlations', item['correlation_id']) if item['correlation_id'] else None
            return item

    def review(self, identifier, payload):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            item = self.record(db, 'interactions', identifier)
            self.check_revision(item, payload.expected_revision)
            if payload.correlation_id is not None:
                if payload.correlation_id:
                    correlation = self.record(db, 'correlations', payload.correlation_id)
                    if correlation['provider_id'] != item['provider_id']:
                        raise Conflict('Correlation belongs to another provider')
                item['correlation_id'] = payload.correlation_id
                item['attribution_locked'] = True
            item.update(status=payload.status, notes=payload.notes, revision=item['revision'] + 1)
            db.execute('UPDATE interactions SET status=?,correlation=?,payload=? WHERE id=?', (item['status'], item['correlation_id'], encoded(item), identifier))
            # Return this commit's snapshot so a subsequent writer cannot silently
            # rebase the caller's still-visible draft onto a newer revision.
            item['correlation'] = self.record(db, 'correlations', item['correlation_id']) if item['correlation_id'] else None
            return item

    def status(self):
        with self.connect() as db:
            total, used = db.execute('SELECT COUNT(*),COALESCE(SUM(bytes),0) FROM interactions').fetchone()
            meta = {row[0]: row[1] for row in db.execute('SELECT key,value FROM metadata')}
            settings = json.loads(meta['settings'])
            cutoff = (datetime.now(timezone.utc) - timedelta(days=settings['retention_days'])).isoformat()
            return dict(total=total, bytes=used, max_events=MAX_EVENTS, max_bytes=MAX_BYTES, settings=settings,
                        activity_revision=meta['instance'] + ':' + meta['activity'],
                        unmatched=db.execute("SELECT COUNT(*) FROM interactions WHERE correlation=''").fetchone()[0],
                        expired=db.execute('SELECT COUNT(*) FROM interactions WHERE received_at<?', (cutoff,)).fetchone()[0],
                        protocol_counts={r[0]: r[1] for r in db.execute('SELECT protocol,COUNT(*) FROM interactions GROUP BY protocol')})

    def configure(self, payload):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            settings = json.loads(db.execute("SELECT value FROM metadata WHERE key='settings'").fetchone()[0])
            self.check_revision(settings, payload.expected_revision)
            db.execute("UPDATE metadata SET value=? WHERE key='settings'", (encoded(dict(retention_days=payload.retention_days, revision=settings['revision'] + 1)),))
        return self.status()

    def prune(self, expected_revision):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            settings = json.loads(db.execute("SELECT value FROM metadata WHERE key='settings'").fetchone()[0])
            self.check_revision(settings, expected_revision)
            cutoff = (datetime.now(timezone.utc) - timedelta(days=settings['retention_days'])).isoformat()
            count = db.execute('DELETE FROM interactions WHERE received_at<?', (cutoff,)).rowcount
            return dict(deleted=count)

    def delete(self, identifier, expected_revision):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            self.check_revision(self.record(db, 'interactions', identifier), expected_revision)
            db.execute('DELETE FROM interactions WHERE id=?', (identifier,))

    def restore_references(self, capture_ids):
        """Backup imports preserve observations but never retain stale capture links."""
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            for row in db.execute('SELECT id,payload FROM correlations').fetchall():
                item = json.loads(row['payload'])
                if item['capture_id']:
                    item['capture_id'] = str(capture_ids.get(item['capture_id'], ''))
                item['revision'] += 1
                db.execute('UPDATE correlations SET payload=? WHERE id=?', (encoded(item), row['id']))
            # A restored project establishes its own notification baseline.
            db.execute("UPDATE metadata SET value=? WHERE key='instance'", (secrets.token_hex(12),))
