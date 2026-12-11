"""Durable, revocable machine grants. Secrets and captured content never enter audit rows."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import secrets
import re
import sqlite3
import threading
import time

from pydantic import BaseModel, Field
from pydantic import field_validator
from typing import Literal


class GrantPolicy(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    modules: list[str] = Field(min_length=1, max_length=100)
    projects: list[str] = Field(default_factory=list, max_length=1000)
    permissions: list[Literal['read', 'write', 'execute', 'admin']] = Field(default=['read'], min_length=1)
    allow_global: bool = False


class GrantInput(GrantPolicy):
    ttl_days: int = Field(default=30, ge=1, le=365)


class GrantUpdate(GrantPolicy):
    model_config = {'extra':'forbid'}
    expected_revision: str = Field(pattern=r'^[a-f0-9]{64}$')


class GrantConflict(ValueError):
    pass


def public_grant(row):
    raw = dict(row)
    value = {key:raw[key] for key in ('id','owner','name','policy','created','expires','revoked','last_used') if key in raw}
    value['policy'] = json.loads(value['policy'])
    version = {key:value[key] for key in ('id','name','policy','expires','revoked')}
    value['revision'] = hashlib.sha256(json.dumps(version, sort_keys=True).encode()).hexdigest()
    return value


class ServerConfiguration(BaseModel):
    enabled: bool = False
    allowed_hosts: list[str] = Field(min_length=1,max_length=50)
    allowed_origins: list[str] = Field(default_factory=list,max_length=50)
    call_timeout_seconds: int = Field(default=120,ge=1,le=3600)

    @field_validator('allowed_hosts','allowed_origins')
    @classmethod
    def validate_allowlist(cls, values):
        if any(not v or len(v)>255 or v=='*' or any(c in v for c in '\r\n\x00') for v in values):
            raise ValueError('Use explicit host/origin entries; wildcard ports are supported')
        return list(dict.fromkeys(values))


@dataclass(frozen=True)
class Principal:
    id: str
    owner: str
    modules: tuple[str, ...]
    projects: tuple[str, ...]
    permissions: tuple[str, ...]
    allow_global: bool
    revision: str

    def allows_module(self, module: str, permission: str) -> bool:
        return ('*' in self.modules or module in self.modules) and permission in self.permissions

    def allows(self, module: str, permission: str, project_id: str | None, global_only: bool = False) -> bool:
        if not self.allows_module(module, permission):
            return False
        if global_only or not project_id:
            return self.allow_global
        return '*' in self.projects or project_id in self.projects


class AccessStore:
    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.Lock()
        self._ready = False

    @contextmanager
    def connection(self):
        with self._lock:
            if not self._ready:
                self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                if self.path.is_symlink(): raise OSError('Agent credential store cannot be a symbolic link')
                fd = os.open(self.path, os.O_CREAT | os.O_RDWR | getattr(os,'O_NOFOLLOW',0), 0o600)
                os.close(fd)
                os.chmod(self.path, 0o600)
                with sqlite3.connect(self.path, timeout=10) as db:
                    if db.execute('PRAGMA user_version').fetchone()[0]>1:
                        raise RuntimeError('Agent state was written by a newer AWE version; upgrade before opening it')
                    db.execute('PRAGMA journal_mode=WAL')
                    db.executescript('''
                        CREATE TABLE IF NOT EXISTS grants (
                            id TEXT PRIMARY KEY, digest TEXT UNIQUE NOT NULL, owner TEXT NOT NULL,
                            name TEXT NOT NULL, policy TEXT NOT NULL, created REAL NOT NULL,
                            expires REAL NOT NULL, revoked REAL, last_used REAL);
                        CREATE TABLE IF NOT EXISTS audit (
                            id INTEGER PRIMARY KEY AUTOINCREMENT, time REAL NOT NULL, grant_id TEXT NOT NULL,
                            operation TEXT NOT NULL, project_id TEXT, status INTEGER NOT NULL,
                            duration_ms INTEGER NOT NULL, request_id TEXT NOT NULL);
                        CREATE INDEX IF NOT EXISTS audit_time ON audit(time);
                        CREATE TABLE IF NOT EXISTS configuration (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                    ''')
                    db.execute('PRAGMA user_version=1')
                self._ready = True
        with sqlite3.connect(self.path, timeout=10) as db:
            db.row_factory = sqlite3.Row
            yield db

    def create(self, owner: str, payload: GrantInput) -> dict:
        identifier, secret, now = secrets.token_hex(12), 'awe_mcp_' + secrets.token_urlsafe(40), time.time()
        policy = payload.model_dump(exclude={'name', 'ttl_days'})
        with self.connection() as db:
            db.execute('INSERT INTO grants(id,digest,owner,name,policy,created,expires) VALUES(?,?,?,?,?,?,?)',
                       (identifier, hashlib.sha256(secret.encode()).hexdigest(), owner, payload.name,
                        json.dumps(policy), now, now + payload.ttl_days * 86400))
        return {'id': identifier, 'token': secret, 'name': payload.name, **policy, 'expires_at': now + payload.ttl_days * 86400}

    def configuration(self, defaults: ServerConfiguration) -> ServerConfiguration:
        with self.connection() as db:
            row = db.execute('SELECT value FROM configuration WHERE key=?',('server',)).fetchone()
        return ServerConfiguration.model_validate_json(row['value']) if row else defaults

    def configure(self, value: ServerConfiguration):
        with self.connection() as db:
            db.execute('INSERT INTO configuration(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',('server',value.model_dump_json()))
        return value

    def verify(self, secret: str) -> Principal:
        if not secret.startswith('awe_mcp_') or len(secret) > 256:
            raise PermissionError('Invalid agent credential')
        with self.connection() as db:
            row = db.execute('SELECT * FROM grants WHERE digest=?', (hashlib.sha256(secret.encode()).hexdigest(),)).fetchone()
            if not row or row['revoked'] is not None or row['expires'] <= time.time():
                raise PermissionError('Invalid or expired agent credential')
            db.execute('UPDATE grants SET last_used=? WHERE id=?', (time.time(), row['id']))
        policy = json.loads(row['policy'])
        return Principal(row['id'], row['owner'], tuple(policy['modules']), tuple(policy['projects']),
                         tuple(policy['permissions']), policy['allow_global'], public_grant(row)['revision'])

    def list(self, owner: str) -> list[dict]:
        with self.connection() as db:
            rows = db.execute('SELECT id,owner,name,policy,created,expires,revoked,last_used FROM grants WHERE owner=? ORDER BY created DESC', (owner,)).fetchall()
        return [public_grant(row) for row in rows]

    def update(self, identifier: str, owner: str, payload: GrantUpdate) -> dict | None:
        with self.connection() as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT id,owner,name,policy,created,expires,revoked,last_used FROM grants WHERE id=? AND owner=?', (identifier,owner)).fetchone()
            if not row:
                return None
            if row['revoked'] is not None or row['expires'] <= time.time():
                raise GrantConflict('Expired or revoked credentials cannot be edited. Create a new credential.')
            if public_grant(row)['revision'] != payload.expected_revision:
                raise GrantConflict('This credential changed. Reload it before saving your changes.')
            policy = payload.model_dump(exclude={'name','expected_revision'})
            db.execute('UPDATE grants SET name=?,policy=? WHERE id=? AND owner=?', (payload.name,json.dumps(policy),identifier,owner))
            updated = {**dict(row), 'name':payload.name, 'policy':json.dumps(policy)}
        return public_grant(updated)

    def revoke(self, identifier: str, owner: str) -> bool:
        with self.connection() as db:
            return bool(db.execute('UPDATE grants SET revoked=? WHERE id=? AND owner=?', (time.time(), identifier, owner)).rowcount)

    def active(self, identifier: str, revision: str | None = None) -> bool:
        with self.connection() as db:
            row = db.execute('SELECT id,name,policy,expires,revoked FROM grants WHERE id=? AND revoked IS NULL AND expires>?',(identifier,time.time())).fetchone()
        return row is not None and (revision is None or public_grant(row)['revision'] == revision)

    def audit(self, principal: Principal, operation: str, project_id: str | None, status: int, duration_ms: int, request_id: str):
        if not isinstance(project_id,str) or not re.fullmatch(r'[a-z0-9]{16}',project_id): project_id=None
        with self.connection() as db:
            db.execute('INSERT INTO audit(time,grant_id,operation,project_id,status,duration_ms,request_id) VALUES(?,?,?,?,?,?,?)',
                       (time.time(), principal.id, operation, project_id, status, duration_ms, request_id))

    def prune_audit(self, retention_days: int):
        with self.connection() as db:
            db.execute('DELETE FROM audit WHERE time<?',(time.time()-retention_days*86400,))

    def events(self, owner: str, after: int = 0, limit: int = 100) -> list[dict]:
        with self.connection() as db:
            return [dict(row) for row in db.execute('SELECT a.* FROM audit a JOIN grants g ON a.grant_id=g.id WHERE g.owner=? AND a.id>? ORDER BY a.id LIMIT ?',
                                                   (owner, after, max(1, min(limit, 1000))))]
