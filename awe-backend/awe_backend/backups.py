"""Versioned, checksummed project and MongoDB transfer archives.

BSON streams preserve Mongo types. Imports are validated and staged before any
live data changes. Database replacement uses collection renames with rollback;
it is deliberately not advertised as a multi-database atomic snapshot.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import struct
import threading
import time
import zipfile
from datetime import datetime, timedelta, timezone
from contextlib import contextmanager, ExitStack
from pathlib import Path, PurePosixPath
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from bson import BSON, ObjectId, json_util
from pymongo import MongoClient
from pymongo.errors import ConnectionFailure

from .projects import ProjectStore
from .schemas import Project

FORMAT = 'awe-backup'
VERSION = 1
LOCK = threading.RLock()
SYSTEM = {'admin', 'config', 'local'}
ACTIVE = {'queued', 'running', 'stopping', 'starting', 'active', 'listening'}
TOKEN = re.compile(r'^[a-f0-9]{32}$')


class BackupError(ValueError):
    pass


def checked_name(name: str, database=False) -> str:
    if not isinstance(name, str) or not name or '\x00' in name or '$' in name:
        raise BackupError('Invalid database or collection name')
    if database and (name in SYSTEM or any(c in name for c in '/\\. "') or name.startswith(('awe_restore_', 'awe_rollback_'))):
        raise BackupError('System and recovery databases cannot be imported or exported')
    if not database and name.startswith('system.'):
        raise BackupError('System collections cannot be imported or exported')
    return name


def documents(path: Path):
    with path.open('rb') as source:
        while prefix := source.read(4):
            if len(prefix) != 4:
                raise BackupError('Truncated BSON record')
            length = struct.unpack('<i', prefix)[0]
            if not 5 <= length <= 16 * 1024 * 1024:
                raise BackupError('Invalid BSON record size')
            body = source.read(length - 4)
            if len(body) != length - 4:
                raise BackupError('Truncated BSON record')
            yield BSON(prefix + body).decode()


def digest(path: Path) -> str:
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def remap(value, old_id: str, new_id: str, paths: list[tuple[str, str]]):
    if isinstance(value, str):
        if value == old_id:
            return new_id
        for source, target in paths:
            if value == source or value.startswith(source + '/') or value.startswith(source + '\\'):
                return target + value[len(source):]
        return value
    if isinstance(value, dict):
        return {k: remap(v, old_id, new_id, paths) for k, v in value.items()}
    if isinstance(value, list):
        return [remap(v, old_id, new_id, paths) for v in value]
    return value


def remap_references(value, ids):
    if isinstance(value, ObjectId):
        return ids.get(str(value), value)
    if isinstance(value, str) and value in ids:
        return str(ids[value])
    if isinstance(value, dict):
        return {k: remap_references(v, ids) for k, v in value.items()}
    if isinstance(value, list):
        return [remap_references(v, ids) for v in value]
    return value


def remap_model_links(document, old_id, new_id, ids):
    """Rewrite explicit AWE links without replacing arbitrary labels or URLs."""
    if not isinstance(document, dict) or document.get('format') != 'awe-model':
        return
    scene = document.get('scene', {})
    elements = list(scene.get('elements', []))
    for item in scene.get('libraryItems', []):
        elements.extend(item.get('elements', []))
    prefix = f'/projects/{old_id}'
    for element in elements:
        link = element.get('link')
        if not isinstance(link, str):
            continue
        parsed = urlsplit(link)
        if parsed.scheme or parsed.netloc or not (parsed.path == prefix or parsed.path.startswith(prefix + '/')):
            continue
        query = urlencode([(key, str(ids.get(value, value))) for key, value in parse_qsl(parsed.query, keep_blank_values=True)])
        element['link'] = urlunsplit(('', '', f'/projects/{new_id}' + parsed.path[len(prefix):], query, parsed.fragment))


class BackupService:
    def __init__(self, settings, client=None):
        self.store = ProjectStore(settings.workspace_dir)
        self.settings = settings.model_copy(update={'workspace_dir': self.store.workspace_dir})
        self.root = self.settings.workspace_dir / '.awe-transfers'
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.client = client if client is not None else MongoClient(settings.mongo_uri, serverSelectionTimeoutMS=3000)
        self.owned_client = client is None
        self._lock_depth = 0
        # Unclaimed uploads/downloads expire; completed requests clean up sooner.
        for child in self.root.iterdir():
            if child.is_dir() and not child.is_symlink() and not (child / 'recovery.json').exists() and time.time() - child.stat().st_mtime > 86400:
                shutil.rmtree(child, ignore_errors=True)

    @contextmanager
    def exclusive(self):
        # OS locks coordinate workers and are released if the process exits.
        if self._lock_depth:
            yield
            return
        lock = (self.root / 'operation.lock').open('a+b')
        acquired = False
        try:
            if os.name == 'nt':
                import msvcrt
                if lock.tell() == 0:
                    lock.write(b'0')
                    lock.flush()
                lock.seek(0)
                try:
                    msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                except OSError as error:
                    raise BackupError('Another backup operation is in progress; wait before retrying') from error
            else:
                import fcntl
                try:
                    fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError as error:
                    raise BackupError('Another backup operation is in progress; wait before retrying') from error
            acquired = True
            self._lock_depth = 1
            yield
        finally:
            self._lock_depth = 0
            if acquired:
                if os.name == 'nt':
                    lock.seek(0)
                    msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
            lock.close()

    def close(self):
        if self.owned_client:
            self.client.close()

    def allocate(self):
        token = secrets.token_hex(16)
        directory = self.root / token
        directory.mkdir(mode=0o700)
        return token, directory

    def directory(self, token):
        if not TOKEN.fullmatch(token):
            raise BackupError('Invalid or expired import')
        directory = self.root / token
        if not directory.is_dir() or directory.is_symlink():
            raise BackupError('Import expired; select the archive again')
        return directory

    def project_database(self, path):
        import sys
        source = str(self.settings.legacy_src_dir.resolve())
        if source not in sys.path:
            sys.path.insert(0, source)
        from database.mongo import _safe_db_name
        return _safe_db_name(str(path))

    def _collection(self, directory, manifest, database, name, rows=None, role='database'):
        checked_name(database, True)
        checked_name(name)
        collection = self.client[database][name]
        info = next(iter(self.client[database].list_collections(filter={'name': name})), {})
        options = info.get('options', {})
        if info.get('type', 'collection') != 'collection' or 'timeseries' in options:
            raise BackupError('Views and time-series collections are not supported by this archive format')
        member = f'data/{len(manifest["collections"]):06d}.bson'
        path = directory / member
        path.parent.mkdir(exist_ok=True)
        count = 0
        with path.open('wb') as output:
            for row in collection.find({}) if rows is None else rows:
                output.write(BSON.encode(row))
                count += 1
                if output.tell() > self.settings.backup_max_unpacked_bytes:
                    raise BackupError('Backup exceeds the configured size limit')
        indexes = list(collection.list_indexes()) if info else []
        entry = {'database': database, 'name': name, 'role': role, 'path': member,
                 'documents': count, 'size': path.stat().st_size, 'sha256': digest(path),
                 'options': options, 'indexes': indexes}
        manifest['collections'].append(entry)

    def export(self, project_id=None, database=None):
        with LOCK, self.exclusive(), ExitStack() as snapshots:
            if project_id:
                source = self.store.project_dir(project_id)
                if (source / '.awe-notebook').exists():
                    from .notebook import NotebookStore
                    snapshots.enter_context(NotebookStore(source).snapshot())
                if (source / '.awe-models').exists():
                    from .models_store import ModelStore
                    snapshots.enter_context(ModelStore(source).snapshot())
            return self._export(project_id, database)

    def _export(self, project_id=None, database=None):
        token, directory = self.allocate()
        manifest = {'format': FORMAT, 'version': VERSION, 'kind': 'project' if project_id else 'database',
                    'created_at': datetime.now(timezone.utc).isoformat(), 'collections': [], 'files': [],
                    'notes': ['Pause jobs and capture before exporting for a consistent backup.']}
        try:
            if project_id:
                project = self.store.get(project_id)
                source = self.store.project_dir(project_id)
                manifest['project'] = project.model_dump(mode='json')
                manifest['source_root'] = str(source)
                manifest['docker_root'] = str(self.settings.docker_workspace_dir / project_id)
                manifest['notes'] += ['AI API keys, global vault data, browser profiles and live connections are not transferred. Project records and captured traffic may contain credentials.']
                for file in sorted(source.rglob('*')):
                    if file.relative_to(source).parts[:2] == ('.awe-notebook', 'transfers'):
                        continue
                    if file.is_symlink():
                        raise BackupError('Project contains symbolic links; remove them before exporting')
                    if not file.is_file():
                        continue
                    if not file.resolve().is_relative_to(source.resolve()):
                        raise BackupError('Project file is outside the workspace')
                    member = 'files/' + file.relative_to(source).as_posix()
                    target = directory / member
                    target.parent.mkdir(parents=True, exist_ok=True)
                    if file.name == '.awe-ai-settings.json':
                        values = json.loads(file.read_text())
                        for key in ('api_key', 'api_key_enc', 'api_key_configured'):
                            values.pop(key, None)
                        target.write_text(json.dumps(values))
                    elif file.name == '.awe-routing.json':
                        # Transfer intent, never a live gateway socket or Docker identity.
                        from egress.policy import portable
                        values = json.loads(file.read_text())
                        target.write_text(json.dumps(portable(values)))
                    elif file.name in {'.awe-static-analysis.sqlite3', '.awe-collaborator.sqlite3'}:
                        # Snapshot project SQLite data consistently during background writes/imports.
                        import sqlite3
                        with sqlite3.connect(file) as source_db, sqlite3.connect(target) as target_db:
                            source_db.backup(target_db)
                    elif file.name.startswith(('.awe-static-analysis.sqlite3-', '.awe-collaborator.sqlite3-')):
                        continue
                    else:
                        shutil.copyfile(file, target)
                    manifest['files'].append({'path': member, 'size': target.stat().st_size, 'sha256': digest(target)})
                db = self.project_database(source)
                for name in sorted(self.client[db].list_collection_names()):
                    if not name.startswith('system.'):
                        self._collection(directory, manifest, db, name, role='project')
                # Only explicitly attributed captures are portable; never copy
                # another project's unmarked captures just because hosts overlap.
                proxy = self.client['awe_proxy_traffic']
                self._collection(directory, manifest, proxy.name, 'traffic', proxy.traffic.find({'project_id': project_id}), 'traffic')
                connections = list(proxy.ws_connections.find({'project_id': project_id}))
                self._collection(directory, manifest, proxy.name, 'ws_connections', connections, 'ws_connections')
                ids = [str(row['_id']) for row in connections]
                self._collection(directory, manifest, proxy.name, 'ws_frames', proxy.ws_frames.find({'conn_id': {'$in': ids}}), 'ws_frames')
                streams = list(proxy.sse_connections.find({'project_id': project_id}))
                self._collection(directory, manifest, proxy.name, 'sse_connections', streams, 'sse_connections')
                self._collection(directory, manifest, proxy.name, 'sse_events', proxy.sse_events.find({'connection_id': {'$in': [str(row['_id']) for row in streams]}}), 'sse_events')
            else:
                names = ([checked_name(database, True)] if database != 'all' else
                         [name for name in self.client.list_database_names() if name.startswith('awe_') and not name.startswith(('awe_restore_', 'awe_rollback_'))])
                if not names or any(name not in self.client.list_database_names() for name in names):
                    raise BackupError('No matching databases to export')
                manifest['databases'] = sorted(names)
                for name in names:
                    for collection in sorted(self.client[name].list_collection_names()):
                        if not collection.startswith('system.'):
                            self._collection(directory, manifest, name, collection)
            total = sum(entry['size'] for entry in manifest['files'] + manifest['collections'])
            if total > self.settings.backup_max_unpacked_bytes:
                raise BackupError('Backup exceeds the configured size limit')
            (directory / 'manifest.json').write_text(json_util.dumps(manifest))
            archive = directory / 'backup.awe.zip'
            with zipfile.ZipFile(archive, 'w', zipfile.ZIP_DEFLATED, allowZip64=True) as output:
                output.write(directory / 'manifest.json', 'manifest.json')
                for entry in manifest['files'] + manifest['collections']:
                    output.write(directory / entry['path'], entry['path'])
            if archive.stat().st_size > self.settings.backup_max_upload_bytes:
                raise BackupError('Compressed backup exceeds the upload limit; increase AWE_BACKUP_MAX_UPLOAD_BYTES before exporting')
            return archive, manifest
        except BaseException:
            shutil.rmtree(directory, ignore_errors=True)
            raise

    def validate(self, token):
        directory = self.directory(token)
        extracted = directory / 'validated'
        try:
            with zipfile.ZipFile(directory / 'upload.zip') as archive:
                entries = archive.infolist()
                if len(entries) > 50000 or len({entry.filename for entry in entries}) != len(entries):
                    raise BackupError('Archive has too many entries or duplicate paths')
                if sum(entry.file_size for entry in entries) > self.settings.backup_max_unpacked_bytes:
                    raise BackupError('Unpacked archive exceeds the configured size limit')
                for entry in entries:
                    path = PurePosixPath(entry.filename)
                    mode = entry.external_attr >> 16
                    if (str(path) != entry.filename or path.is_absolute() or '..' in path.parts or '\\' in entry.filename or ':' in entry.filename
                            or stat.S_ISLNK(mode) or entry.flag_bits & 1 or entry.is_dir()
                            or not (entry.filename == 'manifest.json' or entry.filename.startswith(('files/', 'data/')))):
                        raise BackupError('Unsafe or unsupported archive entry')
                manifest_info = archive.getinfo('manifest.json')
                if manifest_info.file_size > 8 * 1024 * 1024:
                    raise BackupError('Backup manifest is too large')
                manifest = json_util.loads(archive.read('manifest.json'))
                if manifest.get('format') != FORMAT or manifest.get('version') != VERSION or manifest.get('kind') not in ('project', 'database'):
                    raise BackupError('Unsupported AWE backup format or version')
                if not isinstance(manifest.get('files'), list) or not isinstance(manifest.get('collections'), list):
                    raise BackupError('Invalid backup manifest')
                expected = manifest['files'] + manifest['collections']
                names = [entry['path'] for entry in expected]
                if len(set(names)) != len(names) or set(names) | {'manifest.json'} != {entry.filename for entry in entries}:
                    raise BackupError('Archive contents do not match the manifest')
                if manifest['kind'] == 'project':
                    project = Project.model_validate(manifest['project'])
                    if not re.fullmatch(r'[a-z0-9]{16}', project.id) or 'files/.awe-project.json' not in names:
                        raise BackupError('Invalid project metadata')
                    if not isinstance(manifest.get('source_root'), str) or not manifest['source_root']:
                        raise BackupError('Missing project source path')
                elif manifest['files']:
                    raise BackupError('Database backup cannot contain project files')
                pairs = set()
                allowed_roles = {'project', 'traffic', 'ws_connections', 'ws_frames', 'sse_connections', 'sse_events'} if manifest['kind'] == 'project' else {'database'}
                for entry in manifest['collections']:
                    checked_name(entry['database'], True)
                    checked_name(entry['name'])
                    pair = (entry['database'], entry['name'])
                    if pair in pairs or entry['role'] not in allowed_roles or not entry['path'].startswith('data/'):
                        raise BackupError('Invalid or duplicate collection')
                    pairs.add(pair)
                    if entry['role'] in {'traffic', 'ws_connections', 'ws_frames', 'sse_connections', 'sse_events'} and (entry['database'] != 'awe_proxy_traffic' or entry['role'] != entry['name']):
                        raise BackupError('Invalid project traffic collection')
                    if not isinstance(entry.get('options', {}), dict) or not isinstance(entry.get('indexes', []), list):
                        raise BackupError('Invalid collection options or indexes')
                if manifest['kind'] == 'database':
                    databases = manifest.get('databases')
                    if not isinstance(databases, list) or not databases or len(set(databases)) != len(databases):
                        raise BackupError('Invalid database list')
                    for name in databases:
                        checked_name(name, True)
                    if any(entry['database'] not in databases for entry in manifest['collections']):
                        raise BackupError('Collection database is not declared')
                extracted.mkdir()
                for entry in expected:
                    if not entry['path'].startswith(('files/', 'data/')):
                        raise BackupError('Invalid backup member')
                    destination = extracted / entry['path']
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    with archive.open(entry['path']) as source, destination.open('wb') as output:
                        shutil.copyfileobj(source, output, 1024 * 1024)
                    if destination.stat().st_size != entry['size'] or digest(destination) != entry['sha256']:
                        raise BackupError('Backup checksum mismatch')
                for entry in manifest['collections']:
                    if sum(1 for _ in documents(extracted / entry['path'])) != entry['documents']:
                        raise BackupError('BSON document count mismatch')
                if manifest['kind'] == 'project':
                    stored = Project.model_validate_json((extracted / 'files/.awe-project.json').read_text())
                    if stored.id != manifest['project']['id']:
                        raise BackupError('Project metadata does not match the manifest')
                (directory / 'validated.json').write_text(json_util.dumps(manifest))
                return self.preview(token)
        except Exception as exc:
            shutil.rmtree(directory, ignore_errors=True)
            if isinstance(exc, BackupError):
                raise
            raise BackupError('Invalid or damaged AWE backup archive') from exc

    def preview(self, token):
        directory = self.directory(token)
        manifest = json_util.loads((directory / 'validated.json').read_text())
        existing = set(self.client.list_database_names())
        databases = manifest.get('databases', [])
        return {'token': token, 'kind': manifest['kind'], 'created_at': manifest['created_at'],
                'project': manifest.get('project'), 'databases': databases,
                'conflicts': [name for name in databases if name in existing],
                'collections': len(manifest['collections']),
                'documents': sum(entry['documents'] for entry in manifest['collections']),
                'files': len(manifest['files']), 'notes': manifest.get('notes', [])}

    def _stage_collection(self, stage, name, entry, path, transform=lambda row: row):
        options = entry.get('options', {})
        allowed = {'capped', 'size', 'max', 'validator', 'validationLevel', 'validationAction', 'collation'}
        if set(options) - allowed:
            raise BackupError('Unsupported collection options in backup')
        collection = self.client[stage].create_collection(name, **options)
        batch = []
        batch_bytes = 0
        for row in documents(path):
            row = transform(row)
            batch.append(row)
            batch_bytes += len(BSON.encode(row))
            if len(batch) == 500 or batch_bytes >= 8 * 1024 * 1024:
                collection.insert_many(batch, bypass_document_validation=True)
                batch = []
                batch_bytes = 0
        if batch:
            collection.insert_many(batch, bypass_document_validation=True)
        for index in entry.get('indexes', []):
            if index.get('name') == '_id_':
                continue
            values = dict(index)
            keys = list(values.pop('key').items())
            for field in ('v', 'ns', 'background'):
                values.pop(field, None)
            collection.create_index(keys, **values)
        return collection

    def import_project(self, token, name=''):
        with LOCK, self.exclusive():
            directory = self.directory(token)
            manifest = json_util.loads((directory / 'validated.json').read_text())
            if manifest['kind'] != 'project':
                raise BackupError('Select a project archive')
            old_id = manifest['project']['id']
            new_id = secrets.token_hex(8)
            destination = self.settings.workspace_dir / new_id
            while destination.exists():
                new_id = secrets.token_hex(8)
                destination = self.settings.workspace_dir / new_id
            source = directory / 'import-files'
            if source.exists():
                shutil.rmtree(source)
            shutil.copytree(directory / 'validated/files', source)
            paths = [(manifest['source_root'], str(destination))]
            if manifest.get('docker_root'):
                paths.append((manifest['docker_root'], str(self.settings.docker_workspace_dir / new_id)))
            target_db = self.project_database(destination)
            if target_db in self.client.list_database_names():
                raise BackupError('Destination database already exists; retry the import')
            stage = 'awe_restore_' + token
            inserted = {}
            try:
                reference_ids = {}
                for entry in manifest['collections']:
                    if entry['role'] != 'project':
                        for row in documents(directory / 'validated' / entry['path']):
                            if not isinstance(row.get('_id'), ObjectId):
                                raise BackupError('Project capture has an invalid identifier')
                            reference_ids[str(row['_id'])] = ObjectId()
                from .static_analysis.store import AnalysisStore, FILENAME as analysis_filename
                if (source / analysis_filename).is_file():
                    AnalysisStore(source).restore_references(reference_ids)
                from .collaborator import CollaboratorStore, FILENAME as collaborator_filename
                if (source / collaborator_filename).is_file():
                    CollaboratorStore(source).restore_references(reference_ids)
                for file in source.rglob('*.json'):
                    try:
                        data = remap_references(remap(json.loads(file.read_text()), old_id, new_id, paths), reference_ids)
                        if '.awe-models' in file.relative_to(source).parts:
                            remap_model_links(data, old_id, new_id, reference_ids)
                    except (ValueError, UnicodeError):
                        continue
                    if file.name == '.awe-ai-settings.json' and isinstance(data, dict):
                        for key in ('api_key', 'api_key_enc', 'api_key_configured'):
                            data.pop(key, None)
                    if file.name == '.awe-routing.json':
                        from egress.policy import portable
                        data = portable(data)
                    if file.name in ('.awe-sessions.json', '.awe-ai-approvals.json') and isinstance(data, list):
                        for row in data:
                            if isinstance(row, dict) and row.get('status') in ACTIVE | {'pending', 'approved'}:
                                row['status'] = 'disconnected' if file.name == '.awe-sessions.json' else 'expired'
                    if file.name == 'run.json' and isinstance(data, dict) and data.get('status') in ACTIVE:
                        data['status'] = 'stopped'
                        data['message'] = 'Imported historical run; not resumed'
                    file.write_text(json.dumps(data, indent=2))
                project = Project.model_validate(manifest['project']).model_copy(update={
                    'id': new_id, 'name': name.strip() or manifest['project']['name'] + ' (imported)',
                    'updated_at': datetime.now(timezone.utc)})
                (source / '.awe-project.json').write_text(project.model_dump_json(indent=2))
                for index, entry in enumerate(manifest['collections']):
                    def transform(row, role=entry['role']):
                        row = remap_references(remap(row, old_id, new_id, paths), reference_ids)
                        if role not in {'project', 'ws_frames', 'sse_events'}:
                            row['project_id'] = new_id
                        elif role == 'project' and row.get('status') in ACTIVE | {'cancelling'}:
                            row['status'] = 'failed'
                            row['error'] = 'Imported historical record; not resumed'
                        if role in {'sse_connections','sse_events'}:
                            row['expires_at'] = datetime.now(timezone.utc) + timedelta(days=7)
                        if role == 'sse_connections':
                            row.update(status='closed', source='imported', intercept_enabled=False,
                                       closed_at=datetime.now(timezone.utc).isoformat(), error='Imported historical stream; not resumed')
                        return row
                    self._stage_collection(stage, f'c{index}', entry, directory / 'validated' / entry['path'], transform)
                for index, entry in enumerate(manifest['collections']):
                    if entry['role'] == 'project':
                        self.client.admin.command('renameCollection', f'{stage}.c{index}', to=f'{target_db}.{entry["name"]}')
                    else:
                        collection = self.client['awe_proxy_traffic'][entry['name']]
                        inserted[entry['name']] = []
                        for row in self.client[stage][f'c{index}'].find({}):
                            collection.insert_one(row)
                            inserted[entry['name']].append(row['_id'])
                source.rename(destination)
                self.client.drop_database(stage)
                shutil.rmtree(directory, ignore_errors=True)
                return project
            except BaseException:
                self.client.drop_database(target_db)
                for collection, ids in inserted.items():
                    self.client.awe_proxy_traffic[collection].delete_many({'_id': {'$in': ids}})
                self.client.drop_database(stage)
                raise

    def restore_database(self, token, replace=False, confirmation=''):
        with LOCK, self.exclusive():
            directory = self.directory(token)
            manifest = json_util.loads((directory / 'validated.json').read_text())
            if manifest['kind'] != 'database':
                raise BackupError('Select a database backup')
            names = manifest['databases']
            conflicts = set(names) & set(self.client.list_database_names())
            if conflicts and (not replace or confirmation != 'RESTORE'):
                raise BackupError('Existing databases require replacement approval and typing RESTORE')
            if (directory / 'recovery.json').exists():
                raise BackupError('This restore has retained recovery information; inspect it before retrying')
            stage, rollback = 'awe_restore_' + token, 'awe_rollback_' + token
            old, installed = [], []
            recovery_failed = False
            commit_started = False
            journal = {'stage': stage, 'rollback': rollback, 'originals': [], 'installed': []}
            def save_journal():
                temporary = directory / 'recovery.tmp'
                temporary.write_text(json.dumps(journal, indent=2))
                temporary.replace(directory / 'recovery.json')
            try:
                for index, entry in enumerate(manifest['collections']):
                    self._stage_collection(stage, f'c{index}', entry, directory / 'validated' / entry['path'])
                conflicts = set(names) & set(self.client.list_database_names())
                if conflicts and (not replace or confirmation != 'RESTORE'):
                    raise BackupError('Databases appeared during staging; review replacement approval before retrying')
                commit_started = True
                save_journal()
                # Move old collections aside rather than deleting them first.
                for db in names:
                    for collection in self.client[db].list_collection_names():
                        if collection.startswith('system.'):
                            raise BackupError('Cannot replace a database containing system collections')
                        saved = f'r{len(old)}'
                        journal['originals'].append({'database': db, 'collection': collection, 'saved_as': saved})
                        save_journal()
                        self.client.admin.command('renameCollection', f'{db}.{collection}', to=f'{rollback}.{saved}')
                        old.append((db, collection, saved))
                for index, entry in enumerate(manifest['collections']):
                    journal['installed'].append({'database': entry['database'], 'collection': entry['name'], 'staged_as': f'c{index}'})
                    save_journal()
                    self.client.admin.command('renameCollection', f'{stage}.c{index}', to=f'{entry["database"]}.{entry["name"]}')
                    installed.append((entry['database'], entry['name'], f'c{index}'))
            except BaseException as error:
                if commit_started and (isinstance(error, ConnectionFailure) or not isinstance(error, Exception)):
                    # The server may have committed a rename even though its
                    # response was lost. Never drop recovery data in that case.
                    recovery_failed = True
                    raise BackupError(f'Restore connection interrupted. Recovery data retained in {stage} and {rollback}; mapping: {directory / "recovery.json"}. Inspect before retrying.') from error
                try:
                    for db, collection, saved in reversed(installed):
                        self.client.admin.command('renameCollection', f'{db}.{collection}', to=f'{stage}.{saved}')
                    for db, collection, saved in reversed(old):
                        self.client.admin.command('renameCollection', f'{rollback}.{saved}', to=f'{db}.{collection}')
                except Exception as recovery:
                    recovery_failed = True
                    raise BackupError(f'Restore interrupted. Recovery data retained in {stage} and {rollback}; inspect them before retrying.') from recovery
                raise error
            finally:
                if not recovery_failed:
                    self.client.drop_database(stage)
                    self.client.drop_database(rollback)
                    (directory / 'recovery.json').unlink(missing_ok=True)
            shutil.rmtree(directory, ignore_errors=True)
            return {'databases': names, 'collections': len(manifest['collections']),
                    'documents': sum(entry['documents'] for entry in manifest['collections'])}
