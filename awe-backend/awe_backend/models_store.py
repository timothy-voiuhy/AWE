"""Project diagram documents with atomic writes, optimistic revisions and trash."""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import threading
from pydantic import ValidationError
from .model_schemas import ModelInput, MAX_MODEL_BYTES

LOCKS = {}
GUARD = threading.RLock()
ID = re.compile(r'^[a-f0-9]{32}$')
REVISION = re.compile(r'^[a-f0-9]{64}$')
FORMAT = 'awe-model'
MAX_MODELS = 200
MAX_TOTAL = 100 * 1024 * 1024

class ModelError(ValueError): pass
class ModelNotFound(LookupError): pass
class ModelConflict(ModelError): pass

def now(): return datetime.now(timezone.utc).isoformat()

class ModelStore:
    def __init__(self, project: Path):
        self.project = project.resolve()
        self.root = self.project/'.awe-models'
        if self.root.is_symlink(): raise ModelError('The models directory cannot be a symbolic link')
        self.root.mkdir(exist_ok=True)
        self.documents = self.root/'diagrams'
        self._safe(self.documents).mkdir(exist_ok=True)

    def _safe(self, path):
        if not path.resolve().is_relative_to(self.root.resolve()): raise ModelError('Model path is outside this project')
        for entry in [path, *path.parents]:
            if entry == self.project: break
            if entry.is_symlink(): raise ModelError('Model paths cannot contain symbolic links')
        return path

    @contextmanager
    def locked(self):
        with GUARD: lock = LOCKS.setdefault(str(self.project), threading.RLock())
        with lock:
            handle = self._safe(self.root/'lock').open('a+b')
            acquired = False
            try:
                if os.name == 'nt':
                    import msvcrt
                    if handle.tell() == 0: handle.write(b'0'); handle.flush()
                    handle.seek(0); msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
                else:
                    import fcntl
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
                acquired = True
                yield
            finally:
                if acquired:
                    if os.name == 'nt': handle.seek(0); msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                    else: fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                handle.close()

    @contextmanager
    def snapshot(self):
        with self.locked(): yield

    def _path(self, model_id):
        if not ID.fullmatch(model_id): raise ModelNotFound('Model not found')
        return self._safe(self.documents/(model_id+'.json'))

    def _atomic(self, path, raw):
        self._safe(path).parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(path.name+'.'+secrets.token_hex(8)+'.tmp')
        try:
            with temporary.open('wb') as output: output.write(raw); output.flush(); os.fsync(output.fileno())
            temporary.replace(path)
        finally: temporary.unlink(missing_ok=True)

    def _read(self, model_id, trashed=False):
        path = self._path(model_id)
        try:
            if path.stat().st_size > MAX_MODEL_BYTES + 50000: raise ModelError('Model file exceeds its size limit')
            raw = path.read_bytes()
        except FileNotFoundError as error: raise ModelNotFound('Model not found') from error
        try:
            record = json.loads(raw)
            if not isinstance(record, dict) or record.get('format') != FORMAT or record.get('version') != 1 or record.get('id') != model_id: raise ModelError('Unsupported model document')
            record.update(ModelInput.model_validate(record).model_dump())
        except (ValueError, TypeError, RecursionError, ValidationError) as error: raise ModelError('Invalid model document') from error
        if record.get('deleted_at') and not trashed: raise ModelNotFound('This model is in trash')
        record['revision'] = hashlib.sha256(raw).hexdigest()
        return record

    def get(self, model_id, trashed=False):
        with self.locked(): return self._read(model_id, trashed)

    def _all(self):
        paths = list(self.documents.glob('*.json'))
        if len(paths) > MAX_MODELS: raise ModelError('This project exceeds its 200-model limit')
        return [self._read(path.stem, True) for path in paths]

    def _summary(self, record):
        scene = record['scene']
        elements = [item for item in scene['elements'] if not item.get('isDeleted')]
        result = {key:value for key, value in record.items() if key != 'scene'}
        result['element_count'] = len(elements)
        result['reference_count'] = sum(bool(item.get('customData', {}).get('awe', {}).get('reference')) for item in elements if isinstance(item.get('customData'), dict) and isinstance(item.get('customData', {}).get('awe', {}), dict))
        result['preview'] = [{key:item[key] for key in ('id','type','x','y','width','height','text','strokeColor','backgroundColor') if key in item} for item in elements[:40]]
        return result

    def list(self, query=''):
        with self.locked():
            result = []
            for record in self._all():
                text = ' '.join([record['title'], record['folder'], record['description'], *record['tags'], *(str(item.get('text', '')) for item in record['scene']['elements'] if not item.get('isDeleted'))]).casefold()
                if all(term.casefold() in text for term in query.split()): result.append(self._summary(record))
            return sorted(result, key=lambda item:item['updated_at'], reverse=True)

    def _save(self, record, previous=None):
        clean = {key:value for key, value in record.items() if key != 'revision'}
        raw = json.dumps(clean, ensure_ascii=False, allow_nan=False, separators=(',', ':')).encode()
        if len(raw) > MAX_MODEL_BYTES + 50000: raise ModelError('Models are limited to 10 MiB including images')
        total = len(raw) + sum(path.stat().st_size for path in self.documents.glob('*.json') if path.stem != record['id'])
        if total > MAX_TOTAL: raise ModelError('This project reached its 100 MiB model storage limit')
        if previous:
            # Write the previous version first. A failed current-file replacement
            # leaves the saved document intact and its history still recoverable.
            old = {key:value for key,value in previous.items() if key != 'revision'}
            history = self.root/'history'/record['id']/(previous['revision']+'.json')
            self._atomic(history, json.dumps(old, ensure_ascii=False, allow_nan=False).encode())
        self._atomic(self._path(record['id']), raw)
        if previous:
            files = sorted((self.root/'history'/record['id']).glob('*.json'), key=lambda path:path.stat().st_mtime, reverse=True)
            size = 0
            for index, path in enumerate(files):
                size += path.stat().st_size
                if index >= 30 or size > 200 * 1024 * 1024:
                    try: path.unlink()
                    except OSError: pass
        return {**clean, 'revision':hashlib.sha256(raw).hexdigest()}

    def create(self, payload: ModelInput):
        with self.locked():
            if len(list(self.documents.glob('*.json'))) >= MAX_MODELS: raise ModelError('This project reached its 200-model limit')
            timestamp = now()
            return self._save({**payload.model_dump(), 'format':FORMAT, 'version':1, 'id':secrets.token_hex(16), 'created_at':timestamp, 'updated_at':timestamp, 'deleted_at':None})

    def update(self, model_id, payload):
        with self.locked():
            current = self._read(model_id)
            if current['revision'] != payload.expected_revision: raise ModelConflict('This model changed elsewhere. Save a copy or reload the saved version to keep both edits safe.')
            values = payload.model_dump(exclude={'expected_revision'})
            if all(current[key] == value for key,value in values.items()): return current
            return self._save({**current, **values, 'updated_at':now()}, current)

    def trash(self, model_id, revision):
        with self.locked():
            current = self._read(model_id)
            if current['revision'] != revision: raise ModelConflict('The model changed before it could be moved to trash')
            return self._save({**current, 'deleted_at':now(), 'updated_at':now()}, current)

    def restore(self, model_id, revision):
        with self.locked():
            current = self._read(model_id, True)
            if current['revision'] != revision: raise ModelConflict('The model changed before it could be restored')
            return self._save({**current, 'deleted_at':None, 'updated_at':now()}, current)

    def duplicate(self, model_id, payload=None):
        source = self.get(model_id)
        values = ModelInput.model_validate(source).model_dump()
        values['title'] = source['title'][:150]+' copy'
        if payload: values.update(payload)
        return self.create(ModelInput.model_validate(values))

    def versions(self, model_id):
        with self.locked():
            self._read(model_id, True)
            result = []
            directory = self._safe(self.root/'history'/model_id)
            for path in directory.glob('*.json'):
                if not REVISION.fullmatch(path.stem): continue
                record = json.loads(self._safe(path).read_text())
                result.append({'revision':path.stem, 'title':record['title'], 'updated_at':record['updated_at'], 'element_count':len(record['scene']['elements'])})
            return sorted(result, key=lambda item:item['updated_at'], reverse=True)

    def version(self, model_id, revision):
        with self.locked():
            self._read(model_id, True)
            if not REVISION.fullmatch(revision): raise ModelNotFound('Model revision not found')
            try: record = json.loads(self._safe(self.root/'history'/model_id/(revision+'.json')).read_text())
            except FileNotFoundError as error: raise ModelNotFound('Model revision not found') from error
            record.update(ModelInput.model_validate(record).model_dump())
            return {**record, 'revision':revision}

    def restore_version(self, model_id, revision, expected):
        from .model_schemas import ModelUpdate
        old = self.version(model_id, revision)
        return self.update(model_id, ModelUpdate(**ModelInput.model_validate(old).model_dump(), expected_revision=expected))
