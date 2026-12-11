"""Project-local Markdown notebook with revisions, links, and recoverable deletion."""
from __future__ import annotations

import base64
from contextlib import contextmanager
from copy import deepcopy
from datetime import date, datetime, timezone
import hashlib
import json
import mimetypes
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import secrets
import shlex
import threading
from urllib.parse import quote, unquote
import zipfile

from .notebook_schemas import NoteCreate

LOCK = threading.RLock()
PROJECT_LOCKS: dict[str, object] = {}
ID = re.compile(r'^[a-f0-9]{32}$')
REVISION = re.compile(r'^[a-f0-9]{64}$')
CODE = re.compile(r'(?ms)^[ \t]*(`{3,}|~{3,})[^\n]*\n.*?(?:^[ \t]*\1[ \t]*$|\Z)|`+[^`\n]*`+')
LINK = re.compile(r'(?P<wiki>!?\[\[(?P<target>[^\]\n]+)\]\])|(?P<markdown>(?P<embed>!)?\[(?P<label>[^\]\n]*)\]\((?P<destination><[^>\n]+>|[^\s)\n]+)\))')
MAX_CONTENT = 1_000_000
MAX_NOTES = 2000
MAX_TOTAL = 50 * 1024 * 1024
MAX_UPLOAD = 20 * 1024 * 1024
TEMPLATES = [
    {'id':'builtin:blank', 'title':'Blank note', 'content':''},
    {'id':'builtin:finding', 'title':'Finding', 'content':'# {{title}}\n\n## Summary\n\n## Affected assets\n\n## Evidence\n\n## Steps to reproduce\n\n1. \n\n## Impact\n\n## Remediation\n\n## References\n'},
    {'id':'builtin:daily', 'title':'Daily log', 'content':'# {{date}}\n\n## Priorities\n\n- [ ] \n\n## Observations\n\n## Follow-up\n\n- [ ] \n'},
    {'id':'builtin:meeting', 'title':'Meeting', 'content':'# {{title}}\n\nDate: {{date}}\n\n## Attendees\n\n## Discussion\n\n## Decisions\n\n## Action items\n\n- [ ] \n'},
    {'id':'builtin:checklist', 'title':'Checklist', 'content':'# {{title}}\n\n- [ ] Confirm scope\n- [ ] Collect evidence\n- [ ] Review findings\n- [ ] Document follow-up\n'},
]


class NotebookError(ValueError):
    pass


class NoteNotFound(LookupError):
    pass


class NoteConflict(NotebookError):
    pass


def now():
    return datetime.now(timezone.utc).isoformat()


def title(value):
    value = value.strip()
    if not value or value in {'.', '..'} or len(value) > 160 or len(value.encode('utf-8')) > 200 or re.search(r'[\x00-\x1f/\\<>:"|?*#\[\]]', value) or value.endswith(('.', ' ')):
        raise NotebookError('Choose a note name without path separators or reserved filename characters')
    if value.split('.')[0].upper() in {'CON', 'PRN', 'AUX', 'NUL', *(f'COM{i}' for i in range(1, 10)), *(f'LPT{i}' for i in range(1, 10))}:
        raise NotebookError('This name is reserved by the operating system')
    return value


def folder(value):
    if not value:
        return ''
    if not isinstance(value, str) or value.startswith('/') or '\\' in value or len(value) > 500:
        raise NotebookError('Folder paths must stay inside the notebook')
    parts = value.split('/')
    if any(not part or part.startswith('.') for part in parts):
        raise NotebookError('Folder names cannot be empty or start with a dot')
    return '/'.join(title(part) for part in parts)


def note_path(record):
    return '/'.join(part for part in [record['folder'], record['title'] + '.md'] if part)


def prose(content):
    return CODE.sub(lambda match: ''.join('\n' if char == '\n' else ' ' for char in match.group()), content)


def split_document(raw):
    if raw.startswith('---\n'):
        end = re.search(r'^---\s*$', raw[4:], re.M)
        if end:
            header = raw[4:4 + end.start()]
            try:
                try:
                    metadata = json.loads(header)
                except ValueError:
                    import yaml
                    metadata = yaml.safe_load(header)
                if metadata is None:
                    metadata = {}
                if not isinstance(metadata, dict):
                    raise NotebookError('Note frontmatter must contain named properties')
                tags = metadata.pop('tags', [])
                aliases = metadata.pop('aliases', [])
                if isinstance(tags, str):
                    tags = [entry.strip().lstrip('#') for entry in tags.split(',') if entry.strip()]
                if isinstance(aliases, str):
                    aliases = [aliases]
                metadata = {key:item.isoformat() if isinstance(item, (date, datetime)) else item for key, item in metadata.items()}
                validated = NoteCreate(title='Note', tags=tags, aliases=aliases, properties=metadata)
                body = raw[4 + end.end():].lstrip('\r\n')
                return body, validated.tags, validated.aliases, validated.properties
            except NotebookError:
                raise
            except Exception as error:
                raise NotebookError('Invalid or unsupported Markdown frontmatter') from error
    return raw, [], [], {}


def document(record, content):
    metadata = {**record.get('properties', {}), 'tags':record.get('tags', []), 'aliases':record.get('aliases', [])}
    return '---\n' + json.dumps(metadata, ensure_ascii=False, indent=2, allow_nan=False) + '\n---\n\n' + content


def validate_json(source):
    try:
        def reject_constant(_):
            raise ValueError('JSON cannot contain NaN or Infinity')
        json.loads(source, parse_constant=reject_constant)
    except (ValueError, RecursionError) as error:
        raise NotebookError('Invalid JSON. Provide a valid UTF-8 JSON document.') from error


def pretty_json(source):
    """Format validated JSON without changing numeric literals or duplicate keys."""
    validate_json(source)
    tokens = re.findall(r'"(?:\\[\s\S]|[^"\\])*"|[{}\[\],:]|[^\s{}\[\],:]+', source)
    result, depth, size = [], 0, 0
    def append(value):
        nonlocal size
        size += len(value.encode('utf-8'))
        if size > MAX_UPLOAD:
            raise NotebookError('Formatted JSON exceeds 20 MiB. Attach the original file instead.')
        result.append(value)
    for index, token in enumerate(tokens):
        if token in ('{', '['):
            append(token); depth += 1
            if index + 1 < len(tokens) and tokens[index + 1] != ('}' if token == '{' else ']'):
                append('\n' + '  ' * depth)
        elif token in ('}', ']'):
            depth -= 1
            if index and tokens[index - 1] != ('{' if token == '}' else '['):
                append('\n' + '  ' * depth)
            append(token)
        elif token == ',':
            append(',\n' + '  ' * depth)
        else:
            append(': ' if token == ':' else token)
    return ''.join(result)


class NotebookStore:
    def __init__(self, project_dir: Path):
        self.project = project_dir.resolve()
        self.root = self.project / 'notes'
        self.state = self.project / '.awe-notebook'
        for path in (self.root, self.state):
            if path.is_symlink():
                raise NotebookError('Notebook directories cannot be symbolic links')
            path.mkdir(exist_ok=True)
        self.index_file = self.state / 'index.json'

    def _safe(self, path):
        if not path.resolve().is_relative_to(self.project):
            raise NotebookError('Notebook path is outside this project')
        for parent in [path, *path.parents]:
            if parent == self.project:
                break
            if parent.is_symlink():
                raise NotebookError('Notebook paths cannot contain symbolic links')
        return path

    @contextmanager
    def locked(self):
        with LOCK:
            operation_lock = PROJECT_LOCKS.setdefault(str(self.project), threading.RLock())
        with operation_lock:
            handle = self._safe(self.state / 'lock').open('a+b')
            acquired = False
            try:
                if os.name == 'nt':
                    import msvcrt
                    if handle.tell() == 0:
                        handle.write(b'0'); handle.flush()
                    handle.seek(0); msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
                else:
                    import fcntl
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
                acquired = True
                yield
            finally:
                if acquired:
                    if os.name == 'nt':
                        handle.seek(0); msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                handle.close()

    @contextmanager
    def snapshot(self):
        with self.locked():
            self._load()
            yield

    def _atomic(self, path, data):
        self._safe(path).parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(path.name + '.' + secrets.token_hex(8) + '.tmp')
        try:
            with temporary.open('wb') as output:
                output.write(data); output.flush(); os.fsync(output.fileno())
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)

    def _recover(self):
        journal = self._safe(self.state / 'pending.json')
        if not journal.exists():
            return
        saved = json.loads(journal.read_text())
        if saved.get('version') not in {1, 2} or not isinstance(saved.get('before'), list):
            raise NotebookError('Invalid interrupted notebook transaction')
        entries = []
        for entry in saved['before']:
            relative = PurePosixPath(entry['path'])
            allowed = relative.parts[:1] == ('notes',) or relative.parts[:2] in {('.awe-notebook', 'history'), ('.awe-notebook', 'trash'), ('.awe-notebook', 'index.json')}
            if relative.is_absolute() or '..' in relative.parts or not allowed:
                raise NotebookError('Interrupted notebook transaction has an unsafe path')
            path = self._safe(self.project / relative)
            content = entry['content'] if saved['version'] == 1 else entry['content_base64']
            if content is not None and not isinstance(content, str):
                raise NotebookError('Invalid interrupted notebook transaction content')
            try:
                raw = None if content is None else content.encode('utf-8') if saved['version'] == 1 else base64.b64decode(content, validate=True)
            except ValueError as error:
                raise NotebookError('Invalid interrupted notebook transaction content') from error
            entries.append((path, raw))
        for path, content in entries:
            if content is None:
                path.unlink(missing_ok=True)
            else:
                self._atomic(path, content)
        journal.unlink()

    def _load(self):
        self._recover()
        if self.index_file.exists():
            data = json.loads(self._safe(self.index_file).read_text())
            if data.get('version') != 1:
                raise NotebookError('Unsupported notebook index version')
            for note_id, record in data.get('notes', {}).items():
                if not ID.fullmatch(note_id) or record.get('id') != note_id:
                    raise NotebookError('Invalid notebook note identifier')
                title(record['title']); folder(record['folder'])
            for item in data.get('folders', []):
                folder(item)
            for attachment_id, item in data.get('attachments', {}).items():
                if not ID.fullmatch(attachment_id) or item.get('id') != attachment_id or not re.fullmatch(r'\.attachments/[a-f0-9]{32}\.[a-z0-9]{1,12}', item.get('path', '')):
                    raise NotebookError('Invalid notebook attachment index')
            return data
        data = {'version':1, 'notes':{}, 'folders':[], 'attachments':{}, 'legacy_id':None}
        legacy = self._safe(self.project / 'notes.md')
        if legacy.exists():
            content = legacy.read_text(encoding='utf-8')
            if content.strip():
                values = NoteCreate(title='Project notes', content=content)
                record = self._record(values)
                data['legacy_id'] = record['id']
                data['notes'][record['id']] = record
                self._atomic(self._file(record), document(record, content).encode())
        self._atomic(self.index_file, json.dumps(data, indent=2).encode())
        return data

    def _file(self, record):
        if record.get('deleted_at'):
            return self._safe(self.state / 'trash' / (record['id'] + '.md'))
        return self._safe(self.root / note_path(record))

    def _record(self, values):
        stamp = now()
        return {'id':secrets.token_hex(16), 'title':title(values.title), 'folder':folder(values.folder),
                'pinned':values.pinned, 'is_template':values.is_template, 'created_at':stamp,
                'updated_at':stamp, 'deleted_at':None, 'tags':self._tags(values.tags),
                'aliases':self._aliases(values.aliases), 'properties':values.properties}

    def _tags(self, values):
        result = []
        for value in values:
            value = value.strip().lstrip('#')
            if not value or len(value) > 100 or re.search(r'\s|[\[\]#]', value):
                raise NotebookError('Tags cannot contain spaces or brackets')
            if value not in result:
                result.append(value)
        return result

    def _aliases(self, values):
        result = []
        for value in values:
            value = value.strip()
            if not value or len(value) > 160 or any(char in value for char in '[]|#\n'):
                raise NotebookError('Invalid note alias')
            if value not in result:
                result.append(value)
        return result

    def _note(self, record):
        path = self._file(record)
        try:
            raw = path.read_text(encoding='utf-8')
        except FileNotFoundError as error:
            raise NoteNotFound('The note file is missing') from error
        if len(raw.encode()) > MAX_CONTENT:
            raise NotebookError('A note exceeds the 1 MB notebook file limit')
        body, tags, aliases, properties = split_document(raw)
        revision = hashlib.sha256(raw.encode() + json.dumps(record, sort_keys=True).encode()).hexdigest()
        return {**record, 'content':body, 'tags':tags, 'aliases':aliases, 'properties':properties,
                'path':note_path(record), 'revision':revision}

    def _get(self, data, note_id, deleted=False):
        if not ID.fullmatch(note_id) or note_id not in data['notes']:
            raise NoteNotFound('Note not found')
        record = data['notes'][note_id]
        if record.get('deleted_at') and not deleted:
            raise NoteNotFound('This note is in the trash')
        return self._note(record)

    def _all(self, data):
        if len(data['notes']) > MAX_NOTES or sum(self._file(record).stat().st_size for record in data['notes'].values()) > MAX_TOTAL:
            raise NotebookError('This notebook exceeds its configured note or Markdown size limit')
        return [self._note(record) for record in data['notes'].values()]

    def _unique(self, data, name, parent, exclude=None):
        path = (parent + '/' + name).casefold()
        if any(not item.get('deleted_at') and item['id'] != exclude and (item['folder'] + '/' + item['title']).casefold() == path for item in data['notes'].values()):
            raise NoteConflict('A note with this name already exists in that folder')

    def _folders(self, data, parent):
        if parent:
            parts = parent.split('/')
            for length in range(1, len(parts) + 1):
                item = '/'.join(parts[:length])
                if item not in data['folders']:
                    data['folders'].append(item)

    def _commit(self, data, changes, previous=None):
        # Roll back both content and index on a failed filesystem mutation.
        writes = {}
        for note_id, (record, content) in changes.items():
            before = previous.get(note_id) if previous else None
            if before:
                revision_file = self.state / 'history' / note_id / (before['revision'] + '.json')
                writes[revision_file] = json.dumps(before, ensure_ascii=False).encode()
                old_file = self._file(before)
                if old_file != self._file(record):
                    writes[old_file] = None
            raw = document(record, content).encode()
            if len(raw) > MAX_CONTENT:
                raise NotebookError('Note is too large (maximum 1 MB including properties)')
            writes[self._file(record)] = raw
        if len(data['notes']) > MAX_NOTES:
            raise NotebookError('This project has reached its 2,000-note limit')
        total = sum(len(value or b'') for key, value in writes.items() if key.suffix == '.md')
        total += sum(self._file(record).stat().st_size for key, record in data['notes'].items() if key not in changes)
        if total > MAX_TOTAL:
            raise NotebookError('This notebook exceeds the 50 MB Markdown limit')
        writes[self.index_file] = json.dumps(data, ensure_ascii=False, indent=2).encode()
        self._write_files(writes)
        for note_id in changes:
            history = self.state / 'history' / note_id
            if history.exists():
                for path in sorted(history.glob('*.json'), key=lambda path:path.stat().st_mtime, reverse=True)[100:]:
                    try: path.unlink()
                    except OSError: pass

    def _write_files(self, writes):
        """Commit notebook files and their index as one recoverable mutation."""
        originals = {path:path.read_bytes() if self._safe(path).exists() else None for path in writes}
        journal = self.state / 'pending.json'
        self._atomic(journal, json.dumps({'version':2, 'before':[{'path':path.relative_to(self.project).as_posix(), 'content_base64':base64.b64encode(raw).decode() if raw is not None else None} for path, raw in originals.items()]}).encode())
        try:
            for path, raw in writes.items():
                if raw is None:
                    path.unlink(missing_ok=True)
                else:
                    self._atomic(path, raw)
            journal.unlink()
        except BaseException:
            for path, raw in originals.items():
                if raw is None:
                    path.unlink(missing_ok=True)
                else:
                    self._atomic(path, raw)
            journal.unlink(missing_ok=True)
            raise

    def _resolve(self, target, source, notes, markdown=False):
        target = unquote(target).strip().strip('<>')
        name, _, heading = target.partition('#')
        if not name:
            return source, heading
        name = re.sub(r'\.md$', '', name, flags=re.I)
        candidates = [item for item in notes if not item.get('deleted_at')]
        paths = {re.sub(r'\.md$', '', item['path'], flags=re.I).casefold():item for item in candidates}
        if markdown:
            local = posixpath.normpath(posixpath.join(source['folder'], name)).casefold()
            if local in paths:
                return paths[local], heading
        if name.casefold() in paths:
            return paths[name.casefold()], heading
        local = posixpath.join(source['folder'], name).casefold()
        if local in paths:
            return paths[local], heading
        found = [item for item in candidates if name.casefold() in [item['title'].casefold(), *(alias.casefold() for alias in item['aliases'])]]
        return (found[0] if len(found) == 1 else None), heading

    def _matches(self, source):
        return LINK.finditer(prose(source['content']))

    def _links(self, source, notes):
        result = []
        for match in self._matches(source):
            wiki = match.group('wiki')
            raw = match.group('target').split('|', 1)[0] if wiki else match.group('destination').strip('<>')
            if re.match(r'^[a-z][a-z0-9+.-]*:', raw, re.I) or (not wiki and re.search(r'\.(?!md(?:#|$))[a-z0-9]+(?:#.*)?$', raw, re.I)):
                continue
            if raw.startswith('.attachments/') or '/.attachments/' in raw:
                continue
            target, heading = self._resolve(raw, source, notes, not bool(wiki))
            result.append({'target_id':target['id'] if target else None, 'target':raw, 'heading':heading,
                           'label':(match.group('target').split('|', 1)[-1] if wiki else match.group('label')),
                           'embed':bool(match.group().startswith('!'))})
        return result

    def index(self, q=''):
        with self.locked():
            data = self._load()
            notes = self._all(data)
            links = {note['id']:self._links(note, notes) for note in notes if not note['deleted_at']}
            summaries = []
            try:
                terms = shlex.split(q)
            except ValueError:
                terms = [q]
            for note in notes:
                outgoing = links.get(note['id'], [])
                backlinks = [source for source, entries in links.items() if any(link['target_id'] == note['id'] for link in entries)]
                haystack = (note['title'] + ' ' + note['folder'] + ' ' + note['content'] + ' ' + ' '.join(note['tags']) + ' ' + json.dumps(note['properties'])).casefold()
                def matches(term):
                    negative = term.startswith('-')
                    term = term[1:] if negative else term
                    field, separator, value = term.partition(':')
                    if not separator or field not in {'tag', 'path', 'file', 'content'}:
                        match = term.casefold() in haystack
                    else:
                        source = {'tag':' '.join(note['tags']), 'path':note['path'], 'file':note['title'], 'content':note['content']}[field]
                        match = value.lstrip('#').casefold() in source.casefold()
                    return not match if negative else match
                excerpt = re.sub(r'\s+', ' ', prose(note['content'])).strip()[:180]
                summary = {key:value for key, value in note.items() if key != 'content'}
                summaries.append({**summary, 'excerpt':excerpt, 'links':outgoing, 'backlinks':backlinks,
                                  'matches':all(matches(term) for term in terms)})
            return {'notes':summaries, 'folders':sorted(data['folders'], key=str.casefold),
                    'attachments':list(data['attachments'].values()),
                    'templates':[{'id':item['id'], 'title':item['title']} for item in TEMPLATES]}

    def get(self, note_id, deleted=False):
        with self.locked():
            return self._get(self._load(), note_id, deleted)

    def _create(self, data, values, substitutions=None):
        record = self._record(values)
        self._unique(data, record['title'], record['folder'])
        content = values.content
        template_source = None
        if values.template_id:
            builtin = next((item for item in TEMPLATES if item['id'] == values.template_id), None)
            if builtin:
                content = builtin['content']
            else:
                template = self._get(data, values.template_id)
                if not template['is_template']:
                    raise NotebookError('Select a notebook template')
                template_source = template
                content = template['content']
                record['tags'] = list(dict.fromkeys([*template['tags'], *record['tags']]))
                record['properties'] = {**template['properties'], **record['properties']}
            project_name = json.loads((self.project / '.awe-project.json').read_text()).get('name', 'Project')
            variables = {'title':record['title'], 'date':date.today().isoformat(), 'time':datetime.now().strftime('%H:%M'), 'project':project_name, **(substitutions or {})}
            def expand(value):
                if isinstance(value, list):
                    return [expand(item) for item in value]
                if not isinstance(value, str):
                    return value
                for key, replacement in variables.items():
                    value = value.replace('{{' + key + '}}', replacement)
                return value
            content = expand(content)
            record['properties'] = {key:expand(value) for key, value in record['properties'].items()}
        if template_source and template_source['folder'] != record['folder']:
            content = self._rewrite({**template_source, 'content':content}, record, self._all(data), {}, data['attachments'])
        data['notes'][record['id']] = record
        self._folders(data, record['folder'])
        self._commit(data, {record['id']:(record, content)})
        return self._note(record)

    def create(self, values):
        with self.locked():
            return self._create(self._load(), values)

    def _rewrite(self, source, new_source, notes, relocated, attachments):
        content = source['content']
        edits = []
        for match in self._matches(source):
            wiki = match.group('wiki')
            raw = match.group('target').split('|', 1)[0] if wiki else match.group('destination').strip('<>')
            if re.match(r'^[a-z][a-z0-9+.-]*:', raw, re.I):
                continue
            target, heading = self._resolve(raw, source, notes, not bool(wiki))
            if target and (target['id'] in relocated or source['folder'] != new_source['folder']):
                destination = relocated.get(target['id'], target)
                if wiki:
                    reference = re.sub(r'\.md$', '', note_path(destination)) + ('#' + heading if heading else '')
                    parts = match.group('target').split('|', 1)
                    replacement = ('!' if match.group().startswith('!') else '') + '[[' + reference + ('|' + parts[1] if len(parts) == 2 else '') + ']]'
                else:
                    reference = quote(posixpath.relpath(note_path(destination), new_source['folder'] or '.'), safe='/._-') + ('#' + quote(heading) if heading else '')
                    replacement = ('!' if match.group('embed') else '') + '[' + match.group('label') + '](' + reference + ')'
                edits.append((match.start(), match.end(), replacement))
            elif not wiki and source['folder'] != new_source['folder']:
                attachment_path = posixpath.normpath(posixpath.join(source['folder'], unquote(raw)))
                if any(item['path'] == attachment_path for item in attachments.values()):
                    reference = quote(posixpath.relpath(attachment_path, new_source['folder'] or '.'), safe='/._-')
                    edits.append((match.start(), match.end(), ('!' if match.group('embed') else '') + '[' + match.group('label') + '](' + reference + ')'))
        for start, end, replacement in reversed(edits):
            content = content[:start] + replacement + content[end:]
        return content

    def update(self, note_id, values):
        with self.locked():
            data = self._load()
            before = self._get(data, note_id)
            if before['revision'] != values.expected_revision:
                raise NoteConflict('This note changed elsewhere. Reload the saved version or save your edits as a new note')
            record = {**data['notes'][note_id], 'title':title(values.title), 'folder':folder(values.folder),
                      'tags':self._tags(values.tags), 'aliases':self._aliases(values.aliases), 'properties':values.properties,
                      'pinned':values.pinned, 'is_template':values.is_template, 'updated_at':now()}
            self._unique(data, record['title'], record['folder'], note_id)
            all_notes = self._all(data)
            relocated = {note_id:record} if note_path(record) != before['path'] else {}
            changed = {note_id:(record, values.content)}
            previous = {note_id:before}
            for note in all_notes:
                if note['deleted_at']:
                    continue
                source = {**note, 'content':values.content} if note['id'] == note_id else note
                next_record = record if note['id'] == note_id else {**data['notes'][note['id']], 'tags':note['tags'], 'aliases':note['aliases'], 'properties':note['properties']}
                content = self._rewrite(source, next_record, all_notes, relocated, data['attachments']) if relocated else source['content']
                if content != note['content'] or note['id'] == note_id:
                    next_record = {**next_record, 'updated_at':now()}
                    data['notes'][note['id']] = next_record
                    changed[note['id']] = (next_record, content)
                    previous[note['id']] = note
            self._folders(data, record['folder'])
            self._commit(data, changed, previous)
            return self._note(data['notes'][note_id])

    def trash(self, note_id, revision):
        with self.locked():
            data = self._load()
            before = self._get(data, note_id)
            if before['revision'] != revision:
                raise NoteConflict('This note changed. Reload before moving it to trash')
            record = {**data['notes'][note_id], 'deleted_at':now(), 'updated_at':now()}
            data['notes'][note_id] = record
            self._commit(data, {note_id:(record, before['content'])}, {note_id:before})

    def restore(self, note_id, name=None, parent=None):
        with self.locked():
            data = self._load()
            before = self._get(data, note_id, True)
            if not before['deleted_at']:
                return before
            record = {**data['notes'][note_id], 'title':title(name or before['title']), 'folder':folder(parent if parent is not None else before['folder']), 'deleted_at':None, 'updated_at':now()}
            self._unique(data, record['title'], record['folder'], note_id)
            data['notes'][note_id] = record
            self._folders(data, record['folder'])
            self._commit(data, {note_id:(record, before['content'])}, {note_id:before})
            return self._note(record)

    def duplicate(self, note_id, name=None, parent=None, is_template=None):
        with self.locked():
            data = self._load()
            source = self._get(data, note_id)
            values = {key:source[key] for key in NoteCreate.model_fields if key in source}
            base = name or source['title'][:150] + ' copy'
            values['pinned'] = False
            values['folder'] = folder(parent) if parent is not None else source['folder']
            if is_template is not None:
                values['is_template'] = is_template
            if values['folder'] != source['folder']:
                target = {**source, 'folder':values['folder']}
                values['content'] = self._rewrite(source, target, self._all(data), {}, data['attachments'])
            for number in range(1, 1000):
                values['title'] = base[:154] + f' {number}' if number > 1 else base
                try:
                    self._unique(data, values['title'], values['folder'])
                    break
                except NoteConflict:
                    continue
            return self._create(data, NoteCreate(**values))

    def create_folder(self, path):
        with self.locked():
            data = self._load()
            path = folder(path)
            if not path or path.casefold() in {item.casefold() for item in data['folders']}:
                raise NoteConflict('That folder already exists')
            self._folders(data, path)
            self._safe(self.root / path).mkdir(parents=True, exist_ok=True)
            self._commit(data, {})
            return {'path':path}

    def move_folder(self, path, destination):
        with self.locked():
            data = self._load()
            path, destination = folder(path), folder(destination)
            if not path or path not in data['folders']:
                raise NoteNotFound('Folder not found')
            if destination in data['folders'] or destination.startswith(path + '/'):
                raise NoteConflict('Choose a different destination folder')
            notes = self._all(data)
            relocated = {note['id']:{**data['notes'][note['id']], 'folder':destination + note['folder'][len(path):], 'updated_at':now()} for note in notes if not note['deleted_at'] and (note['folder'] == path or note['folder'].startswith(path + '/'))}
            data['folders'] = [destination + item[len(path):] if item == path or item.startswith(path + '/') else item for item in data['folders']]
            self._folders(data, destination)
            changes, previous = {}, {}
            for note in notes:
                if note['deleted_at']:
                    continue
                record = {**relocated.get(note['id'], data['notes'][note['id']]), 'tags':note['tags'], 'aliases':note['aliases'], 'properties':note['properties']}
                content = self._rewrite(note, record, notes, relocated, data['attachments'])
                if note['id'] in relocated or content != note['content']:
                    record = {**record, 'updated_at':now()}
                    data['notes'][note['id']] = record
                    changes[note['id']] = (record, content)
                    previous[note['id']] = note
            self._safe(self.root / destination).mkdir(parents=True, exist_ok=True)
            self._commit(data, changes, previous)
            self._remove_empty(self.root / path)
            return {'path':destination}

    def _remove_empty(self, path):
        if self._safe(path).exists():
            for parent in sorted(path.rglob('*'), key=lambda item:len(item.parts), reverse=True):
                if parent.is_dir():
                    try: parent.rmdir()
                    except OSError: pass
            try: path.rmdir()
            except OSError: pass

    def delete_folder(self, path, include_notes=False):
        with self.locked():
            data = self._load()
            path = folder(path)
            if not path or path not in data['folders']:
                raise NoteNotFound('Folder not found')
            members = [self._note(item) for item in data['notes'].values() if not item['deleted_at'] and (item['folder'] == path or item['folder'].startswith(path + '/'))]
            if members and not include_notes:
                raise NoteConflict('This folder contains notes; confirm moving them to trash')
            changes, previous = {}, {}
            for note in members:
                record = {**data['notes'][note['id']], 'deleted_at':now(), 'updated_at':now()}
                data['notes'][note['id']] = record
                changes[note['id']] = (record, note['content'])
                previous[note['id']] = note
            data['folders'] = [item for item in data['folders'] if item != path and not item.startswith(path + '/')]
            self._commit(data, changes, previous)
            self._remove_empty(self.root / path)

    def versions(self, note_id):
        with self.locked():
            self._get(self._load(), note_id, True)
            parent = self._safe(self.state / 'history' / note_id)
            rows = []
            for path in parent.glob('*.json'):
                item = json.loads(self._safe(path).read_text())
                rows.append({key:item[key] for key in ('revision', 'title', 'folder', 'updated_at')})
            return sorted(rows, key=lambda item:item['updated_at'], reverse=True)

    def version(self, note_id, revision):
        with self.locked():
            self._get(self._load(), note_id, True)
            if not REVISION.fullmatch(revision):
                raise NoteNotFound('Version not found')
            path = self._safe(self.state / 'history' / note_id / (revision + '.json'))
            if not path.is_file():
                raise NoteNotFound('Version not found')
            return json.loads(path.read_text())

    def restore_version(self, note_id, revision, expected):
        version = self.version(note_id, revision)
        current = self.get(note_id)
        from .notebook_schemas import NoteUpdate
        return self.update(note_id, NoteUpdate(**{key:current[key] for key in NoteCreate.model_fields if key in current and key not in {'content','tags','aliases','properties'}}, content=version['content'], tags=version['tags'], aliases=version['aliases'], properties=version['properties'], expected_revision=expected))

    def daily(self, day):
        date.fromisoformat(day)
        with self.locked():
            data = self._load()
            for record in data['notes'].values():
                if record['title'] == day and record['folder'] == 'Daily' and not record['deleted_at']:
                    return self._note(record)
            return self._create(data, NoteCreate(title=day, folder='Daily', template_id='builtin:daily', tags=['daily']), {'date':day})

    def legacy(self, content=None):
        with self.locked():
            data = self._load()
            note_id = data['legacy_id']
            if note_id and not data['notes'][note_id]['deleted_at']:
                current = self._get(data, note_id)
                if content is None:
                    return current['content']
                from .notebook_schemas import NoteUpdate
                values = {key:current[key] for key in NoteCreate.model_fields if key in current}
                values['content'] = content
                # Update outside this process/file lock to avoid lock re-entry.
            elif content is not None:
                note = self._create(data, NoteCreate(title='Project notes', content=content))
                data['legacy_id'] = note['id']
                self._commit(data, {})
                return content
            else:
                return ''
        self.update(note_id, NoteUpdate(**values, expected_revision=current['revision']))
        return content

    def report_text(self):
        with self.locked():
            notes = [self._note(record) for record in self._load()['notes'].values() if not record['deleted_at'] and not record['is_template']]
            return '\n\n'.join('## ' + note['path'][:-3] + '\n\n' + note['content'] for note in sorted(notes, key=lambda item:item['path'].casefold()))

    def import_markdown(self, name, raw, parent=''):
        is_json = name.lower().endswith('.json')
        if len(raw) > (MAX_UPLOAD if is_json else MAX_CONTENT):
            raise NotebookError('JSON imports are limited to 20 MiB; Markdown imports to 1 MB per note')
        try:
            source = raw.decode('utf-8-sig')
        except UnicodeError as error:
            raise NotebookError('Import UTF-8 Markdown or JSON files') from error
        attachment_content = None
        if is_json:
            formatted = pretty_json(source)
            fence = '`' * max([3, *(len(match[0]) + 1 for match in re.finditer(r'`+', formatted))])
            content = fence + 'json\n' + formatted + '\n' + fence
            tags, aliases, properties = [], [], {}
            if len(content) > 500_000 or len(content.encode('utf-8')) > 900_000:
                attachment_content = formatted.encode('utf-8')
        else:
            content, tags, aliases, properties = split_document(source)
        original_name = name
        name = re.sub(r'\.(md|markdown|txt|json)$', '', name, flags=re.I)
        with self.locked():
            data = self._load()
            base = title(name)
            for number in range(1, 1000):
                candidate = base if number == 1 else base[:140] + f' (imported {number})'
                try:
                    self._unique(data, candidate, folder(parent)); break
                except NoteConflict: continue
            attachment = None
            if attachment_content is not None:
                attachment = self._upload(data, original_name, attachment_content, commit=False)
                relative = posixpath.relpath(attachment['path'], parent or '.')
                label = re.sub(r'([\[\]\\])', r'\\\1', attachment['name'])
                content = f'[{label}]({quote(relative)})\n'
            try:
                return self._create(data, NoteCreate(title=candidate, folder=parent, content=content, tags=tags, aliases=aliases, properties=properties))
            except BaseException:
                if attachment:
                    self._safe(self.root / attachment['path']).unlink(missing_ok=True)
                raise

    def upload(self, name, raw):
        with self.locked():
            return self._upload(self._load(), name, raw)

    def _upload(self, data, name, raw, commit=True):
        if not raw or len(raw) > MAX_UPLOAD:
            raise NotebookError('Attachments must be nonempty and no larger than 20 MB')
        name = Path(name.replace('\\', '/')).name[:180]
        suffix = Path(name).suffix.lower()
        if not re.fullmatch(r'\.[a-z0-9]{1,12}', suffix):
            suffix = '.bin'
        if len(data['attachments']) >= 500:
            raise NotebookError('This notebook has reached its 500-attachment limit')
        attachment_id = secrets.token_hex(16)
        relative = '.attachments/' + attachment_id + suffix
        media = mimetypes.guess_type(name)[0] or 'application/octet-stream'
        if media not in {'image/png','image/jpeg','image/gif','image/webp','application/pdf','text/plain'}:
            media = 'application/octet-stream'
        item = {'id':attachment_id, 'name':name, 'path':relative, 'media_type':media, 'size':len(raw), 'created_at':now()}
        path = self._safe(self.root / relative)
        self._atomic(path, raw)
        data['attachments'][attachment_id] = item
        if commit:
            try: self._commit(data, {})
            except BaseException:
                path.unlink(missing_ok=True); raise
        return item

    def attachment(self, attachment_id):
        with self.locked():
            if not ID.fullmatch(attachment_id):
                raise NoteNotFound('Attachment not found')
            item = self._load()['attachments'].get(attachment_id)
            if not item:
                raise NoteNotFound('Attachment not found')
            return self._safe(self.root / item['path']), item

    def _attachment_info(self, data, attachment_id):
        if not ID.fullmatch(attachment_id) or attachment_id not in data['attachments']:
            raise NoteNotFound('Attachment not found')
        item = data['attachments'][attachment_id]
        with self._safe(self.root / item['path']).open('rb') as source:
            revision = hashlib.file_digest(source, 'sha256').hexdigest()
        references = []
        for note in self._all(data):
            for match in self._matches(note):
                raw = match.group('target').split('|', 1)[0] if match.group('wiki') else match.group('destination').strip('<>')
                target = unquote(raw).split('#', 1)[0].split('?', 1)[0]
                local = posixpath.normpath(posixpath.join(note['folder'], target))
                if target == item['path'] or local == item['path']:
                    references.append({key:note[key] for key in ('id','title','path','deleted_at')})
                    break
        return {'attachment':deepcopy(item), 'revision':revision, 'references':references}

    def attachment_info(self, attachment_id):
        with self.locked():
            return self._attachment_info(self._load(), attachment_id)

    def delete_attachment(self, attachment_id, revision, force=False):
        with self.locked():
            data = self._load()
            info = self._attachment_info(data, attachment_id)
            if info['revision'] != revision:
                raise NoteConflict('This attachment changed. Reload its details before deleting it.')
            if info['references'] and not force:
                raise NoteConflict('Notes reference this attachment. Remove their links or explicitly delete with force=true.')
            path = self._safe(self.root / info['attachment']['path'])
            del data['attachments'][attachment_id]
            self._write_files({path:None, self.index_file:json.dumps(data, ensure_ascii=False, indent=2).encode()})

    def _json_attachment(self, data, attachment_id):
        if not ID.fullmatch(attachment_id):
            raise NoteNotFound('Attachment not found')
        item = data['attachments'].get(attachment_id)
        if not item:
            raise NoteNotFound('Attachment not found')
        if not item['name'].lower().endswith('.json'):
            raise NotebookError('Only JSON attachments can be edited in the JSON viewer')
        path = self._safe(self.root / item['path'])
        raw = path.read_bytes()
        if len(raw) > MAX_UPLOAD:
            raise NotebookError('JSON attachments are limited to 20 MiB')
        try:
            content = raw.decode('utf-8-sig')
        except UnicodeError as error:
            raise NotebookError('The JSON attachment must use UTF-8 encoding') from error
        return path, raw, {'attachment':deepcopy(item), 'content':content, 'revision':hashlib.sha256(raw).hexdigest()}

    def json_attachment(self, attachment_id):
        with self.locked():
            return self._json_attachment(self._load(), attachment_id)[2]

    def update_json_attachment(self, attachment_id, content, expected_revision):
        raw = content.encode('utf-8')
        if len(raw) > MAX_UPLOAD:
            raise NotebookError('JSON attachments are limited to 20 MiB')
        validate_json(content)
        with self.locked():
            data = self._load()
            path, before, current = self._json_attachment(data, attachment_id)
            if current['revision'] != expected_revision:
                raise NoteConflict('This JSON document changed elsewhere. Download your draft or reload the saved version before editing again.')
            if before == raw:
                return current
            item = data['attachments'][attachment_id]
            item['size'] = len(raw)
            item['updated_at'] = now()
            self._write_files({path:raw, self.index_file:json.dumps(data, ensure_ascii=False, indent=2).encode()})
            return {'attachment':deepcopy(item), 'content':content, 'revision':hashlib.sha256(raw).hexdigest()}

    def export(self, note_id=None):
        with self.locked():
            data = self._load()
            directory = self._safe(self.state / 'transfers' / secrets.token_hex(16))
            directory.mkdir(parents=True)
            if note_id:
                note = self._get(data, note_id)
                path = directory / (note['title'] + '.md')
                self._atomic(path, document(note, note['content']).encode())
                return path, note['title'] + '.md'
            path = directory / 'notebook.zip'
            with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as archive:
                for parent in data['folders']:
                    archive.writestr(parent + '/', b'')
                for record in data['notes'].values():
                    if not record['deleted_at']:
                        archive.write(self._file(record), note_path(record))
                for item in data['attachments'].values():
                    archive.write(self._safe(self.root / item['path']), item['path'])
            return path, 'notebook.zip'
