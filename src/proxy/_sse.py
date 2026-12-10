"""Incremental SSE framing, bounded capture, and per-stream event decisions."""
from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timedelta, timezone
import logging
import queue
import re
import threading
from urllib.parse import urlsplit

from bson import ObjectId

log = logging.getLogger(__name__)
MAX_BLOCK = 1024 * 1024
MAX_CAPTURE = 65536


def now():
    return datetime.now(timezone.utc).isoformat()


class SSEParser:
    """Accept arbitrary byte chunks; never confuse network chunks with events."""
    def __init__(self, last_event_id="", max_block=MAX_BLOCK):
        self.last_event_id, self.retry = last_event_id, None
        self.max_block = max_block
        self.raw, self.line = bytearray(), bytearray()
        self.data, self.comments = [], []
        self.event, self.first, self.skip_lf, self.fields = "", True, False, 0
        self.discard, self.discard_line = False, False

    def feed(self, chunk: bytes):
        frames = []
        for byte in chunk:
            self.raw.append(byte)
            if self.skip_lf:
                self.skip_lf = False
                if byte == 10:
                    continue
            if byte not in (10, 13):
                if not self.discard:
                    self.line.append(byte)
                else:
                    self.discard_line = True
            else:
                self.skip_lf = byte == 13
                if self.discard:
                    if not self.discard_line:
                        frames.append(self._fragment())
                        self.discard = False
                    self.discard_line = False
                elif not self.line:
                    self.first = False
                    frames.append(self._complete())
                else:
                    self._field(bytes(self.line).decode('utf-8-sig' if self.first else 'utf-8', errors='replace'))
                    self.first = False
                    self.line.clear()
            if len(self.raw) >= self.max_block:
                frames.append(self._fragment())
                self.discard, self.discard_line = True, bool(self.line) or self.discard_line
                self.line.clear(); self.data.clear(); self.comments.clear(); self.event = ''
        return frames

    def _field(self, line):
        self.fields += 1
        if line.startswith(':'):
            self.comments.append(line[1:].removeprefix(' ')); return
        name, separator, value = line.partition(':')
        value = value.removeprefix(' ') if separator else ''
        if name == 'data': self.data.append(value)
        elif name == 'event': self.event = value
        elif name == 'id' and '\0' not in value: self.last_event_id = value
        elif name == 'retry' and value and value.isascii() and value.isdigit():
            # Bound integers before conversion; servers can send arbitrary text.
            significant = value.lstrip('0') or '0'
            self.retry = 3600000 if len(significant)>7 else min(int(significant), 3600000)

    def _complete(self):
        kind = 'event' if self.data else 'comment' if self.comments else 'control' if self.fields else 'padding'
        frame = {'kind': kind, 'event': self.event or 'message', 'data': '\n'.join(self.data),
                 'last_event_id': self.last_event_id, 'retry': self.retry, 'comments': self.comments,
                 'raw': bytes(self.raw), 'truncated': False}
        self.raw.clear(); self.data = []; self.comments = []; self.event = ''; self.fields = 0
        return frame

    def _fragment(self):
        frame = {'kind': 'fragment', 'event': '', 'data': '', 'last_event_id': self.last_event_id,
                 'retry': self.retry, 'comments': [], 'raw': bytes(self.raw), 'truncated': True}
        self.raw.clear()
        return frame

    def finish(self):
        # EOF without a terminating blank line is not a dispatched SSE event.
        if not self.raw: return None
        frame = self._fragment()
        frame['kind'] = 'padding' if not frame['raw'].strip(b'\r\n') else 'partial'
        frame['truncated'] = False
        return frame


def encode_event(data: str, event='message', event_id=None, retry=None):
    if any(c in event for c in '\r\n\0') or event_id is not None and any(c in event_id for c in '\r\n\0'):
        raise ValueError('Event type and ID must be single lines without NUL')
    lines = [f'event: {event}'] if event and event != 'message' else []
    if event_id is not None: lines.append(f'id: {event_id}')
    if retry is not None: lines.append(f'retry: {retry}')
    lines += [f'data: {line}' for line in data.replace('\r\n', '\n').replace('\r', '\n').split('\n')]
    return ('\n'.join(lines) + '\n\n').encode()


class SSEStore:
    """Shared Mongo collections; event-loop writes never perform database I/O."""
    def __init__(self, database=None):
        self.database = database
        self.enabled, self.patterns = True, [re.compile('.')]
        self.streams = {}
        self.queue = queue.Queue(maxsize=256)
        self.writer = threading.Thread(target=self._write, daemon=True, name='sse-store-writer')
        self.writer.start()

    def configure(self, enabled, patterns):
        self.enabled, self.patterns = enabled, [re.compile(pattern) for pattern in patterns]

    def _enqueue(self, kind, identifier, data):
        try: self.queue.put_nowait((kind, identifier, data)); return True
        except queue.Full:
            log.warning('SSE capture queue full; a capture record was dropped')
            return False

    def create(self, url, method, headers, project_id=None, source='proxy', identifier=None, **metadata):
        parsed = urlsplit(url)
        if not self.enabled or not any(pattern.search(parsed.hostname or '') for pattern in self.patterns): return ''
        identifier = identifier or str(ObjectId())
        self.streams[identifier] = {'sequence': 0, 'host': parsed.hostname or '', 'dropped': 0}
        row = {'_id': ObjectId(identifier), 'project_id': project_id, 'url': url, 'host': parsed.hostname or '',
               'path': parsed.path or '/', 'method': method, 'request_headers': list(headers), 'source': source,
               'opened_at': now(), 'closed_at': None, 'status': 'connecting', 'event_count': 0,
               'last_event_id': '', 'intercept_enabled': False, 'error': '',
               'expires_at': datetime.now(timezone.utc) + timedelta(days=7), **metadata}
        if not self._enqueue('create', identifier, row): self.streams.pop(identifier, None); return ''
        return identifier

    def update(self, identifier, **fields):
        if identifier: self._enqueue('update', identifier, fields)

    def append(self, identifier, frame, decision='forward', delivered=None):
        if frame['kind'] == 'padding': return
        state = self.streams.get(identifier)
        if not state or not self.enabled or not any(p.search(state['host']) for p in self.patterns): return
        state['sequence'] += 1
        if state['sequence'] > 10000:
            state['dropped'] += 1
            return
        raw = frame['raw']
        data = frame['data'].encode('utf-8')
        row = {k: v for k, v in frame.items() if k not in {'raw', 'data'}}
        row['comments'] = [value[:4096] for value in row.get('comments', [])[:16]]
        row['last_event_id'] = row.get('last_event_id', '')[:4096]
        row.update(_id=ObjectId(), connection_id=identifier, sequence=state['sequence'], timestamp=now(),
                   data=data[:MAX_CAPTURE].decode('utf-8', errors='replace'), raw_b64=base64.b64encode(raw[:MAX_CAPTURE]).decode(),
                   byte_length=len(raw), decision=decision, expires_at=datetime.now(timezone.utc) + timedelta(days=7),
                   truncated=frame.get('truncated', False) or len(raw)>MAX_CAPTURE or len(data)>MAX_CAPTURE or delivered is not None and len(delivered)>MAX_CAPTURE)
        if delivered is not None: row['delivered_b64'] = base64.b64encode(delivered[:MAX_CAPTURE]).decode()
        if not self._enqueue('event', identifier, row): state['dropped'] += 1

    def close(self, identifier, status='closed', error=''):
        state = self.streams.pop(identifier, {})
        self.update(identifier, status=status, error=error[:300], closed_at=now(), intercept_enabled=False,
                    dropped_events=state.get('dropped', 0))

    def flush(self, timeout=10):
        barrier = threading.Event()
        self.queue.put(barrier, timeout=timeout)
        if not barrier.wait(timeout): raise TimeoutError('Timed out flushing SSE captures')

    def shutdown(self):
        self.queue.put(None, timeout=5)
        self.writer.join(timeout=5)

    def _write(self):
        db = None
        while True:
            item = self.queue.get()
            if item is None: return
            if isinstance(item, threading.Event): item.set(); continue
            try:
                if db is None:
                    if self.database: db = self.database()
                    else:
                        from database.mongo import get_proxy_traffic_db
                        db = get_proxy_traffic_db()
                    db.sse_connections.create_index([('project_id', 1), ('opened_at', -1)])
                    db.sse_events.create_index([('connection_id', 1), ('sequence', 1)], unique=True)
                    for collection in (db.sse_connections, db.sse_events): collection.create_index('expires_at', expireAfterSeconds=0)
                kind, identifier, data = item
                if kind == 'create': db.sse_connections.insert_one(data)
                elif kind == 'update': db.sse_connections.update_one({'_id': ObjectId(identifier)}, {'$set': data})
                else:
                    db.sse_events.insert_one(data)
                    db.sse_connections.update_one({'_id': ObjectId(identifier)}, {'$inc': {'event_count': 1}, '$set': {'last_event_id': data['last_event_id']}})
            except Exception:
                log.exception('Could not write SSE capture metadata')


class SSEGate:
    """One bounded pending decision per stream, scoped to its owning project."""
    def __init__(self, store, timeout=300):
        self.store, self.timeout, self.active, self.pending = store, timeout, {}, {}

    def register(self, identifier, project_id):
        self.active[identifier] = {'project_id': project_id, 'enabled': False, 'task': asyncio.current_task()}

    def unregister(self, identifier):
        self.active.pop(identifier, None)
        self.release(identifier)

    def release(self, identifier):
        pending = self.pending.get(identifier)
        if pending and not pending['future'].done(): pending['future'].set_result({'decision': 'forward'})

    async def handle(self, identifier, frame, sent_prefix=0):
        active = self.active.get(identifier)
        if not active or not active['enabled'] or frame['kind'] != 'event' or len(self.pending) >= 128:
            self.store.append(identifier, frame)
            return frame['raw'][sent_prefix:]
        future = asyncio.get_running_loop().create_future()
        decision_id = str(ObjectId())
        self.pending[identifier] = {'future': future, 'id': decision_id, 'frame': frame, 'timestamp': now()}
        try:
            try: decision = await asyncio.wait_for(future, self.timeout)
            except asyncio.TimeoutError: decision = {'decision': 'forward', 'timed_out': True}
            action = decision['decision']
            if action == 'drop':
                delivered = b''
            elif 'data' in decision:
                delivered = encode_event(decision['data'], decision.get('event', frame['event']),
                                         decision.get('event_id', frame['last_event_id']), decision.get('retry', frame.get('retry')))
            else:
                delivered = frame['raw'][sent_prefix:]
            recorded = frame['raw'][:sent_prefix] + delivered
            self.store.append(identifier, frame, 'timeout' if decision.get('timed_out') else 'edited' if 'data' in decision else action,
                              recorded if recorded != frame['raw'] else None)
            return delivered
        except asyncio.CancelledError:
            self.store.append(identifier, frame, 'cancelled', b'')
            raise
        finally:
            self.pending.pop(identifier, None)

    def command(self, identifier, project_id, action, **payload):
        stream = self.active.get(identifier)
        if not stream or stream['project_id'] != project_id: raise ValueError('Active SSE stream not found in this project')
        if action == 'status':
            pending = self.pending.get(identifier)
            return {'active': True, 'intercept_enabled': stream['enabled'], 'pending': None if not pending else {
                'id': pending['id'], 'timestamp': pending['timestamp'], **{k: v for k, v in pending['frame'].items() if k != 'raw'}}}
        if action == 'intercept':
            stream['enabled'] = bool(payload['enabled'])
            self.store.update(identifier, intercept_enabled=stream['enabled'])
            if not stream['enabled']: self.release(identifier)
        elif action == 'resolve':
            pending = self.pending.get(identifier)
            if not pending or pending['id'] != payload.pop('decision_id') or pending['future'].done(): raise ValueError('SSE event decision expired')
            if payload.get('decision') not in {'forward', 'drop'}: raise ValueError('Invalid event decision')
            if 'data' in payload: encode_event(payload['data'], payload.get('event', 'message'), payload.get('event_id'), payload.get('retry'))
            pending['future'].set_result(payload)
        elif action == 'stop':
            stream['stopped'] = True
            stream['task'].cancel()
        else: raise ValueError('Unknown SSE stream action')
        return {'ok': True}


async def observe_stream(events, store, gate, *, url, method, headers, project_id, source='proxy', body=b''):
    """Capture decoded SSE blocks while forwarding original chunks immediately."""
    from proxy._models import ProxyResponse
    resume = next((value for name,value in headers if name.lower()=='last-event-id'), '')
    identifier, parser, effective, error, sent_prefix, prefix_safe = '', SSEParser(resume), SSEParser(resume), '', 0, False
    def delivered_bytes(chunk):
        records = effective.feed(chunk)
        completed = [row for row in records if row['kind'] not in {'fragment','partial','padding'}]
        if completed:
            store.update(identifier, last_event_id=completed[-1]['last_event_id'][:4096])
    try:
        async for item in events:
            if isinstance(item, ProxyResponse):
                content_type = next((v for k, v in item.headers if k.lower() == 'content-type'), '').split(';')[0].strip().lower()
                if content_type == 'text/event-stream' and item.status_code == 200:
                    identifier = store.create(url, method, headers, project_id, source,
                                              request_body_b64=base64.b64encode(body[:MAX_BLOCK]).decode(), request_body_truncated=len(body)>MAX_BLOCK,
                                              last_event_id=resume[:4096],
                                              status='connected', response_status=item.status_code, response_headers=item.headers, http_version=item.http_version)
                    if identifier: gate.register(identifier, project_id)
                yield item
            elif identifier:
                previous = bytes(parser.raw)
                frames = parser.feed(item)
                if gate.active.get(identifier, {}).get('enabled'):
                    for frame in frames:
                        if sent_prefix and not prefix_safe:
                            # A mode change cannot retract the prefix already sent
                            # in ordinary streaming mode. Finish that block intact.
                            delivered = frame['raw'][sent_prefix:]
                            sent_prefix = 0
                            store.append(identifier, frame)
                        else:
                            delivered = await gate.handle(identifier, frame, sent_prefix)
                            sent_prefix = 0
                        if delivered:
                            delivered_bytes(delivered)
                            yield delivered
                        elif frame['kind']=='event':
                            # Dropping a new origin ID must not change the client's
                            # previously delivered resume ID in connection metadata.
                            store.update(identifier, last_event_id=effective.last_event_id[:4096])
                    if not gate.active.get(identifier, {}).get('enabled') and parser.raw:
                        sent_prefix = len(parser.raw)
                        prefix_safe = not parser.line and not parser.data and parser.fields == len(parser.comments)
                        delivered_bytes(bytes(parser.raw))
                        yield bytes(parser.raw)
                    elif parser.raw and not parser.line and not parser.data and parser.fields == len(parser.comments):
                        # A comment heartbeat does not need an empty line. Send
                        # it now without giving the following data event a bypass.
                        heartbeat = bytes(parser.raw)[sent_prefix:]
                        sent_prefix, prefix_safe = len(parser.raw), True
                        if heartbeat:
                            delivered_bytes(heartbeat)
                            yield heartbeat
                else:
                    for frame in frames: store.append(identifier, frame)
                    missing = previous[sent_prefix:]
                    sent_prefix = len(parser.raw)
                    prefix_safe = not parser.line and not parser.data and parser.fields == len(parser.comments)
                    delivered_bytes(missing + item)
                    yield missing + item
        if identifier and (partial := parser.finish()):
            store.append(identifier, partial)
            if remainder := partial['raw'][sent_prefix:]: yield remainder
    except asyncio.CancelledError:
        error = 'Stream stopped'; raise
    except Exception:
        error = 'Stream interrupted'; raise
    finally:
        if identifier:
            stopped = gate.active.get(identifier, {}).get('stopped', False)
            gate.unregister(identifier)
            store.close(identifier, 'stopped' if stopped else 'interrupted' if error else 'closed', error)
        if hasattr(events, 'aclose'): await events.aclose()
