import asyncio
from copy import deepcopy

import pytest

from proxy._models import ProxyResponse
from proxy._sse import SSEParser, SSEGate, encode_event, observe_stream


class MemorySSEStore:
    def __init__(self):
        self.rows, self.events, self.streams = {}, [], {}
    def create(self, url, method, headers, project_id=None, source='proxy', identifier=None, **metadata):
        from bson import ObjectId
        identifier = identifier or str(ObjectId())
        self.rows[identifier] = {'id': identifier, 'url': url, 'project_id': project_id, 'source': source, **metadata}
        self.streams[identifier] = {}
        return identifier
    def update(self, identifier, **fields): self.rows[identifier].update(fields)
    def append(self, identifier, frame, decision='forward', delivered=None):
        if frame['kind'] != 'padding': self.events.append({'connection_id': identifier, **deepcopy(frame), 'decision': decision, 'delivered': delivered})
    def close(self, identifier, status='closed', error=''):
        self.update(identifier, status=status, error=error); self.streams.pop(identifier, None)
    def flush(self, *args): pass
    def shutdown(self): pass
    def configure(self, *args): pass


@pytest.mark.parametrize('separator', ['\n', '\r', '\r\n'])
def test_parser_handles_every_byte_boundary_unicode_ids_comments_and_retry(separator):
    raw = ('\ufeff: heartbeat'+separator+'id: resume'+separator+'retry: 1200'+separator+
           'event: update'+separator+'data: 研究者'+separator+'data: second'+separator+separator).encode()
    for cut in range(len(raw)+1):
        parser = SSEParser()
        frames = parser.feed(raw[:cut]) + parser.feed(raw[cut:])
        events = [row for row in frames if row['kind'] == 'event']
        assert len(events) == 1
        assert events[0]['data'] == '研究者\nsecond'
        assert events[0]['last_event_id'] == 'resume'
        assert events[0]['retry'] == 1200
        assert events[0]['comments'] == ['heartbeat']
        assert events[0]['event'] == 'update'


def test_parser_control_fields_empty_data_invalid_ids_retry_and_incomplete_eof():
    parser = SSEParser('original')
    frames = parser.feed(b'id: new\nretry: 250\n\nid: bad\x00id\nretry: -5\nevent:\ndata:\n\ndata: unfinished')
    assert frames[0]['kind'] == 'control'
    assert frames[1]['kind'] == 'event' and frames[1]['data'] == ''
    assert parser.last_event_id == 'new' and parser.retry == 250
    assert parser.finish()['kind'] == 'partial'


def test_bom_is_only_ignored_at_stream_start_and_retry_accepts_leading_zeroes():
    parser=SSEParser()
    frames=parser.feed(b'\n\xef\xbb\xbfdata: not-a-data-field\n\nretry: 000000000000000500\n\n')
    assert not any(frame['kind']=='event' for frame in frames)
    assert parser.retry==500


def test_parser_limits_an_unterminated_event_and_recovers_at_the_next_block():
    parser = SSEParser(max_block=64)
    frames = parser.feed(b'data: '+b'x'*1000+b'\n\ndata: next\n\n')
    assert max(len(row['raw']) for row in frames) <= 64
    assert len(parser.raw) < 64 and len(parser.line) < 64
    assert any(row['kind']=='event' and row['data']=='next' for row in frames)
    assert any(row['truncated'] for row in frames)


async def wait_pending(gate, identifier):
    async with asyncio.timeout(2):
        while identifier not in gate.pending: await asyncio.sleep(.001)
    return gate.pending[identifier]['id']


@pytest.mark.asyncio
async def test_event_gate_scopes_decisions_edits_drops_and_releases_on_disable():
    store = MemorySSEStore(); identifier = store.create('https://example.test/events','GET',[], 'project')
    gate = SSEGate(store); gate.register(identifier, 'project')
    gate.command(identifier,'project','intercept',enabled=True)
    frame = SSEParser().feed(b'id: 42\nretry: 500\nevent: update\ndata: original\n\n')[0]
    work = asyncio.create_task(gate.handle(identifier,frame))
    decision_id = await wait_pending(gate,identifier)
    with pytest.raises(ValueError): gate.command(identifier,'another-project','resolve',decision_id=decision_id,decision='drop')
    gate.command(identifier,'project','resolve',decision_id=decision_id,decision='forward',data='edited\nsecond',event='changed',event_id='43')
    delivered = await work
    parsed = SSEParser().feed(delivered)[0]
    assert (parsed['data'],parsed['event'],parsed['last_event_id'],parsed['retry']) == ('edited\nsecond','changed','43',500)
    assert store.events[-1]['decision']=='edited' and store.events[-1]['raw']==frame['raw']
    with pytest.raises(ValueError): gate.command(identifier,'project','resolve',decision_id=decision_id,decision='drop')
    work = asyncio.create_task(gate.handle(identifier,frame))
    decision_id = await wait_pending(gate,identifier)
    gate.command(identifier,'project','resolve',decision_id=decision_id,decision='drop')
    assert await work == b'' and store.events[-1]['decision']=='drop'
    work = asyncio.create_task(gate.handle(identifier,frame))
    await wait_pending(gate,identifier)
    gate.command(identifier,'project','intercept',enabled=False)
    assert await work == frame['raw']


@pytest.mark.asyncio
async def test_event_gate_timeout_forwards_and_does_not_leak_waiters():
    store=MemorySSEStore(); identifier=store.create('http://example.test','GET',[],'project')
    gate=SSEGate(store,timeout=.01); gate.register(identifier,'project')
    gate.command(identifier,'project','intercept',enabled=True)
    frame=SSEParser().feed(b'data: first\n\n')[0]
    assert await gate.handle(identifier,frame)==frame['raw']
    assert store.events[-1]['decision']=='timeout' and not gate.pending


@pytest.mark.asyncio
async def test_observer_delivers_chunks_without_waiting_and_handles_mid_event_mode_changes():
    for switch in ('enable','disable'):
        store=MemorySSEStore(); gate=SSEGate(store)
        queue=asyncio.Queue()
        async def source():
            yield ProxyResponse(200,'OK','HTTP/2',[('content-type','text/event-stream')],b'')
            while (chunk:=await queue.get()) is not None: yield chunk
        observed=observe_stream(source(),store,gate,url='https://example.test/events',method='GET',headers=[],project_id='project')
        await anext(observed)
        identifier=next(iter(gate.active))
        chunks=[]
        if switch=='disable': gate.command(identifier,'project','intercept',enabled=True)
        await queue.put(b'data: par')
        if switch=='enable':
            chunks.append(await asyncio.wait_for(anext(observed),.2))
            gate.command(identifier,'project','intercept',enabled=True)
        else:
            first=asyncio.create_task(anext(observed))
            await asyncio.sleep(.01)
            assert not first.done()
            gate.command(identifier,'project','intercept',enabled=False)
        await queue.put(b'tial\n\n')
        chunks.append(await asyncio.wait_for(anext(observed) if switch=='enable' else first,.2))
        await queue.put(None)
        chunks.extend([chunk async for chunk in observed])
        assert b''.join(chunks)==b'data: partial\n\n'
        assert store.events[0]['data']=='partial' and not gate.active


def test_encoded_edits_cannot_inject_id_or_event_lines():
    for kwargs in ({'event':'update\ndata: injected'},{'event_id':'42\nretry: 0'}):
        with pytest.raises(ValueError): encode_event('body',**kwargs)


@pytest.mark.asyncio
async def test_interception_forwards_comment_heartbeats_without_bypassing_the_next_event():
    store=MemorySSEStore();gate=SSEGate(store);queue=asyncio.Queue()
    async def source():
        yield ProxyResponse(200,'OK','HTTP/1.1',[('content-type','text/event-stream')],b'')
        while (chunk:=await queue.get()) is not None:yield chunk
    observed=observe_stream(source(),store,gate,url='https://example.test/events',method='GET',headers=[],project_id='project')
    await anext(observed);identifier=next(iter(gate.active))
    gate.command(identifier,'project','intercept',enabled=True)
    await queue.put(b': heartbeat\n')
    assert await asyncio.wait_for(anext(observed),.2)==b': heartbeat\n'
    await queue.put(b'data: must pause\n\n')
    next_chunk=asyncio.create_task(anext(observed))
    decision_id=await wait_pending(gate,identifier)
    assert not next_chunk.done()
    gate.command(identifier,'project','resolve',decision_id=decision_id,decision='drop')
    await queue.put(None)
    with pytest.raises(StopAsyncIteration):await next_chunk
    assert store.events[-1]['decision']=='drop'
    assert store.events[-1]['delivered']==b': heartbeat\n'
