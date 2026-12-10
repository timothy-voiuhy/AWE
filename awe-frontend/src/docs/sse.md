---
title: Server-sent events
summary: Capture, inspect, resume, and intercept live SSE streams.
order: 37
---

# Server-sent events

Open **SSE** in a project's workspace. Browser and device event streams captured
by AWE's proxy appear in Connections. Capture works over HTTP/1.1, HTTP/2, and
HTTP/3, including responses detected by `Content-Type: text/event-stream` when
the request did not advertise SSE in its Accept header. Events are decoded as
UTF-8; request headers, text request bodies, response headers, event types,
resume IDs, retry hints, timestamps, and original event bytes are retained.

Select a connection to inspect events. Expand an event for its Data, Raw SSE,
and, after an edit/drop, Delivered views. JSON and other supported text formats
use AWE's shared Raw/Pretty message editor. Heartbeats and control blocks are
hidden initially; enable **Heartbeats & controls** to see them. Filtering applies
to the current page. Older events and Latest events navigate bounded pages of
100 records. Pause view pauses refreshing the display; it leaves the stream
running. Export NDJSON downloads the connection metadata and retained events.

## Live requests and reconnection

Enter an HTTP(S) URL within project scope, choose a method, and supply headers
as JSON `[name, value]` pairs. Duplicate headers retain their order. A POST body
can start a streaming API request. Use request & resume ID fills the composer
from a capture, including its request headers and Last-Event-ID. Review the
request before connecting; selecting a capture never opens a new connection.
Truncated or non-UTF-8 captured request bodies cannot be silently reused as text.

Auto reconnect is opt-in and bounded by Max reconnects. The client resumes with
the last delivered event ID, observes valid server retry hints (bounded to
250–60000 ms), and stops reconnecting on HTTP 204. Other non-200 responses or
an invalid SSE Content-Type end the session. Redirects are checked against
project scope before following; authorization and cookies are removed when
the origin changes. TLS verification is on by default and can be explicitly
disabled for a test target. The SSE Tor control uses the project's `sse`
routing scope and fails closed when that route is unavailable.

Manual streams run on the backend and survive navigation away from the page.
Use Stop stream to cancel the upstream request and any reconnect wait. They
stop when the backend stops and are not automatically resumed after restart.
There can be eight active manual streams per project and 32 per backend.

## Individual event interception

For an active project-owned stream, Intercept events holds the next complete
data event. Comments and control blocks pass through without their own decisions;
later bytes stay ordered behind a held data event. The paused event
can be forwarded unchanged, edited (data, event type, and event ID), or dropped.
The original event and delivery decision remain in history; edits also retain
the delivered SSE bytes. Stop stream closes just that stream. Turning event
interception off forwards a waiting event unchanged. Unresolved decisions also
forward unchanged after five minutes so an abandoned inspector cannot hold a
stream forever. Manual requests can enable interception before their first event.

This control is separate from the Intercept page's initial HTTP request pause.
Unattributed external-device captures can be read through project scope, but
they cannot be changed using a project-scoped stream control. Explicit project
ownership always wins when projects share a target.

## Retention and limits

Capture uses a bounded asynchronous writer and does not collect the whole SSE
response in memory. Ordinary streams continue forwarding their original chunks
without waiting for an event delimiter. Event interception buffers only bounded
blocks; oversized blocks pass through and are marked as fragments. A block is
limited to 1 MiB, individual stored payload previews to 64 KiB, captured proxy
request bodies to 1 MiB, and retained records to 10,000 per connection. Truncated
records and capture drops are marked; exports contain retained data rather than
claiming a complete transcript. MongoDB expires SSE metadata and events after
seven days. Export a needed transcript before it expires.

Explicitly project-owned streams and events are included in project transfers.
Imported streams are closed historical records, with remapped connection IDs;
an import never reconnects to the target. Database maintenance drains the SSE
writer along with HTTP and WebSocket capture before replacing data.

## MCP and agents

Module `sse` advertises the same history, pagination, export, live request,
interception, decision, and stop operations. Read `awe://skills/sse/SKILL.md`
or download the agent skill bundle from MCP & agents. Credentials need the
`sse` module and project grant; starting/changing/stopping a stream requires
execute permission. SSE sessions use HTTP lifecycle tools rather than a
WebSocket channel lease. Poll status/events with bounded pages and stop the
session explicitly when the requested work is finished.

Parsing and reconnection behavior follows the
[WHATWG server-sent events model](https://html.spec.whatwg.org/multipage/server-sent-events.html).
