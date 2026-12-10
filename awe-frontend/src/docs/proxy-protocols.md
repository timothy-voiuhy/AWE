---
title: Proxy protocols
summary: HTTP/1.1, HTTP/2, and HTTP/3 interception, browser routing, and verification.
order: 36
---

# Proxy protocols

AWE handles HTTP/1.1 over TCP, HTTP/2 inside HTTPS CONNECT tunnels, and native
HTTP/3 over QUIC/UDP. All three paths support proxy authentication, project
attribution, interception, request and response replacement rules, and traffic
capture. HTTP/2 and HTTP/3 support concurrent streams, binary bodies, repeated
headers, and live server-sent events. SSE responses stream without response
replacement rules, as on the HTTP/1.1 path.

The [SSE workspace](?doc=sse) adds persisted event history, live requests, resume IDs,
and individual event interception across all three transports. SSE responses
are detected by their Content-Type even without an SSE Accept header.

The Proxy console lists enabled listener protocols. Captured responses record
the protocol used between AWE and the target server; the browser-to-AWE
connection can use a different protocol.

## Managed browser

The managed Chromium/Electron browser uses its authenticated TCP connector and
negotiates HTTP/2 with AWE for HTTPS. AWE independently negotiates HTTP/3 with
HTTPS targets. Direct browser QUIC stays disabled so origin connections stay
inside the interception path. Origin `Alt-Svc` headers are consumed by AWE and
are not forwarded to clients.

For direct HTTPS requests, AWE first attempts a QUIC handshake on the target's
port. A failed handshake falls back to HTTP/2 or HTTP/1.1; failed endpoints are
cached for 60 seconds. The initial handshake deadline is one second. Same-host
HTTP/3 `Alt-Svc` port advertisements from TCP responses are used on subsequent
requests, with an expiry capped at one day. An advertised alternate hostname is
not followed. Once a request has been sent over QUIC, a failure returns an error
without replaying that request over TCP.

## Enable or disable HTTP/3

HTTP/3 is enabled by default. Set `AWE_PROXY_HTTP3=false` before starting AWE to
disable both the native UDP listener and QUIC origin connections. HTTP/1.1 and
HTTP/2 remain enabled. Restart the proxy after changing this setting.

The native HTTP/3 listener uses the same numeric port as the TCP proxy: normally
8080, or the runtime-selected desktop port. Compose publishes both TCP and UDP
on the loopback interface. Set `AWE_PROXY_HTTP3_HOSTNAME` to the proxy endpoint's
TLS hostname; its default is `localhost`. Download and trust AWE's CA certificate
as for the TCP proxy.

Update a development environment with:

```sh
awe-backend/.venv/bin/python -m pip install -e './awe-backend[dev]'
```

For Compose, rebuild the proxy image to install the new transport dependencies:

```sh
docker compose up -d --build proxy
```

## Native HTTP/3 clients

A native client connects to the proxy's UDP endpoint, verifies the proxy's TLS
name, and sends a request whose `:scheme`, `:authority`, and `:path` identify the
target. Send `Proxy-Authorization: Basic ...` when proxy authentication is
configured. The existing `username/project-id` username format selects a project
using the configured password. Project and routing headers are removed before
forwarding to targets.

An example client is included at `examples/http3_proxy.py`:

```sh
export AWE_PROXY_PASSWORD='your-proxy-password'
PYTHONPATH=src awe-backend/.venv/bin/python examples/http3_proxy.py \
  --ca /path/to/rootCACert.pem --username your-user \
  --project your-project-id https://example.com/
```

This is an HTTP forward listener. Generic QUIC applications, transparent UDP
interception, MASQUE/CONNECT-UDP, HTTP/3 CONNECT tunnels, WebTransport, and
WebSockets over extended CONNECT are outside this implementation. Ordinary
WebSockets continue using AWE's existing TCP upgrade path.

## Routing and resource limits

Tor and configured upstream proxies use TCP. AWE evaluates project routing
before QUIC DNS lookups or UDP socket creation. A Tor route which is unavailable
fails closed. Changing a project or tab route cancels affected streams and
closes their QUIC origin connections before the route changes.

Buffered HTTP/2 and HTTP/3 request bodies and buffered HTTP/3 responses are
limited to 32 MiB per stream. Each client connection allows 128 active request
streams and at most 64 MiB of incomplete request bodies. The QUIC origin pool
is limited to 64 connections, separated by project and routing scope. SSE
streams do not accumulate a complete response body.

## Verification

The integration suite uses independent loopback HTTP/1.1, HTTP/2, and HTTP/3
servers with a temporary CA. It checks all nine client/origin combinations,
concurrent streams and flow control, binary payloads, compression, HEAD and
empty responses, SSE delivery before the origin finishes, interception,
authentication, capture, pause/resume, project attribution, Tor exclusion, route
changes, and protection against replay after an upstream failure.

```sh
PYTHONPATH=src:awe-backend awe-backend/.venv/bin/python -m pytest \
  tests/proxy/test_protocols.py -q
```

When Chromium is installed, the same suite launches an isolated headless browser
through the real managed browser connector, checks HTTP/2 negotiation with AWE,
and verifies captured HTTP/2 and HTTP/3 origin traffic.
