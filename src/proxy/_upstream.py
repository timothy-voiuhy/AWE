"""
Upstream HTTP(S) client — async, shared httpx.AsyncClient connection pool.

Key decisions
-------------
* follow_redirects=False — the browser handles redirects.
* verify=False           — we MITM TLS; upstream certs look wrong to us.
* content-encoding strip — httpx auto-decompresses r.content but leaves the
  Content-Encoding header intact; forwarding it would cause "Content Encoding
  Error" in the browser, so we drop it here.
"""
from __future__ import annotations

import asyncio
import html
import logging
import os
import socket
from urllib.parse import urlsplit

import httpx
from egress.policy import proxy_url, project_directory, routing_scope, scope_affects

from proxy._http import strip_hop_by_hop
from proxy._models import ProxyResponse


def _build_accept_encoding() -> str:
    """Encodings httpx can decode with currently-installed packages."""
    parts = ["gzip", "deflate", "identity"]
    try:
        import brotli  # noqa: F401
        parts.insert(0, "br")
    except ImportError:
        pass
    try:
        import zstandard  # noqa: F401
        parts.insert(0, "zstd")
    except ImportError:
        pass
    return ", ".join(parts)


_ACCEPT_ENCODING = _build_accept_encoding()

log = logging.getLogger(__name__)


async def write_event_response(response, writer):
    """Forward an SSE response discovered from its MIME type, without buffering."""
    from contextlib import aclosing
    async with aclosing(response.stream) as events:
        async for item in events:
            if isinstance(item, ProxyResponse):
                headers = ''.join(f'{k}: {v}\r\n' for k,v in item.headers)
                writer.write(f'HTTP/1.1 {item.status_code} {item.reason}\r\n{headers}Connection: close\r\n\r\n'.encode('latin-1'))
            else: writer.write(item)
            await writer.drain()
    response.stream, response.body = None, b'[SSE stream]'


class UpstreamClient:
    def __init__(
        self,
        *,
        verify: bool = False,
        connect_timeout: float = 10.0,
        read_timeout: float = 30.0,
        upstream_proxy: str | None = None,
        http3: bool | None = None,
        quic_connect_timeout: float = 1.0,
    ) -> None:
        self._options = dict(verify=verify, http2=True, follow_redirects=False, trust_env=False,
            timeout=httpx.Timeout(connect=connect_timeout, read=read_timeout, write=10.0, pool=5.0),
            limits=httpx.Limits(max_connections=256, max_keepalive_connections=64, keepalive_expiry=30.0))
        self._routed_clients = {}
        self._upstream_proxy = upstream_proxy
        enabled = os.environ.get("AWE_PROXY_HTTP3", "true").lower() not in {"0", "false", "no"} if http3 is None else http3
        self._http3 = None
        if enabled:
            from proxy._http3 import Http3Pool
            self._http3 = Http3Pool(verify=verify, connect_timeout=quic_connect_timeout, read_timeout=read_timeout)
        self._client = httpx.AsyncClient(
            verify=verify,
            http2=True,
            proxy=upstream_proxy or None,
            trust_env=False,
            follow_redirects=False,
            timeout=httpx.Timeout(
                connect=connect_timeout,
                read=read_timeout,
                write=10.0,
                pool=5.0,
            ),
            limits=httpx.Limits(
                max_connections=256,
                max_keepalive_connections=64,
                keepalive_expiry=30.0,
            ),
        )

    def _selected_client(self):
        route = proxy_url()
        directory = project_directory.get()
        if directory is None:
            return self._client
        key = (directory, route, routing_scope.get())
        if key not in self._routed_clients:
            self._routed_clients[key] = httpx.AsyncClient(proxy=route or self._upstream_proxy, **self._options)
        return self._routed_clients[key]

    async def close_project(self, project_id, selected_scope=""):
        if self._http3:
            await self._http3.close_where(lambda key: key[0] is not None and key[0].name == project_id and scope_affects(selected_scope, key[1]))
        for key in list(self._routed_clients):
            if key[0].name == project_id and scope_affects(selected_scope, key[2]):
                await self._routed_clients.pop(key).aclose()

    def _clean_headers(self, headers: list[tuple[str, str]]) -> list[tuple[str, str]]:
        clean = strip_hop_by_hop(headers)
        clean = [(k, v) for k, v in clean if k.lower() != "accept-encoding"]
        clean.append(("Accept-Encoding", _ACCEPT_ENCODING))
        return clean

    async def request(
        self,
        method: str,
        url: str,
        headers: list[tuple[str, str]],
        body: bytes,
    ) -> ProxyResponse:
        events = self._stream_events(method, url, headers, body, allow_encoded=True)
        detached = False
        try:
            response = await anext(events)
            content_type = next((v for k, v in response.headers if k.lower() == 'content-type'), '').split(';')[0].strip().lower()
            if content_type == 'text/event-stream' and method != 'HEAD' and response.status_code not in {204, 304}:
                async def remainder():
                    try:
                        yield response
                        async for chunk in events: yield chunk
                    finally:
                        await events.aclose()
                stream = remainder()
                store = getattr(self, '_sse_store', None)
                if store is not None:
                    from proxy._sse import observe_stream
                    directory = project_directory.get()
                    stream = observe_stream(stream, store, self._sse_gate, url=url, method=method,
                                            headers=headers, project_id=directory.name if directory else None, body=body)
                response.stream = stream
                detached = True
                return response
            chunks = bytearray()
            async for chunk in events:
                chunks.extend(chunk)
                if response.http_version == 'HTTP/3' and len(chunks) > 32 * 1024 * 1024:
                    raise ValueError('HTTP/3 response body too large')
            # HTTP/3 exposes encoded bytes; httpx streams already decode them.
            if any(k.lower() == 'content-encoding' for k, v in response.headers):
                decoded = httpx.Response(response.status_code, headers=response.headers, content=bytes(chunks))
                response.body = decoded.content
                response.headers = [(k,v) for k,v in response.headers if k.lower() not in {'content-encoding','content-length'}]
            else:
                response.body = bytes(chunks)
            return response
        except (TimeoutError, httpx.TimeoutException) as exc:
            return _timeout_error_response(_host_from_url(url), str(exc))
        except httpx.ConnectError as exc:
            host = _host_from_url(url)
            return _dns_error_response(host, str(exc)) if _is_dns_error(exc) else _connect_error_response(host, str(exc))
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log.exception('Upstream request failed')
            return _error_response(502, 'Bad Gateway', _host_from_url(url), str(exc))
        finally:
            if not detached: await events.aclose()

    async def stream_sse(
        self,
        method: str,
        url: str,
        headers: list[tuple[str, str]],
        body: bytes,
        writer: "asyncio.StreamWriter",
    ) -> tuple[bool, ProxyResponse]:
        """
        Stream an SSE (text/event-stream) response directly to *writer*.

        Returns (wrote_to_client, ProxyResponse).
        - wrote_to_client=True  → headers + body already sent; caller must NOT
                                   call build_response / writer.write again.
        - wrote_to_client=False → upstream failed before anything was sent;
                                   caller should write the returned error response.
        """
        response = None
        try:
            from contextlib import aclosing
            async with aclosing(self.stream_events(method, url, headers, body)) as events:
                async for event in events:
                    if isinstance(event, ProxyResponse):
                        response = event
                        hblock = "".join(f"{k}: {v}\r\n" for k, v in response.headers)
                        writer.write(f"HTTP/1.1 {response.status_code} {response.reason}\r\n{hblock}\r\n".encode("latin-1"))
                    else:
                        writer.write(event)
                    await writer.drain()
            return True, ProxyResponse(response.status_code, response.reason, response.http_version,
                                       response.headers, b"[SSE stream]")

        except httpx.TimeoutException as exc:
            log.warning("SSE upstream timeout: %s %s — %s", method, url, exc)
            return response is not None, _timeout_error_response(_host_from_url(url), str(exc))
        except httpx.ConnectError as exc:
            log.warning("SSE upstream connect error: %s %s — %s", method, url, exc)
            host = _host_from_url(url)
            if _is_dns_error(exc):
                return response is not None, _dns_error_response(host, str(exc))
            return response is not None, _connect_error_response(host, str(exc))
        except asyncio.CancelledError:
            raise
        except (OSError, TimeoutError) as exc:
            return response is not None, _connect_error_response(_host_from_url(url), str(exc))
        except Exception as exc:
            log.exception("SSE upstream unexpected error: %s %s", method, url)
            return response is not None, _error_response(502, "Bad Gateway", _host_from_url(url), str(exc))

    async def aclose(self) -> None:
        try:
            if self._http3:
                await self._http3.close_where(lambda _: True)
            await self._client.aclose()
            for client in self._routed_clients.values():
                await client.aclose()
        except Exception:
            pass

    async def stream_events(self, method, url, headers, body):
        from contextlib import aclosing
        from proxy._sse import observe_stream
        async with aclosing(self._stream_events(method, url, headers, body)) as events:
            store = getattr(self, '_sse_store', None)
            if store is None:
                async for event in events: yield event
            else:
                directory = project_directory.get()
                async with aclosing(observe_stream(events, store, self._sse_gate, url=url, method=method,
                                    headers=headers, project_id=directory.name if directory else None, body=body)) as observed:
                    async for event in observed: yield event

    async def _stream_events(self, method, url, headers, body, allow_encoded=False):
        """Yield response metadata then decoded bytes without buffering SSE."""
        from contextlib import aclosing
        clean = [(k, v) for k, v in strip_hop_by_hop(headers)
                 if k.lower() not in {"accept-encoding", "content-length"}]
        clean += [("accept-encoding", _ACCEPT_ENCODING if allow_encoded else "identity"), ("content-length", str(len(body)))]
        route = proxy_url()
        parsed = urlsplit(url)
        if self._http3 and not route and not self._upstream_proxy and parsed.scheme == "https":
            key = (project_directory.get(), routing_scope.get(), parsed.hostname, parsed.port or 443)
            protocol = await self._http3.get_protocol(key, url)
            if protocol is not None:
                async with aclosing(protocol.stream(method, url, clean, body, self._http3.read_timeout)) as events:
                    async for kind, data in events:
                        if kind == "headers":
                            status = next(int(v) for k, v in data if k == b":status")
                            encoded = next((v for k, v in data if k == b"content-encoding"), b"identity")
                            if encoded not in {b"identity", b""} and not allow_encoded:
                                raise ValueError("Origin ignored identity encoding for HTTP/3 stream")
                            rh = [(k.decode("ascii"), v.decode("latin-1")) for k, v in data
                                  if not k.startswith(b":") and k not in ({b"content-length", b"alt-svc"} if allow_encoded else {b"content-length", b"content-encoding", b"alt-svc"})]
                            self._http3.learn_alternative(key, next((v.decode("latin-1") for k,v in data if k == b"alt-svc"), ""))
                            yield ProxyResponse(status, httpx.codes.get_reason_phrase(status), "HTTP/3", rh, b"")
                        elif kind == "data":
                            yield data
                return
        async with self._selected_client().stream(method, url, headers=clean, content=body) as response:
            if self._http3 and parsed.scheme == "https" and not route and not self._upstream_proxy:
                self._http3.learn_alternative(key, response.headers.get("alt-svc", ""))
            rh = [(k, v) for k, v in strip_hop_by_hop(list(response.headers.multi_items()))
                  if k.lower() not in {"content-encoding", "content-length", "alt-svc"}]
            yield ProxyResponse(response.status_code, response.reason_phrase, response.http_version, rh, b"")
            async for chunk in response.aiter_bytes():
                if chunk:
                    yield chunk


def _host_from_url(url: str) -> str:
    try:
        return urlsplit(url).hostname or url
    except Exception:
        return url


def _is_dns_error(exc: BaseException) -> bool:
    """Walk the exception chain looking for the underlying DNS lookup failure."""
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, socket.gaierror):
            return True
        cur = cur.__cause__ or cur.__context__
    return False


# ── branded error pages ───────────────────────────────────────────────────────
# Catppuccin Mocha palette (kept literal here so `proxy` doesn't import `gui`).

_ERROR_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{status} {reason} — AWE Proxy</title>
<style>
  :root {{ color-scheme: dark; }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; min-height: 100vh; display: flex; align-items: center;
    justify-content: center; background: #11111B; color: #CDD6F4;
    font-family: -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    padding: 24px;
  }}
  .card {{
    width: 100%; max-width: 560px; background: #1E1E2E;
    border: 1px solid #313244; border-radius: 12px; padding: 32px 36px;
    box-shadow: 0 20px 60px rgba(0,0,0,0.45);
  }}
  .brand {{
    display: flex; align-items: center; gap: 8px; font-size: 12px;
    letter-spacing: 0.08em; text-transform: uppercase; color: #7F849C;
    margin-bottom: 20px;
  }}
  .brand .dot {{ width: 8px; height: 8px; border-radius: 50%; background: {accent}; }}
  .icon {{ font-size: 40px; margin-bottom: 12px; }}
  h1 {{ font-size: 20px; margin: 0 0 6px; color: #CDD6F4; }}
  .sub {{ font-size: 14px; color: #9399B2; margin: 0 0 20px; line-height: 1.5; }}
  .field {{
    background: #181825; border: 1px solid #313244; border-radius: 8px;
    padding: 12px 14px; margin-bottom: 12px;
  }}
  .field .label {{
    font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em;
    color: #6C7086; margin-bottom: 4px;
  }}
  .field .value {{
    font-size: 13px; font-family: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace;
    color: #CDD6F4; word-break: break-all;
  }}
  .hint {{
    font-size: 13px; color: #9399B2; line-height: 1.6; margin-top: 20px;
    padding-top: 16px; border-top: 1px solid #313244;
  }}
  .hint ul {{ margin: 6px 0 0; padding-left: 18px; }}
  .status {{
    display: inline-block; font-size: 12px; font-weight: 600; color: {accent};
    background: {accent}22; border: 1px solid {accent}55; border-radius: 999px;
    padding: 3px 10px; margin-bottom: 16px;
  }}
</style>
</head>
<body>
  <div class="card">
    <div class="brand"><span class="dot"></span>AWE Proxy</div>
    <div class="status">{status} {reason}</div>
    <div class="icon">{icon}</div>
    <h1>{title}</h1>
    <p class="sub">{message}</p>
    <div class="field">
      <div class="label">Requested host</div>
      <div class="value">{host}</div>
    </div>
    <div class="field">
      <div class="label">Details</div>
      <div class="value">{detail}</div>
    </div>
    {hint_block}
  </div>
</body>
</html>
"""


def _render_error_page(
    *, status: int, reason: str, icon: str, accent: str,
    title: str, message: str, host: str, detail: str, hints: list[str],
) -> bytes:
    hint_block = ""
    if hints:
        items = "".join(f"<li>{html.escape(h)}</li>" for h in hints)
        hint_block = f'<div class="hint">Suggestions<ul>{items}</ul></div>'
    return _ERROR_PAGE.format(
        status=status, reason=html.escape(reason), icon=icon,
        title=html.escape(title), message=html.escape(message),
        host=html.escape(host or "—"), detail=html.escape(detail or "—"),
        accent=accent, hint_block=hint_block,
    ).encode()


def _dns_error_response(host: str, detail: str) -> ProxyResponse:
    body = _render_error_page(
        status=502, reason="Bad Gateway", icon="🌐", accent="#F38BA8",
        title="DNS Resolution Failed",
        message="AWE Proxy could not resolve the hostname for this request.",
        host=host, detail=detail,
        hints=[
            "Check that the hostname is spelled correctly.",
            "Confirm the host is publicly resolvable, or add it to /etc/hosts if it's internal-only.",
            "Verify your machine's DNS settings and network connectivity.",
            "If a match/replace rule rewrote the Host header, check that rule.",
        ],
    )
    return ProxyResponse(
        status_code=502, reason="Bad Gateway", http_version="HTTP/1.1",
        headers=[("Content-Type", "text/html; charset=utf-8")], body=body,
    )


def _timeout_error_response(host: str, detail: str) -> ProxyResponse:
    body = _render_error_page(
        status=504, reason="Gateway Timeout", icon="⏱", accent="#FAB387",
        title="Upstream Timeout",
        message="AWE Proxy did not receive a response from the upstream host in time.",
        host=host, detail=detail,
        hints=[
            "The server may be slow, overloaded, or unreachable.",
            "Check your network connection and any firewall rules.",
            "Increase the proxy's read timeout in Settings if this host is expected to be slow.",
        ],
    )
    return ProxyResponse(
        status_code=504, reason="Gateway Timeout", http_version="HTTP/1.1",
        headers=[("Content-Type", "text/html; charset=utf-8")], body=body,
    )


def _connect_error_response(host: str, detail: str) -> ProxyResponse:
    body = _render_error_page(
        status=502, reason="Bad Gateway", icon="🔌", accent="#F38BA8",
        title="Connection Failed",
        message="AWE Proxy could not establish a connection to the upstream host.",
        host=host, detail=detail,
        hints=[
            "The host may be down or refusing connections.",
            "Check for firewall rules blocking outbound traffic.",
            "If this is an HTTPS target, confirm the port is correct.",
        ],
    )
    return ProxyResponse(
        status_code=502, reason="Bad Gateway", http_version="HTTP/1.1",
        headers=[("Content-Type", "text/html; charset=utf-8")], body=body,
    )


def _error_response(status: int, reason: str, host: str, detail: str) -> ProxyResponse:
    body = _render_error_page(
        status=status, reason=reason, icon="⚠", accent="#F9E2AF",
        title="Unexpected Proxy Error",
        message="AWE Proxy hit an unexpected error while handling this request.",
        host=host, detail=detail, hints=[],
    )
    return ProxyResponse(
        status_code=status, reason=reason, http_version="HTTP/1.1",
        headers=[("Content-Type", "text/html; charset=utf-8")], body=body,
    )
