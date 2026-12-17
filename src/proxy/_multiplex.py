"""Shared HTTP/2 and HTTP/3 message validation and interception.

Transport adapters own framing and flow control; this layer uses the same
rules, project routing, intercept gate, and traffic store as HTTP/1.1.
"""
from __future__ import annotations

import base64
from urllib.parse import urlsplit

from egress import policy
from proxy._http import strip_hop_by_hop
from proxy._intercept import decision_body, decision_headers
from proxy._markers import pop_tool_marker
from proxy._models import ProxyResponse

MAX_BODY = 32 * 1024 * 1024
MAX_STREAMS = 128


def error(status, message, version):
    return ProxyResponse(status, "", version, [("content-type", "text/plain")], message.encode())


def request_parts(raw_headers):
    pseudo, headers = {}, []
    regular = False
    for name, value in raw_headers:
        name = name.decode("ascii") if isinstance(name, bytes) else name
        value = value.decode("latin-1") if isinstance(value, bytes) else value
        if name != name.lower() or any(c in name + value for c in "\r\n\x00"):
            raise ValueError("Invalid HTTP headers")
        if name.startswith(":"):
            if regular or name in pseudo or name not in {":method", ":scheme", ":authority", ":path", ":protocol"}:
                raise ValueError("Invalid pseudo-header")
            pseudo[name] = value
        else:
            regular = True
            if name in {"connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade"}:
                raise ValueError("Connection header on multiplexed stream")
            headers.append((name, value))
    method = pseudo.get(":method", "")
    if not method or not method.isascii() or not all(c.isalnum() or c in "!#$%&'*+-.^_`|~" for c in method):
        raise ValueError("Invalid method")
    # CONNECT / extended CONNECT need a separate tunnel protocol, never send
    # these through the ordinary request path as a GET or open UDP relay.
    if method == "CONNECT":
        raise NotImplementedError("CONNECT tunnels are available on the TCP proxy endpoint")
    scheme, authority, path = (pseudo.get(k, "") for k in (":scheme", ":authority", ":path"))
    if scheme not in {"http", "https"} or not authority or not path.startswith("/") or "#" in path:
        raise ValueError("Invalid request target")
    parsed = urlsplit(f"{scheme}://{authority}{path}")
    if not parsed.hostname or parsed.username is not None or parsed.password is not None:
        raise ValueError("Invalid authority")
    _ = parsed.port  # validates the port
    hosts = [v for k, v in headers if k == "host"]
    if hosts and (len(hosts) != 1 or hosts[0] != authority):
        raise ValueError("Host does not match authority")
    headers = [(k, v) for k, v in headers if k != "host"]
    headers.append(("host", authority))
    return method, f"{scheme}://{authority}{path}", headers


def response_headers(response, method, *, streaming=False):
    headers = [(k.lower(), v) for k, v in strip_hop_by_hop(response.headers)
               if k.lower() not in {"content-length", "alt-svc"} and not k.startswith(":")]
    # Origin Alt-Svc must never send the browser around the interception proxy.
    no_body = method == "HEAD" or response.status_code in {204, 304} or response.status_code < 200
    if not no_body and not streaming:
        headers.append(("content-length", str(len(response.body))))
    elif method == "HEAD" or response.status_code == 304:
        headers.extend((k.lower(), v) for k, v in response.headers if k.lower() == "content-length")
    return [(b":status", str(response.status_code).encode())] + [
        (k.encode("ascii"), v.encode("latin-1")) for k, v in headers]


async def exchange(handler, raw_headers, body, version, *, connection_project=None, tunnel=None,
                   send_headers=None, send_data=None):
    from proxy._handler import _pop_project_marker, _proxy_credentials_match

    try:
        method, url, headers = request_parts(raw_headers)
        if len(body) > MAX_BODY:
            return error(413, "Request body too large", version)
        lengths = [v for k, v in headers if k == "content-length"]
        if lengths and (len(lengths) != 1 or int(lengths[0]) != len(body)):
            raise ValueError("Content-Length does not match body")
        if tunnel is None and handler._proxy_username:
            if not _proxy_credentials_match(headers, handler._proxy_username, handler._proxy_password):
                response = error(407, "Proxy authentication required", version)
                response.headers.append(("proxy-authenticate", 'Basic realm="AWE Proxy"'))
                return response
            for k, v in headers:
                if k == "proxy-authorization" and v.lower().startswith("basic "):
                    username = base64.b64decode(v.split(None, 1)[1], validate=True).decode().partition(":")[0]
                    if username.startswith(handler._proxy_username + "/"):
                        headers.append(("X-AWE-Project-ID", username[len(handler._proxy_username) + 1:]))
                    break
        scope = handler._routing_scope
        if tunnel is None:
            scope = policy.validate_scope(next((v for k, v in headers if k == "x-awe-routing-scope"), ""), internal=True)
        headers, source = pop_tool_marker(headers)
        headers, project_id = _pop_project_marker(headers, allow_proxy_username=not handler._proxy_username)
        project_id = connection_project if tunnel is not None else project_id
        if tunnel is not None:
            # A CONNECT authenticates a single origin and project. Multiplexing
            # does not permit a stream to override either of those choices.
            parsed = urlsplit(url)
            if parsed.scheme != "https" or (parsed.hostname, parsed.port or 443) != tunnel:
                return error(421, "Authority does not match CONNECT target", version)
        handler._project_id = project_id
        handler._routing_scope = scope
        with policy.project(policy.proxy_project(project_id)), policy.scope(scope), policy.activity():
            policy.proxy_url()  # fail closed before rules or any network activity
            host = urlsplit(url).hostname
            if handler._rules:
                method, url, headers, body = handler._rules.apply_to_request(method, url, headers, body)
            if handler._intercept and handler._intercept.is_enabled():
                decision = await handler._intercept.maybe_intercept(host, method, url, headers, body, project_id=project_id)
                if decision.get("action") == "drop":
                    return error(403, "[AWE] Dropped by intercept", version)
                headers = decision_headers(decision) or headers
                body = decision_body(decision, body)
            # Recompute framing after a rule or user changes the body.
            headers = [(k, v) for k, v in headers if k.lower() != "content-length"]
            headers.append(("content-length", str(len(body))))
            if send_headers is not None and any(k.lower() == "accept" and "text/event-stream" in v for k, v in headers):
                from contextlib import aclosing
                async with aclosing(handler._upstream.stream_events(method, url, headers, body)) as events:
                    async for event in events:
                        if isinstance(event, ProxyResponse):
                            response = event
                            await send_headers(response)
                        else:
                            await send_data(event)
                response = ProxyResponse(response.status_code, response.reason, response.http_version,
                                         response.headers, b"[SSE stream]")
                handler._traffic.capture(host, method, url, headers, body, response, tool_source=source, project_id=project_id)
                return response
            response = await handler._upstream.request(method, url, headers, body)
            if response.stream is not None and send_headers is not None:
                from contextlib import aclosing
                async with aclosing(response.stream) as events:
                    async for event in events:
                        if isinstance(event, ProxyResponse): await send_headers(event)
                        else: await send_data(event)
                response.stream, response.body = None, b'[SSE stream]'
                handler._traffic.capture(host, method, url, headers, body, response, tool_source=source, project_id=project_id)
                return response
            if handler._rules:
                rh, rb = handler._rules.apply_to_response(list(response.headers), response.body)
                response = ProxyResponse(response.status_code, response.reason, response.http_version, rh, rb)
            handler._traffic.capture(host, method, url, headers, body, response, tool_source=source, project_id=project_id)
            return response
    except NotImplementedError as exc:
        return error(501, str(exc), version)
    except policy.RoutingUnavailable as exc:
        return error(503, str(exc), version)
    except (ValueError, UnicodeError) as exc:
        return error(400, str(exc), version)
