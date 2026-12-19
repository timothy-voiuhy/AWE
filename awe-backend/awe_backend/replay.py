import asyncio
import hashlib
import json
import time
from collections.abc import Callable
from http.cookiejar import Cookie, CookieJar, DefaultCookiePolicy
from http.cookies import CookieError, SimpleCookie
from urllib.parse import urlsplit

import httpx
from egress.policy import guarded, proxy_url
from pydantic import ValidationError

from .schemas import RepeaterCookie, RepeaterExchange, RepeaterRequest, RepeaterRequestMessage, RepeaterResponse

_MAX_RESPONSE = 2_000_000
_MAX_HISTORY_BODY = 2_000_000
_REDIRECT_CODES = {301, 302, 303, 307, 308}


def _validate_url(url: httpx.URL) -> None:
    if url.scheme not in {"http", "https"} or not url.host or url.username or url.password or len(str(url)) > 4096:
        raise ValueError("Redirect destinations must be HTTP/HTTPS URLs without embedded credentials.")


def _fingerprint(request: httpx.Request) -> str:
    metadata = [request.method, str(request.url.copy_with(fragment=None)), sorted((key.lower(), value) for key, value in request.headers.items())]
    return hashlib.sha256(json.dumps(metadata).encode() + b"\0" + request.content).hexdigest()


def _message(request: httpx.Request) -> RepeaterRequestMessage:
    return RepeaterRequestMessage(method=request.method, url=str(request.url), headers=dict(request.headers), body=request.content.decode("utf-8"))


def _cookies(values: list[RepeaterCookie]) -> httpx.Cookies:
    jar = CookieJar(policy=DefaultCookiePolicy(strict_ns_domain=DefaultCookiePolicy.DomainStrictNonDomain))
    for value in values:
        jar.set_cookie(Cookie(version=0, name=value.name, value=value.value, port=None, port_specified=False,
            domain=value.domain, domain_specified=value.domain_specified, domain_initial_dot=value.domain_initial_dot,
            path=value.path, path_specified=value.path_specified, secure=value.secure, expires=value.expires,
            discard=value.expires is None, comment=None, comment_url=None, rest={}))
    return httpx.Cookies(jar)


def _cookie_state(client: httpx.AsyncClient) -> list[RepeaterCookie]:
    return [RepeaterCookie(name=value.name, value=value.value, domain=value.domain, path=value.path,
        secure=value.secure, expires=value.expires, domain_specified=value.domain_specified,
        domain_initial_dot=value.domain_initial_dot, path_specified=value.path_specified) for value in client.cookies.jar]


class HttpReplayService:
    def __init__(self, *, transport: httpx.AsyncBaseTransport | None = None):
        self.transport = transport

    @guarded
    async def send(self, request: RepeaterRequest, *, allow_url: Callable[[str], bool] | None = None) -> RepeaterResponse:
        if any(ord(char) < 32 or ord(char) == 127 for char in request.url):
            raise ValueError("Request URLs must not contain control characters.")
        if len(request.visited_requests) > request.max_redirects:
            raise ValueError("The redirect limit has already been reached.")
        started = time.perf_counter()
        history: list[RepeaterExchange] = []
        visited = list(request.visited_requests)
        last: RepeaterResponse | None = None
        previous: RepeaterExchange | None = None
        history_bytes = 0
        captured: dict = {}

        async def capture(response: httpx.Response) -> None:
            # Bound decoded bodies while retaining malformed redirect responses for inspection.
            limit = _MAX_RESPONSE
            captured.update(response=response, raw=b"", complete=False, truncated=False)
            raw = bytearray()
            try:
                async for chunk in response.aiter_bytes(chunk_size=65536):
                    raw.extend(chunk[:max(0, limit + 1 - len(raw))])
                    if len(raw) > limit:
                        break
                captured["complete"] = True
            finally:
                captured["raw"] = bytes(raw[:limit])
                captured["truncated"] = len(raw) > limit or not captured["complete"]
                await response.aclose()

        async with httpx.AsyncClient(follow_redirects=False, verify=True, transport=self.transport,
                proxy=proxy_url(), trust_env=False,
                timeout=request.timeout_seconds, cookies=_cookies(request.cookies), event_hooks={"response": [capture]}) as client:
            client.cookies.jar.set_policy(DefaultCookiePolicy(strict_ns_domain=DefaultCookiePolicy.DomainStrictNonDomain))
            current = client.build_request(request.method, request.url, headers=request.headers,
                content=request.body.encode("utf-8") if request.body else None)
            # Captured headers describe the old body. Frame the edited UTF-8
            # bytes consistently for UI, API, and manual redirect requests.
            if "transfer-encoding" in current.headers:
                current.headers.pop("content-length", None)
            elif "content-length" in current.headers or current.content:
                current.headers["content-length"] = str(len(current.content))
            current.url = current.url.copy_with(fragment=None)
            _validate_url(current.url)
            if allow_url is not None and not allow_url(str(current.url)):
                raise PermissionError("URL is outside the project scope")
            if not visited and not request.cookies and current.headers.get("cookie"):
                # Explicit starting cookies must remain host-only on subsequent hops.
                supplied = SimpleCookie()
                try:
                    supplied.load(current.headers["cookie"])
                    client.cookies.extract_cookies(httpx.Response(200, request=current,
                        headers=[("set-cookie", f"{cookie.key}={cookie.coded_value}; Path=/") for cookie in supplied.values()]))
                except CookieError:
                    pass
            while True:
                if visited:
                    # A manual decision can outlive a cookie; re-evaluate before sending.
                    current.headers.pop("cookie", None)
                    client.cookies.set_cookie_header(current)
                fingerprint = _fingerprint(current)
                if fingerprint in visited:
                    raise ValueError("The redirect would repeat an identical request.")
                captured.clear()
                hop_started = time.perf_counter()
                failure: Exception | None = None
                try:
                    remaining = request.timeout_seconds - (time.perf_counter() - started)
                    async with asyncio.timeout(max(0, remaining)):
                        response = await client.send(current, follow_redirects=False, stream=True)
                except (httpx.HTTPError, httpx.InvalidURL, TimeoutError) as exc:
                    if "response" in captured:
                        response = captured["response"]
                        failure = exc
                    elif last is not None:
                        last.redirect_status = "error"
                        last.redirect_message = f"Redirect request failed: {str(exc) or 'request timed out'}"
                        last.elapsed_ms = int((time.perf_counter() - started) * 1000)
                        return last
                    else:
                        if isinstance(exc, TimeoutError):
                            raise httpx.ReadTimeout("Request timed out", request=current) from exc
                        raise
                hop_elapsed = int((time.perf_counter() - hop_started) * 1000)
                body = captured.get("raw", b"").decode(response.encoding or "utf-8", errors="replace")
                exchange = RepeaterExchange(request=_message(current), status_code=response.status_code,
                    reason=response.reason_phrase, headers=dict(response.headers), body=body,
                    elapsed_ms=hop_elapsed, body_truncated=captured.get("truncated", False))
                if previous is not None:
                    remaining_history = max(0, _MAX_HISTORY_BODY - history_bytes)
                    encoded = previous.body.encode("utf-8")
                    if len(encoded) > remaining_history:
                        previous = previous.model_copy(update={"body": encoded[:remaining_history].decode("utf-8", errors="ignore"), "body_truncated": True})
                    history_bytes += len(previous.body.encode("utf-8"))
                    history.append(previous)
                last = RepeaterResponse(**exchange.model_dump(), url=str(current.url), request_elapsed_ms=hop_elapsed,
                    history=list(history), redirect_status="followed" if history or visited else "none")
                last.elapsed_ms = int((time.perf_counter() - started) * 1000)
                visited.append(fingerprint)
                if failure and not captured.get("complete"):
                    last.redirect_status = "error"
                    last.redirect_message = f"Response body could not be fully read: {str(failure) or 'request timed out'}"
                    return last
                if response.status_code not in _REDIRECT_CODES:
                    return last
                location = response.headers.get("location", "")
                last.redirect_url = location[:4096]
                if not location.strip() or len(response.headers.get_list("location")) != 1 or any(ord(char) < 32 or ord(char) == 127 for char in location):
                    last.redirect_status = "invalid"
                    last.redirect_message = "The redirect has a missing, ambiguous, or invalid Location header."
                    return last
                try:
                    parsed = urlsplit(location)
                    parsed.port
                    if parsed.scheme in {"http", "https"} and not parsed.hostname:
                        raise ValueError("Missing redirect host")
                except ValueError:
                    last.redirect_status = "invalid"
                    last.redirect_message = "The redirect Location contains an invalid host or port."
                    return last
                if failure or response.next_request is None:
                    last.redirect_status = "invalid"
                    last.redirect_message = "The redirect Location could not be resolved."
                    return last
                next_request = response.next_request
                await next_request.aread()
                next_request.url = next_request.url.copy_with(fragment=None)
                next_request.headers.pop("cookie", None)
                client.cookies.set_cookie_header(next_request)
                last.redirect_url = str(next_request.url)
                try:
                    _validate_url(next_request.url)
                except ValueError as exc:
                    last.redirect_status = "invalid"; last.redirect_message = str(exc)
                    return last
                if (current.url.scheme, current.url.host, current.url.port) != (next_request.url.scheme, next_request.url.host, next_request.url.port):
                    for name in ("authorization", "proxy-authorization", "x-api-key", "x-auth-token"):
                        next_request.headers.pop(name, None)
                if next_request.method == "GET" and current.method != "GET":
                    for name in ("content-type", "content-encoding", "content-length", "transfer-encoding"):
                        next_request.headers.pop(name, None)
                try:
                    continuation = RepeaterRequest(**_message(next_request).model_dump(), cookies=_cookie_state(client),
                        visited_requests=visited, follow_redirects=request.follow_redirects,
                        max_redirects=request.max_redirects, timeout_seconds=request.timeout_seconds)
                except ValidationError:
                    last.redirect_status = "invalid"
                    last.redirect_message = "The redirect request or cookie state exceeds the supported limits."
                    return last
                last.redirect_request = continuation
                if allow_url is not None and not allow_url(str(next_request.url)):
                    last.redirect_status = "blocked"; last.redirect_message = "Redirect destination is outside the project scope."
                    return last
                if _fingerprint(next_request) in visited:
                    last.redirect_status = "loop"; last.redirect_message = "Stopped a redirect loop before repeating the same request."
                    return last
                if len(visited) > request.max_redirects:
                    last.redirect_status = "limit"; last.redirect_message = f"Stopped after {request.max_redirects} redirect{'s' if request.max_redirects != 1 else ''}."
                    return last
                last.redirect_status = "pending"
                if not request.follow_redirects:
                    return last
                previous = exchange
                current = next_request
