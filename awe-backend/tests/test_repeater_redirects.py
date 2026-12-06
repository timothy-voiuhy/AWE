import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from awe_backend.projects import ProjectStore
from awe_backend.replay import HttpReplayService
from awe_backend.routes.dependencies import get_project_store, get_replay_service
from awe_backend.routes.testing import router
from awe_backend.schemas import ProjectCreate, RepeaterRequest


@pytest.mark.asyncio
async def test_stopping_prepares_a_relative_redirect_without_sending_it():
    calls = []
    def handler(request):
        calls.append(str(request.url))
        return httpx.Response(302, headers={"location": "../next?step=2#fragment"}, text="inspect this response")
    service = HttpReplayService(transport=httpx.MockTransport(handler))
    result = await service.send(RepeaterRequest(url="https://example.test/dir/start"))
    assert calls == ["https://example.test/dir/start"]
    assert result.body == "inspect this response"
    assert result.redirect_status == "pending"
    assert result.redirect_request.url == "https://example.test/next?step=2"
    assert result.request.url == calls[0]


@pytest.mark.asyncio
@pytest.mark.parametrize("status,method,expected", [(301, "POST", "GET"), (301, "PUT", "PUT"), (302, "PUT", "GET"), (302, "HEAD", "HEAD"), (303, "DELETE", "GET"), (303, "HEAD", "HEAD"), (307, "POST", "POST"), (308, "PATCH", "PATCH")])
async def test_redirect_methods_bodies_and_content_headers(status, method, expected):
    calls = []
    def handler(request):
        calls.append(request)
        return httpx.Response(status, headers={"location": "/end"}, text="redirect") if len(calls) == 1 else httpx.Response(200, text="done")
    body = "研究者\r\n  exact body  "
    result = await HttpReplayService(transport=httpx.MockTransport(handler)).send(RepeaterRequest(url="https://example.test/start", method=method, body=body, headers={"Content-Type": "text/plain"}, follow_redirects=True))
    assert result.status_code == 200 and result.redirect_status == "followed"
    assert calls[1].method == expected
    assert calls[1].content == (b"" if expected == "GET" and method != "GET" else body.encode())
    if expected == "GET" and method != "GET":
        assert "content-type" not in calls[1].headers and "content-length" not in calls[1].headers
    assert len(result.history) == 1 and result.history[0].body == "redirect"
    assert result.request.method == expected


@pytest.mark.asyncio
async def test_manual_hops_retain_cookie_state_from_every_previous_response():
    calls = []
    def handler(request):
        calls.append(request)
        if request.url.path == "/start": return httpx.Response(302, headers={"location": "/middle", "set-cookie": "first=one; Path=/"})
        if request.url.path == "/middle": return httpx.Response(303, headers={"location": "/end", "set-cookie": "second=two; Path=/"})
        return httpx.Response(200, text="authenticated")
    service = HttpReplayService(transport=httpx.MockTransport(handler))
    first = await service.send(RepeaterRequest(url="https://example.test/start", headers={"Cookie": "supplied=keep"}))
    second = await service.send(first.redirect_request)
    final = await service.send(second.redirect_request)
    assert final.body == "authenticated"
    for expected in ("first=one", "second=two", "supplied=keep"):
        assert expected in calls[2].headers["cookie"]
    assert len(second.redirect_request.visited_requests) == 2


@pytest.mark.asyncio
async def test_manual_follow_rechecks_cookies_that_expired_while_paused():
    calls = []
    def handler(request):
        calls.append(request)
        return httpx.Response(302, headers={"location": "/end", "set-cookie": "expiring=secret; Path=/; Max-Age=3600"}) if len(calls) == 1 else httpx.Response(200)
    service = HttpReplayService(transport=httpx.MockTransport(handler))
    first = await service.send(RepeaterRequest(url="https://example.test/start"))
    assert "expiring=secret" in first.redirect_request.headers["cookie"]
    expired = [value.model_copy(update={"expires": 1}) for value in first.redirect_request.cookies]
    await service.send(first.redirect_request.model_copy(update={"cookies": expired}))
    assert "cookie" not in calls[1].headers


@pytest.mark.asyncio
async def test_cross_origin_credentials_and_host_only_cookies_are_removed_but_domain_cookies_work():
    calls = []
    def handler(request):
        calls.append(request)
        return httpx.Response(302, headers=[("location", "https://child.example.test/end"), ("set-cookie", "host_only=secret; Path=/"), ("set-cookie", "shared=allowed; Domain=example.test; Path=/")]) if len(calls) == 1 else httpx.Response(200)
    await HttpReplayService(transport=httpx.MockTransport(handler)).send(RepeaterRequest(url="https://example.test/start", follow_redirects=True, headers={"Authorization": "Bearer secret", "Proxy-Authorization": "Basic secret", "X-API-Key": "private", "Cookie": "supplied=private"}))
    assert calls[1].headers["host"] == "child.example.test"
    for name in ("authorization", "proxy-authorization", "x-api-key"):
        assert name not in calls[1].headers
    assert calls[1].headers.get("cookie") == "shared=allowed"


@pytest.mark.asyncio
async def test_secure_cookies_do_not_cross_a_downgrade_and_paths_are_respected():
    calls = []
    def handler(request):
        calls.append(request)
        return httpx.Response(302, headers=[("location", "http://example.test/other"), ("set-cookie", "secure=secret; Secure; Path=/"), ("set-cookie", "restricted=value; Path=/private")]) if len(calls) == 1 else httpx.Response(200)
    await HttpReplayService(transport=httpx.MockTransport(handler)).send(RepeaterRequest(url="https://example.test/start", follow_redirects=True))
    assert "cookie" not in calls[1].headers


@pytest.mark.asyncio
async def test_every_destination_is_checked_before_network_access():
    calls = []
    def handler(request):
        calls.append(str(request.url))
        return httpx.Response(302, headers={"location": "https://outside.test/private"}, text="blocked redirect response")
    result = await HttpReplayService(transport=httpx.MockTransport(handler)).send(RepeaterRequest(url="https://example.test/start", follow_redirects=True), allow_url=lambda url: urlsplit(url).hostname == "example.test")
    assert calls == ["https://example.test/start"]
    assert result.redirect_status == "blocked" and result.body == "blocked redirect response"
    assert result.redirect_url == "https://outside.test/private"


@pytest.mark.asyncio
async def test_loops_and_hop_limits_keep_the_last_response_and_allow_a_higher_limit():
    calls = []
    def loop(request):
        calls.append(request.url.path)
        return httpx.Response(302, headers={"location": "/b" if request.url.path == "/a" else "/a"}, text=request.url.path)
    result = await HttpReplayService(transport=httpx.MockTransport(loop)).send(RepeaterRequest(url="https://example.test/a", follow_redirects=True))
    assert calls == ["/a", "/b"] and result.redirect_status == "loop" and result.body == "/b"
    calls.clear()
    def chain(request):
        calls.append(request.url.path)
        number = int(request.url.path[1:])
        return httpx.Response(302, headers={"location": f"/{number + 1}"}) if number < 2 else httpx.Response(200, text="end")
    service = HttpReplayService(transport=httpx.MockTransport(chain))
    limited = await service.send(RepeaterRequest(url="https://example.test/0", follow_redirects=True, max_redirects=1))
    assert calls == ["/0", "/1"] and limited.redirect_status == "limit"
    resumed = await service.send(limited.redirect_request.model_copy(update={"max_redirects": 3}))
    assert resumed.body == "end" and calls == ["/0", "/1", "/2"]


@pytest.mark.asyncio
async def test_a_cookie_changing_same_url_redirect_is_not_mistaken_for_a_loop():
    calls = []
    def handler(request):
        calls.append(request)
        return httpx.Response(200, text="signed in") if request.headers.get("cookie") == "logged_in=yes" else httpx.Response(302, headers={"location": "/login", "set-cookie": "logged_in=yes; Path=/"})
    result = await HttpReplayService(transport=httpx.MockTransport(handler)).send(RepeaterRequest(url="https://example.test/login", follow_redirects=True))
    assert result.body == "signed in" and len(calls) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("location", [None, "", "http://[", "file:///private", "https://user:password@example.test/path", "bad\r\nvalue"])
async def test_invalid_redirects_keep_the_original_status_headers_and_body(location):
    result = await HttpReplayService(transport=httpx.MockTransport(lambda _: httpx.Response(302, headers={} if location is None else {"location": location}, text="inspect me"))).send(RepeaterRequest(url="https://example.test/start", follow_redirects=True))
    assert result.status_code == 302 and result.body == "inspect me" and result.redirect_status == "invalid"
    assert result.redirect_request is None


@pytest.mark.asyncio
async def test_redirect_failures_retain_the_last_successful_exchange():
    def handler(request):
        if request.url.path == "/end": raise httpx.ConnectError("Target unavailable", request=request)
        return httpx.Response(302, headers={"location": "/end"}, text="last response")
    result = await HttpReplayService(transport=httpx.MockTransport(handler)).send(RepeaterRequest(url="https://example.test/start", follow_redirects=True))
    assert result.body == "last response" and result.redirect_status == "error"
    assert result.redirect_request.url.endswith("/end") and "Target unavailable" in result.redirect_message


@pytest.mark.asyncio
async def test_streamed_bodies_stop_reading_at_the_response_limit():
    class LargeBody(httpx.AsyncByteStream):
        consumed = 0
        closed = False
        async def __aiter__(self):
            for _ in range(1000):
                self.consumed += 1
                yield b"x" * 65536
        async def aclose(self): self.closed = True
    stream = LargeBody()
    result = await HttpReplayService(transport=httpx.MockTransport(lambda _: httpx.Response(200, stream=stream))).send(RepeaterRequest(url="https://example.test/large"))
    assert len(result.body) == 2_000_000 and result.body_truncated
    assert stream.consumed < 33 and stream.closed


def test_api_redirect_scope_and_option_validation(tmp_path):
    store = ProjectStore(tmp_path)
    project = store.create(ProjectCreate(name="Redirect fixture", target="https://example.test"))
    calls = []
    def handler(request):
        calls.append(str(request.url))
        return httpx.Response(302, headers={"location": "https://outside.test/private"}, text="retain the redirect")
    app = FastAPI(); app.include_router(router, prefix="/api/v1")
    app.dependency_overrides[get_project_store] = lambda: store
    app.dependency_overrides[get_replay_service] = lambda: HttpReplayService(transport=httpx.MockTransport(handler))
    with TestClient(app) as client:
        route = f"/api/v1/projects/{project.id}/repeater/send"
        result = client.post(route, json={"url": "https://example.test/start", "follow_redirects": True})
        assert result.status_code == 200 and result.json()["redirect_status"] == "blocked"
        assert calls == ["https://example.test/start"]
        assert client.post(route, json=result.json()["redirect_request"]).status_code == 403
        for limit in (0, 21): assert client.post(route, json={"url": "https://example.test/", "max_redirects": limit}).status_code == 422
        assert client.post(route, json={"url": "http://["}).status_code == 422
        assert client.post(route, json={"url": "https://user:password@example.test/"}).status_code == 422


@pytest.mark.asyncio
async def test_a_chain_has_one_total_timeout_and_keeps_its_last_redirect():
    async def handler(request):
        if request.url.path == "/slow": await asyncio.sleep(2)
        return httpx.Response(302, headers={"location": "/slow"}, text="before timeout")
    result = await HttpReplayService(transport=httpx.MockTransport(handler)).send(RepeaterRequest(url="https://example.test/start", follow_redirects=True, timeout_seconds=1))
    assert result.redirect_status == "error" and result.body == "before timeout"
    assert "timed out" in result.redirect_message


@pytest.mark.asyncio
async def test_intermediate_response_bodies_share_a_bounded_history_budget():
    def handler(request):
        number = int(request.url.path[1:])
        return httpx.Response(302, headers={"location": f"/{number + 1}"}, content=b"x" * 2_100_000) if number < 2 else httpx.Response(200, text="final body")
    result = await HttpReplayService(transport=httpx.MockTransport(handler)).send(RepeaterRequest(url="https://example.test/0", follow_redirects=True))
    assert result.body == "final body" and len(result.history) == 2
    assert sum(len(hop.body.encode()) for hop in result.history) <= 2_000_000
    assert all(hop.body_truncated for hop in result.history)


@pytest.mark.asyncio
async def test_the_current_redirect_body_remains_available_when_history_is_full():
    def handler(request):
        number = int(request.url.path[1:])
        return httpx.Response(302, headers={"location": f"/{number + 1}"}, text="x" * 2_000_000 if number == 0 else "last redirect body")
    result = await HttpReplayService(transport=httpx.MockTransport(handler)).send(RepeaterRequest(url="https://example.test/0", follow_redirects=True, max_redirects=1))
    assert result.redirect_status == "limit" and result.body == "last redirect body"
    assert len(result.history[0].body) == 2_000_000


@pytest.mark.asyncio
async def test_real_http_requests_follow_manually_and_automatically_with_cookie_continuity():
    calls = []
    class Target(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(self, *_args): pass
        def do_POST(self): self.do_GET()
        def do_GET(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            calls.append((self.command, self.path, self.headers.get("Cookie", ""), body))
            if self.path == "/start": status, location, cookie, data = 302, "/middle", "first=one; Path=/", b"start response"
            elif self.path == "/middle": status, location, cookie, data = 303, "/end", "second=two; Path=/", b"middle response"
            else: status, location, cookie, data = 200, None, None, json.dumps({"method": self.command, "cookies": self.headers.get("Cookie", "")}).encode()
            self.send_response(status)
            if location: self.send_header("Location", location)
            if cookie: self.send_header("Set-Cookie", cookie)
            self.send_header("Content-Type", "text/plain"); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Target)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    try:
        service = HttpReplayService()
        start = RepeaterRequest(url=f"http://127.0.0.1:{server.server_port}/start", method="POST", body="exact\r\nbody", headers={"Cookie": "supplied=keep"})
        first = await service.send(start)
        assert len(calls) == 1 and calls[0][3] == b"exact\r\nbody"
        middle = await service.send(first.redirect_request)
        final = await service.send(middle.redirect_request)
        assert final.status_code == 200 and [call[0] for call in calls] == ["POST", "GET", "GET"]
        for cookie in ("supplied=keep", "first=one", "second=two"): assert cookie in json.loads(final.body)["cookies"]
        automatic = await service.send(start.model_copy(update={"follow_redirects": True}))
        assert automatic.status_code == 200 and len(automatic.history) == 2
    finally:
        server.shutdown(); server.server_close(); thread.join(timeout=2)
