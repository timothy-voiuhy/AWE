import asyncio

import httpx

from awe_backend.schemas import IntruderRequest
from awe_backend.testing_services import IntruderService


def test_results_keep_the_actual_request_method_headers_and_generated_body(monkeypatch):
    original_client = httpx.AsyncClient
    sent = []

    def respond(request):
        sent.append(request)
        return httpx.Response(200, headers={"Content-Type": "application/json"}, json={"ok": True})

    monkeypatch.setattr(httpx, "AsyncClient", lambda **options: original_client(transport=httpx.MockTransport(respond), **options))
    request = IntruderRequest(method="POST", url="https://example.test/api", headers={"Content-Type": "application/json", "Authorization": "Bearer fixture"}, body='{"name":"§payload§"}', payloads=["研究者"])
    result = asyncio.run(IntruderService().run(request))[0]
    assert result.request_method == "POST"
    assert result.request_headers == dict(sent[0].headers)
    assert result.request_headers["authorization"] == "Bearer fixture"
    assert result.request_headers["content-length"] == str(len(result.request_body.encode()))
    assert result.request_body == '{"name":"研究者"}'
    assert result.response_headers["content-type"] == "application/json"


def test_failed_results_also_keep_the_outgoing_request(monkeypatch):
    original_client = httpx.AsyncClient

    def respond(request):
        raise httpx.ConnectError("fixture offline", request=request)

    monkeypatch.setattr(httpx, "AsyncClient", lambda **options: original_client(transport=httpx.MockTransport(respond), **options))
    request = IntruderRequest(method="PUT", url="https://example.test/§payload§", headers={"X-Test": "kept"}, payloads=["one"])
    result = asyncio.run(IntruderService().run(request))[0]
    assert result.status_code == 0
    assert result.request_method == "PUT"
    assert result.request_headers["x-test"] == "kept"
    assert result.request_url == "https://example.test/one"
