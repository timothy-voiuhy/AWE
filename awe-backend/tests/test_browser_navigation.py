from datetime import datetime, timezone
from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from awe_backend.browser import BrowserState
from awe_backend.projects import ProjectStore
from awe_backend.replay import HttpReplayService
from awe_backend.routes.browser import router
from awe_backend.routes.dependencies import get_browser_manager, get_project_store, get_replay_service
from awe_backend.routes.testing import router as tools_router
from awe_backend.routes.traffic_helpers import _host_in_project_scope
from awe_backend.schemas import ProjectCreate, ScopeConfig


@pytest.fixture
def browser_navigation(tmp_path):
    store = ProjectStore(tmp_path)
    project = store.create(ProjectCreate(name="Browser scope", target="https://example.test"))
    now = datetime.now(timezone.utc)
    state = BrowserState("tab", project.id, "about:blank", "New tab", 1280, 800, now, now)

    class Manager:
        def __init__(self):
            self.navigations = []

        def get(self, session_id):
            if session_id != state.id:
                raise KeyError(session_id)
            return SimpleNamespace(state=state)

        async def navigate(self, session_id, url):
            self.navigations.append((session_id, url))
            state.url = url
            return state

    manager = Manager()
    app = FastAPI()
    app.include_router(router, prefix="/api/v1")
    app.include_router(tools_router, prefix="/api/v1")
    app.dependency_overrides[get_project_store] = lambda: store
    app.dependency_overrides[get_browser_manager] = lambda: manager

    def no_replay_network(request):
        pytest.fail("An out-of-scope Repeater request must not reach the network")

    app.dependency_overrides[get_replay_service] = lambda: HttpReplayService(transport=httpx.MockTransport(no_replay_network))
    with TestClient(app) as client:
        yield client, store, project, manager


@pytest.mark.parametrize("explicit_exclusion", [False, True])
def test_browser_allows_outside_scope_without_expanding_scope_or_repeater_access(browser_navigation, explicit_exclusion):
    client, store, project, manager = browser_navigation
    if explicit_exclusion:
        store.put_scope(project.id, ScopeConfig.model_validate({"entries": [
            {"value": "google.com", "entry_type": "domain", "in_scope": False},
        ]}))
    before = store.get_scope(project.id).model_dump()
    url = "https://google.com/search?q=awe"
    route = f"/api/v1/projects/{project.id}/browser/sessions/tab/navigate"
    for _ in range(2):
        response = client.post(route, json={"url": url})
        assert response.status_code == 200
        assert response.json()["url"] == url
    assert manager.navigations == [("tab", url), ("tab", url)]
    assert store.get_scope(project.id).model_dump() == before
    assert store.get(project.id).target == "https://example.test"
    assert not _host_in_project_scope(url, project.target, store.get_scope(project.id))
    assert _host_in_project_scope("https://example.test/", project.target, store.get_scope(project.id))
    assert client.post(f"/api/v1/projects/{project.id}/repeater/send", json={"url": url}).status_code == 403


def test_browser_navigation_preserves_project_and_session_isolation(browser_navigation):
    client, store, project, manager = browser_navigation
    other = store.create(ProjectCreate(name="Other"))
    for project_id, session_id in [(other.id, "tab"), (project.id, "missing"), ("0000000000000000", "tab")]:
        response = client.post(f"/api/v1/projects/{project_id}/browser/sessions/{session_id}/navigate", json={"url": "https://google.com/"})
        assert response.status_code == 404
    assert manager.navigations == []


@pytest.mark.parametrize("url", [
    "file:///etc/passwd", "javascript:alert(1)", "data:text/html,test",
    "https://user:password@google.com/", "https://user@google.com/",
    "http://[", "http://", "https://google.com:bad/", "not a URL",
])
def test_browser_navigation_still_rejects_invalid_or_non_web_urls(browser_navigation, url):
    client, _, project, manager = browser_navigation
    response = client.post(f"/api/v1/projects/{project.id}/browser/sessions/tab/navigate", json={"url": url})
    assert response.status_code == 422
    assert manager.navigations == []
