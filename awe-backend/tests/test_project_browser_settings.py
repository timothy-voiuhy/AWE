from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from awe_backend.projects import ProjectStore
from awe_backend.routes.dependencies import get_project_store
from awe_backend.routes.testing import router
from awe_backend.schemas import ProjectCreate


@pytest.fixture
def browser_settings(tmp_path: Path):
    store = ProjectStore(tmp_path)
    projects = [store.create(ProjectCreate(name=name)) for name in ("Alpha", "Beta")]
    app = FastAPI()
    app.include_router(router, prefix="/api/v1")
    app.dependency_overrides[get_project_store] = lambda: store
    with TestClient(app) as client:
        yield client, store, projects


def test_project_agents_are_isolated_persisted_and_can_inherit_or_use_chromium(browser_settings):
    client, store, (alpha, beta) = browser_settings
    route = lambda project: f"/api/v1/projects/{project.id}/settings"
    assert client.get(route(alpha)).json()["browser_user_agent"] is None
    for project, agent in ((alpha, "Alpha browser/1"), (beta, "Beta browser/1")):
        response = client.put(route(project), json={"browser_user_agent": agent})
        assert response.status_code == 200
        assert response.json()["browser_user_agent"] == agent
    restarted = ProjectStore(store.workspace_dir)
    assert restarted.get_settings(alpha.id)["browser_user_agent"] == "Alpha browser/1"
    assert restarted.get_settings(beta.id)["browser_user_agent"] == "Beta browser/1"
    assert client.put(route(alpha), json={"browser_user_agent": ""}).json()["browser_user_agent"] == ""
    assert client.put(route(alpha), json={"browser_user_agent": None}).json()["browser_user_agent"] is None
    assert client.get(route(beta)).json()["browser_user_agent"] == "Beta browser/1"


def test_execution_and_browser_saves_preserve_each_other_and_reject_missing_projects(browser_settings):
    client, _, (alpha, _) = browser_settings
    route = f"/api/v1/projects/{alpha.id}/settings"
    client.put(route, json={"default_threads": 47, "upstream_proxy": "http://localhost:9000"})
    saved = client.put(route, json={"browser_user_agent": "Project browser/1"}).json()
    assert saved["default_threads"] == 47
    assert saved["upstream_proxy"] == "http://localhost:9000"
    saved = client.put(route, json={"default_threads": 48}).json()
    assert saved["browser_user_agent"] == "Project browser/1"
    assert saved["default_threads"] == 48
    assert client.put("/api/v1/projects/0000000000000000/settings", json={"browser_user_agent": "No project"}).status_code == 404


@pytest.mark.parametrize("agent", ["bad\r\nHeader: injected", "bad\0agent", "bad\tvalue", "bad\x7fvalue", "x" * 513, 42, ["agent"]])
def test_invalid_project_agents_never_replace_saved_preferences(browser_settings, agent):
    client, _, (alpha, _) = browser_settings
    route = f"/api/v1/projects/{alpha.id}/settings"
    client.put(route, json={"browser_user_agent": "Valid browser/1"})
    assert client.put(route, json={"browser_user_agent": agent}).status_code == 422
    assert client.get(route).json()["browser_user_agent"] == "Valid browser/1"
