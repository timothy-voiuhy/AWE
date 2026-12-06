from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from awe_backend.ai_service import AIService
from awe_backend.api import get_docker_operation_manager, get_project_store, get_repository_factory
from awe_backend.config import Settings
from awe_backend.main import create_app
from awe_backend.projects import ProjectStore
from awe_backend.routes.ai import resolve_ai_approval
from awe_backend.schemas import AIApprovalDecision, DockerOperation, ProjectCreate, ScanSession


def test_dashboard_counts_shared_execution_runs_in_their_own_projects(tmp_path):
    store = ProjectStore(tmp_path)
    first = store.create(ProjectCreate(name="First", target="example.test"))
    second = store.create(ProjectCreate(name="Second", target="other.test"))
    runs = [
        DockerOperation(id="active", kind="composite.example", status="running", result={"project_dir": str(store.project_dir(first.id))}),
        DockerOperation(id="queued", kind="tool.example", status="queued", result={"project_dir": str(store.project_dir(first.id))}),
        DockerOperation(id="finished", kind="tool.example", status="completed", result={"project_dir": str(store.project_dir(first.id))}),
        DockerOperation(id="other", kind="tool.example", status="cancelling", result={"project_dir": str(store.project_dir(second.id))}),
    ]
    app = create_app(Settings(auth_enabled=False, workspace_dir=tmp_path))
    app.dependency_overrides[get_project_store] = lambda: store
    app.dependency_overrides[get_repository_factory] = lambda: lambda _: SimpleNamespace(dashboard_metrics=lambda: {"active_sessions": 99})
    app.dependency_overrides[get_docker_operation_manager] = lambda: SimpleNamespace(recent_tool_runs=lambda limit: runs)
    with TestClient(app) as client:
        response = client.get("/api/v1/dashboard")
        assert response.status_code == 200
        dashboard = response.json()
        assert dashboard["active_runs"] == 3
        assert {item["id"]: item["active_runs"] for item in dashboard["projects"]} == {first.id: 2, second.id: 1}


def test_api_has_no_standalone_pipeline_execution_surface(tmp_path):
    app = create_app(Settings(auth_enabled=False, workspace_dir=tmp_path))
    paths = app.openapi()["paths"]
    assert not any("pipeline" in path for path in paths)
    assert "/api/v1/projects/{project_id}/transforms" in paths
    assert "/api/v1/projects/{project_id}/transforms/{job_id}/resume" in paths
    assert "/api/v1/projects/{project_id}/sessions" in paths
    assert "/api/v1/projects/{project_id}/sessions/{session_id}/tool-runs" in paths


def test_session_history_reads_old_and_new_names_without_rewriting_records():
    common = {"id": "old", "target": "example.test", "status": "completed", "started_at": "2026-11-30T12:00:00Z"}
    legacy = {**common, "pipeline_key": "quick_recon", "pipeline_name": "Quick Recon"}
    current = {**common, "source_key": "transform:example", "name": "Example transform"}
    assert ScanSession.model_validate(legacy).name == "Quick Recon"
    assert ScanSession.model_validate(current).name == "Example transform"
    assert "pipeline_key" not in ScanSession.model_validate(legacy).model_dump()
    assert legacy["pipeline_name"] == "Quick Recon"


def test_ai_cannot_launch_removed_actions_or_approve_a_saved_execution(tmp_path):
    service = AIService(tmp_path)
    assert "start_pipeline" not in {item["function"]["name"] for item in service.tool_specs()}
    assert service.execute_tool("start_pipeline", {"pipeline_key": "quick_recon"}) == {"error": "Unknown tool: start_pipeline"}
    assert service.approvals() == []
    approval = service.request_approval("chat", "start_pipeline", {"pipeline_key": "quick_recon"})
    with pytest.raises(HTTPException) as error:
        resolve_ai_approval("project", approval["id"], AIApprovalDecision(decision="approve"), service=service)
    assert error.value.status_code == 410
    assert "Transforms" in error.value.detail
    assert service.approvals()[0]["status"] == "rejected"
