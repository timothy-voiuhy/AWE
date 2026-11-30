"""Authenticated, global proxy operations. IPC calls run in FastAPI's threadpool."""
from bson import ObjectId
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from pymongo.errors import PyMongoError

from ..config import Settings, get_settings
from ..repositories import LegacyRepositoryFactory
from ..testing_services import ProxyControlService
from .dependencies import get_repository_factory
from .traffic_helpers import _traffic_entry, _traffic_summary

router = APIRouter(prefix="/proxy", tags=["proxy"])


def _call(connection_settings: Settings, action: str, **payload):
    try:
        control = ProxyControlService(connection_settings.legacy_src_dir, connection_settings.proxy_control_host, connection_settings.proxy_control_port)
        return control.command(action, **payload)
    except ValueError as exc:
        if "Unknown action:" in str(exc):
            raise HTTPException(503, "Restart the proxy to enable the console") from None
        raise HTTPException(400, str(exc)) from None
    except (OSError, ConnectionError) as exc:
        raise HTTPException(503, "AWE proxy is unavailable") from exc


@router.get("/status")
def status(settings: Settings = Depends(get_settings)) -> dict:
    try:
        return {"online": True, **_call(settings, "get_status")}
    except HTTPException as exc:
        return {"online": False, "error": exc.detail, "settings": None, "stats": {}}


@router.patch("/settings")
def update_settings(payload: dict, settings: Settings = Depends(get_settings)) -> dict:
    return {"online": True, **_call(settings, "update_settings", settings=payload)}


@router.get("/logs")
def logs(after: int = Query(0, ge=0), session_id: str = Query("", max_length=64),
         limit: int = Query(500, ge=1, le=500), settings: Settings = Depends(get_settings)) -> dict:
    return _call(settings, "get_logs", after=after, session_id=session_id, limit=limit)


@router.get("/pending")
def pending(settings: Settings = Depends(get_settings)) -> list[dict]:
    return _call(settings, "get_pending_intercept")


class InterceptDecision(BaseModel):
    decision: str = Field(pattern="^(forward|drop)$")
    unchanged: bool = True
    headers: list[tuple[str, str]] = Field(default_factory=list)
    body_b64: str = ""


@router.post("/pending/{request_id}")
def resolve(request_id: str, payload: InterceptDecision, settings: Settings = Depends(get_settings)) -> dict:
    _call(settings, "resolve_intercept", req_id=request_id, **payload.model_dump())
    return {"resolved": True}


@router.get("/activity")
def activity(limit: int = Query(200, ge=1, le=500), project_id: str = Query("", max_length=200),
             factory: LegacyRepositoryFactory = Depends(get_repository_factory)) -> list[dict]:
    query = {"project_id": None if project_id == "unassigned" else project_id} if project_id else {}
    projection = {"request.body": 0, "request.headers": 0, "response.body": 0, "response.headers": 0}
    try:
        docs = factory.traffic().find(query, projection).sort("timestamp", -1).limit(limit)
        return [{**_traffic_summary(doc).model_dump(), "project_id": doc.get("project_id")} for doc in docs]
    except PyMongoError as exc:
        raise HTTPException(503, "Captured traffic database is unavailable") from exc


@router.get("/activity/{traffic_id}")
def activity_detail(traffic_id: str, factory: LegacyRepositoryFactory = Depends(get_repository_factory)) -> dict:
    if not ObjectId.is_valid(traffic_id):
        raise HTTPException(404, "Capture not found")
    try:
        doc = factory.traffic().find_one({"_id": ObjectId(traffic_id)})
    except PyMongoError as exc:
        raise HTTPException(503, "Captured traffic database is unavailable") from exc
    if doc is None:
        raise HTTPException(404, "Capture not found")
    return {**_traffic_entry(doc).model_dump(), "project_id": doc.get("project_id")}
