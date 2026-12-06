"""Authenticated project system-modeling documents and editable transfers."""
from contextlib import contextmanager
import json
from urllib.parse import quote
from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Response, UploadFile
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from ..model_schemas import ModelInput, ModelUpdate, ModelCopy, ModelRevision, MAX_MODEL_BYTES
from ..models_store import ModelStore, ModelError, ModelNotFound, ModelConflict
from ..projects import ProjectStore, ProjectNotFoundError
from .dependencies import get_project_store

router = APIRouter(prefix='/projects/{project_id}/models', tags=['models'])
@contextmanager
def errors():
    try: yield
    except (ModelNotFound, ProjectNotFoundError) as error: raise HTTPException(404, str(error) or 'Model not found') from error
    except ModelConflict as error: raise HTTPException(409, str(error)) from error
    except (ModelError, ValueError, TypeError) as error: raise HTTPException(400, str(error)) from error
    except OSError as error: raise HTTPException(503, 'Model storage is unavailable. Your local recovery draft has not been discarded.') from error

def models(project_id: str, projects: ProjectStore = Depends(get_project_store)):
    with errors(): return ModelStore(projects.project_dir(project_id))

@router.get('')
def list_models(q: str = Query(default='', max_length=1000), store: ModelStore = Depends(models)):
    with errors(): return store.list(q)

@router.post('', status_code=201)
def create(payload: ModelInput, store: ModelStore = Depends(models)):
    with errors(): return store.create(payload)

@router.post('/import', status_code=201)
async def import_model(upload: UploadFile = File(...), folder: str = Form(default=''), store: ModelStore = Depends(models)):
    try:
        raw = bytearray()
        while chunk := await upload.read(1024 * 1024):
            raw.extend(chunk)
            if len(raw) > MAX_MODEL_BYTES + 50000: raise HTTPException(413, 'Model imports are limited to 10 MiB')
    finally: await upload.close()
    with errors():
        data = json.loads(raw.decode('utf-8-sig'))
        if not isinstance(data, dict): raise ModelError('Import an AWE model or Excalidraw JSON document')
        if data.get('format') == 'awe-model' and data.get('version') == 1:
            payload = ModelInput.model_validate({**data, 'folder':folder or data.get('folder', '')})
        elif data.get('type') == 'excalidraw':
            title = (upload.filename or 'Imported diagram').rsplit('.', 1)[0][:160]
            payload = ModelInput(title=title, folder=folder, scene=data)
        else: raise ModelError('This is not an AWE model or Excalidraw scene. Draw.io XML needs conversion before import.')
        return await run_in_threadpool(store.create, payload)

@router.get('/{model_id}')
def get(model_id: str, trashed: bool = False, store: ModelStore = Depends(models)):
    with errors(): return store.get(model_id, trashed)

@router.put('/{model_id}')
def update(model_id: str, payload: ModelUpdate, store: ModelStore = Depends(models)):
    with errors(): return store.update(model_id, payload)

@router.delete('/{model_id}', status_code=204)
def trash(model_id: str, revision: str, store: ModelStore = Depends(models)):
    with errors(): store.trash(model_id, revision)
    return Response(status_code=204)

@router.post('/{model_id}/restore')
def restore(model_id: str, payload: ModelRevision, store: ModelStore = Depends(models)):
    with errors(): return store.restore(model_id, payload.expected_revision)

@router.post('/{model_id}/duplicate', status_code=201)
def duplicate(model_id: str, payload: ModelCopy | None = None, store: ModelStore = Depends(models)):
    with errors(): return store.duplicate(model_id, payload.model_dump(exclude_none=True) if payload else None)

@router.get('/{model_id}/versions')
def versions(model_id: str, store: ModelStore = Depends(models)):
    with errors(): return store.versions(model_id)

@router.get('/{model_id}/versions/{revision}')
def version(model_id: str, revision: str, store: ModelStore = Depends(models)):
    with errors(): return store.version(model_id, revision)

@router.post('/{model_id}/versions/{revision}/restore')
def restore_version(model_id: str, revision: str, payload: ModelRevision, store: ModelStore = Depends(models)):
    with errors(): return store.restore_version(model_id, revision, payload.expected_revision)

@router.get('/{model_id}/export')
def export(model_id: str, store: ModelStore = Depends(models)):
    with errors():
        record = store.get(model_id, True)
        return JSONResponse(record, headers={'Content-Disposition':f"attachment; filename*=UTF-8''{quote(record['title'], safe='')}.awe-model.json", 'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff'})
