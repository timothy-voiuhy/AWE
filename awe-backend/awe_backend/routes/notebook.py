"""Authenticated project notebook routes; filesystem content remains project-local."""
from contextlib import contextmanager
import shutil

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Response, UploadFile
from fastapi.responses import FileResponse
from starlette.background import BackgroundTask
from starlette.concurrency import run_in_threadpool

from ..notebook import MAX_CONTENT, MAX_UPLOAD, NotebookStore, NotebookError, NoteConflict, NoteNotFound
from ..notebook_schemas import DailyNote, FolderCreate, FolderMove, NoteCreate, NoteRestore, NoteUpdate, NoteClone, RevisionRestore, JsonAttachmentUpdate
from ..projects import ProjectNotFoundError, ProjectStore
from .dependencies import get_project_store

router = APIRouter(prefix='/projects/{project_id}/notebook', tags=['notebook'])


@contextmanager
def errors():
    try:
        yield
    except (ProjectNotFoundError, NoteNotFound) as error:
        raise HTTPException(404, str(error) or 'Note not found') from error
    except NoteConflict as error:
        raise HTTPException(409, str(error)) from error
    except (NotebookError, ValueError) as error:
        raise HTTPException(400, str(error)) from error
    except OSError as error:
        raise HTTPException(503, 'Notebook storage could not be accessed. Check free space and workspace permissions.') from error


def notebook(project_id: str, store: ProjectStore = Depends(get_project_store)):
    with errors():
        return NotebookStore(store.project_dir(project_id))


@router.get('')
def index(q: str = Query(default='', max_length=1000), store: NotebookStore = Depends(notebook)):
    with errors():
        return store.index(q)


@router.post('/notes', status_code=201)
def create_note(payload: NoteCreate, store: NotebookStore = Depends(notebook)):
    with errors():
        return store.create(payload)


@router.get('/notes/{note_id}')
def get_note(note_id: str, trashed: bool = False, store: NotebookStore = Depends(notebook)):
    with errors():
        return store.get(note_id, trashed)


@router.put('/notes/{note_id}')
def update_note(note_id: str, payload: NoteUpdate, store: NotebookStore = Depends(notebook)):
    with errors():
        return store.update(note_id, payload)


@router.delete('/notes/{note_id}', status_code=204)
def trash_note(note_id: str, revision: str, store: NotebookStore = Depends(notebook)):
    with errors():
        store.trash(note_id, revision)
    return Response(status_code=204)


@router.post('/notes/{note_id}/restore')
def restore_note(note_id: str, payload: NoteRestore, store: NotebookStore = Depends(notebook)):
    with errors():
        return store.restore(note_id, payload.title, payload.folder)


@router.post('/notes/{note_id}/duplicate', status_code=201)
def duplicate_note(note_id: str, payload: NoteClone | None = None, store: NotebookStore = Depends(notebook)):
    with errors():
        return store.duplicate(note_id, payload.title if payload else None, payload.folder if payload else None, payload.is_template if payload else None)


@router.get('/notes/{note_id}/versions')
def versions(note_id: str, store: NotebookStore = Depends(notebook)):
    with errors():
        return store.versions(note_id)


@router.get('/notes/{note_id}/versions/{revision}')
def version(note_id: str, revision: str, store: NotebookStore = Depends(notebook)):
    with errors():
        return store.version(note_id, revision)


@router.post('/notes/{note_id}/versions/{revision}/restore')
def restore_version(note_id: str, revision: str, payload: RevisionRestore, store: NotebookStore = Depends(notebook)):
    with errors():
        return store.restore_version(note_id, revision, payload.expected_revision)


@router.post('/folders', status_code=201)
def create_folder(payload: FolderCreate, store: NotebookStore = Depends(notebook)):
    with errors():
        return store.create_folder(payload.path)


@router.put('/folders')
def move_folder(payload: FolderMove, store: NotebookStore = Depends(notebook)):
    with errors():
        return store.move_folder(payload.path, payload.new_path)


@router.delete('/folders', status_code=204)
def delete_folder(path: str, include_notes: bool = False, store: NotebookStore = Depends(notebook)):
    with errors():
        store.delete_folder(path, include_notes)
    return Response(status_code=204)


@router.post('/daily')
def daily(payload: DailyNote, store: NotebookStore = Depends(notebook)):
    with errors():
        return store.daily(payload.date)


async def read_upload(upload, maximum):
    data = bytearray()
    try:
        while chunk := await upload.read(1024 * 1024):
            data.extend(chunk)
            if len(data) > maximum:
                raise HTTPException(413, 'File exceeds the notebook upload size limit')
        return bytes(data)
    finally:
        await upload.close()


@router.post('/import', status_code=201)
async def import_markdown(upload: UploadFile = File(...), folder: str = Form(default=''), store: NotebookStore = Depends(notebook)):
    with errors():
        raw = await read_upload(upload, MAX_UPLOAD if (upload.filename or '').lower().endswith('.json') else MAX_CONTENT)
        return await run_in_threadpool(store.import_markdown, upload.filename or 'Imported note.md', raw, folder)


@router.post('/attachments', status_code=201)
async def upload_attachment(upload: UploadFile = File(...), store: NotebookStore = Depends(notebook)):
    with errors():
        raw = await read_upload(upload, MAX_UPLOAD)
        return await run_in_threadpool(store.upload, upload.filename or 'Attachment', raw)


@router.get('/attachments/{attachment_id}/json')
def get_json_attachment(attachment_id: str, response: Response, store: NotebookStore = Depends(notebook)):
    with errors():
        response.headers['Cache-Control'] = 'private, no-store'
        return store.json_attachment(attachment_id)


@router.get('/attachments/{attachment_id}/metadata')
def attachment_metadata(attachment_id: str, response: Response, store: NotebookStore = Depends(notebook)):
    """Read the file revision and notes referencing an attachment before deletion."""
    with errors():
        response.headers['Cache-Control'] = 'private, no-store'
        return store.attachment_info(attachment_id)


@router.delete('/attachments/{attachment_id}', status_code=204)
def delete_attachment(attachment_id: str, revision: str = Query(pattern=r'^[a-f0-9]{64}$'), force: bool = False, store: NotebookStore = Depends(notebook)):
    """Permanently delete one attachment with its current revision. Referenced files require force=true; note content and history remain unchanged."""
    with errors():
        store.delete_attachment(attachment_id, revision, force)
    return Response(status_code=204)


@router.put('/attachments/{attachment_id}/json')
def update_json_attachment(attachment_id: str, payload: JsonAttachmentUpdate, store: NotebookStore = Depends(notebook)):
    with errors():
        return store.update_json_attachment(attachment_id, payload.content, payload.expected_revision)


@router.get('/attachments/{attachment_id}')
def attachment(attachment_id: str, download: bool = False, store: NotebookStore = Depends(notebook)):
    with errors():
        path, item = store.attachment(attachment_id)
        return FileResponse(path, filename=item['name'], media_type=item['media_type'],
                            content_disposition_type='inline' if not download and item['media_type'].startswith('image/') else 'attachment',
                            headers={'Cache-Control':'private, no-store', 'X-Content-Type-Options':'nosniff', 'Content-Security-Policy':"sandbox; default-src 'none'"})


@router.get('/export')
def export(note_id: str | None = None, store: NotebookStore = Depends(notebook)):
    with errors():
        path, name = store.export(note_id)
        return FileResponse(path, filename=name, media_type='text/markdown' if note_id else 'application/zip',
                            background=BackgroundTask(shutil.rmtree, path.parent, ignore_errors=True),
                            headers={'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff'})
