"""Authenticated project export/import and database backup/restore."""
import shutil
import threading
import secrets
from contextlib import contextmanager
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from pymongo.errors import PyMongoError
from starlette.background import BackgroundTask
from starlette.concurrency import run_in_threadpool

from ..backups import ACTIVE, LOCK, BackupError, BackupService
from ..config import Settings, get_settings
from ..projects import ProjectNotFoundError
from .dependencies import get_job_manager, get_intruder_job_manager, get_proxy_control, get_docker_operation_manager
from ..projects import ProjectStore

router = APIRouter()
_STATUS_LOCK = threading.Lock()
_ACTIVE = {}


@contextmanager
def operation(name):
    key = secrets.token_hex(8)
    with _STATUS_LOCK:
        _ACTIVE[key] = name
    try:
        yield
    finally:
        with _STATUS_LOCK:
            _ACTIVE.pop(key, None)


@router.get('/backups/status', tags=['backups'])
def backup_status():
    with _STATUS_LOCK:
        return {'busy': bool(_ACTIVE), 'operations': list(_ACTIVE.values())}



@contextmanager
def service(settings):
    backup = None
    try:
        backup = BackupService(settings)
        yield backup
    except ProjectNotFoundError as exc:
        raise HTTPException(404, 'Project not found') from exc
    except BackupError as exc:
        raise HTTPException(400, str(exc)) from exc
    except PyMongoError as exc:
        raise HTTPException(503, 'Database backup operation failed; check the database connection and available storage') from exc
    finally:
        if backup:
            backup.close()


def ensure_idle(settings, project_id=None):
    jobs = get_job_manager(settings)
    projects = [project_id] if project_id else [p.id for p in ProjectStore(settings.workspace_dir).list()]
    for pid in projects:
        if any(job.status in ACTIVE for job in jobs.list_for_project(pid)):
            raise HTTPException(409, 'Stop active project runs before exporting or restoring data')
    from ..session_service import session_service
    sessions = session_service().rows.values()
    if any(row.get('status') in ACTIVE and (project_id is None or row.get('project_id') == project_id) for row in sessions):
        raise HTTPException(409, 'Close live interactive sessions before exporting or restoring data')
    docker = get_docker_operation_manager(settings)
    for item in docker.recent_tool_runs(limit=1000):
        current = docker.get(item.id)
        destination = current.result.get('project_dir')
        if current.status in ACTIVE | {'cancelling'} and (project_id is None or not destination or Path(destination).name == project_id):
            raise HTTPException(409, 'Stop active Docker tool runs before exporting or restoring data')
    intruder = get_intruder_job_manager(settings)
    if any(job.status in ACTIVE | {'cancelling'} for pid in projects for job in intruder.list(pid)):
        raise HTTPException(409, 'Stop active Intruder jobs before exporting or restoring data')


@router.get('/projects/{project_id}/export', tags=['backups'])
def export_project(project_id: str, settings: Settings = Depends(get_settings)):
    ensure_idle(settings, project_id)
    with service(settings) as backup:
        archive, _ = backup.export(project_id=project_id)
        return FileResponse(archive, media_type='application/zip', filename=f'awe-project-{project_id}.awe.zip',
                            background=BackgroundTask(shutil.rmtree, archive.parent, ignore_errors=True),
                            headers={'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'})


@router.get('/database/backup', tags=['backups'])
def export_database(database: str = 'all', settings: Settings = Depends(get_settings)):
    ensure_idle(settings)
    with service(settings) as backup:
        archive, _ = backup.export(database=database)
        return FileResponse(archive, media_type='application/zip', filename='awe-database-backup.awe.zip',
                            background=BackgroundTask(shutil.rmtree, archive.parent, ignore_errors=True),
                            headers={'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'})


@router.post('/backups/inspect', tags=['backups'])
async def inspect_backup(upload: UploadFile = File(...), settings: Settings = Depends(get_settings)):
    with service(settings) as backup:
        token, directory = backup.allocate()
        try:
            size = 0
            with (directory / 'upload.zip').open('wb') as output:
                while chunk := await upload.read(1024 * 1024):
                    size += len(chunk)
                    if size > settings.backup_max_upload_bytes:
                        raise HTTPException(413, 'Backup exceeds the configured upload size limit')
                    output.write(chunk)
            return await run_in_threadpool(backup.validate, token)
        except BaseException:
            shutil.rmtree(directory, ignore_errors=True)
            raise
        finally:
            await upload.close()


class ImportProject(BaseModel):
    token: str
    name: str = Field(default='', max_length=200)


class RestoreDatabase(BaseModel):
    token: str
    replace: bool = False
    confirmation: str = ''


@router.post('/projects/import', status_code=201, tags=['backups'])
def import_project(payload: ImportProject, settings: Settings = Depends(get_settings)):
    with operation('Importing project'), service(settings) as backup:
        return backup.import_project(payload.token, payload.name)


@router.post('/database/restore', tags=['backups'])
def restore_database(payload: RestoreDatabase, settings: Settings = Depends(get_settings)):
    with operation('Restoring databases'), LOCK:
        ensure_idle(settings)
        with service(settings) as backup, backup.exclusive():
            # Check approval and archive validity before interrupting browsers.
            preview = backup.preview(payload.token)
            if preview['kind'] != 'database':
                raise HTTPException(400, 'Select a database backup')
            if preview['conflicts'] and (not payload.replace or payload.confirmation != 'RESTORE'):
                raise HTTPException(400, 'Existing databases require replacement approval and typing RESTORE')
            control = get_proxy_control(settings) if settings.browser_proxy_enabled else None
            try:
                if control and not control._client._rpc({'action': 'maintenance', 'enabled': True}).get('ok'):
                    raise HTTPException(503, 'Could not pause proxy capture safely; restart the proxy before restoring')
                return backup.restore_database(payload.token, payload.replace, payload.confirmation)
            finally:
                if control:
                    control._client._rpc({'action': 'maintenance', 'enabled': False})


@router.get('/backups/{token}', tags=['backups'])
def preview_backup(token: str, settings: Settings = Depends(get_settings)):
    with service(settings) as backup:
        return backup.preview(token)


@router.delete('/backups/{token}', status_code=204, tags=['backups'])
def discard_upload(token: str, settings: Settings = Depends(get_settings)):
    with LOCK, service(settings) as backup, backup.exclusive():
        directory = backup.directory(token)
        if (directory / 'recovery.json').exists():
            raise HTTPException(409, 'Recovery information is retained for an interrupted restore; inspect it before discarding')
        shutil.rmtree(directory)
