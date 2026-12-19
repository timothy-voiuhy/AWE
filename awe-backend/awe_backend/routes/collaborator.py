"""Authenticated project inbox; provider ingestion is data import, never execution."""
from contextlib import contextmanager

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import JSONResponse

from ..collaborator import (Capacity, CollaboratorStore, Conflict, CorrelationInput, CorrelationUpdate,
                            EventBatch, EventReview, ImportedEvent, ProviderInput, ProviderUpdate, Retention)
from ..evidence_store import EvidenceStore
from ..projects import ProjectNotFoundError, ProjectStore
from ..schemas import EvidenceInput
from .dependencies import get_project_store, get_repository_factory

router = APIRouter(prefix='/projects/{project_id}/collaborator', tags=['collaborator'])


def store(project_id: str, projects: ProjectStore = Depends(get_project_store)):
    try:
        return CollaboratorStore(projects.project_dir(project_id))
    except ProjectNotFoundError as error:
        raise HTTPException(404, 'Project not found') from error


@contextmanager
def errors():
    try:
        yield
    except KeyError as error:
        raise HTTPException(404, 'Collaborator record not found in this project') from error
    except Conflict as error:
        raise HTTPException(409, str(error)) from error
    except Capacity as error:
        raise HTTPException(409, str(error)) from error


@router.get('/capabilities', summary='Read the versioned interaction adapter contract and inbox limits')
def capabilities(project_id: str, inbox=Depends(store)):
    return dict(format='awe-collaborator-events', version=1, mode='import', max_batch_events=200, max_batch_bytes=4194304,
                event_schema=ImportedEvent.model_json_schema(), correlation='Exact provider_id and external_reference, or explicit analyst assignment',
                protocols=['dns', 'http', 'https', 'smtp', 'tls', 'other'],
                attribution='Provider-supplied observations; interactions alone do not confirm a vulnerability')


@router.get('/status', summary='Read interaction counts, activity revision, storage and retention settings')
def status(project_id: str, inbox=Depends(store)):
    return inbox.status()


@router.get('/providers', summary='List configured import providers; no provider code is executed')
def providers(project_id: str, inbox=Depends(store)):
    return inbox.providers()


@router.post('/providers', status_code=201, summary='Register an interaction import provider')
def create_provider(project_id: str, payload: ProviderInput, inbox=Depends(store)):
    with errors():
        return inbox.save_provider(payload)


@router.put('/providers/{provider_id}', summary='Rename, describe, enable or disable an import provider with revision checking')
def update_provider(project_id: str, provider_id: str, payload: ProviderUpdate, inbox=Depends(store)):
    with errors():
        return inbox.save_provider(payload, provider_id)


@router.post('/providers/{provider_id}/interactions', summary='Atomically import normalized provider observations with idempotent external IDs')
def import_interactions(project_id: str, provider_id: str, payload: EventBatch, inbox=Depends(store)):
    with errors():
        return inbox.ingest(provider_id, payload)


@router.get('/correlations', summary='List explicit external references and their request or service network links')
def correlations(project_id: str, provider_id: str = Query('', max_length=64), inbox=Depends(store)):
    return inbox.correlations(provider_id)


def validate_links(project_id, payload, inbox, repositories):
    if payload.service_network_id:
        from ..graph_store import InvestigationNotFoundError
        from .stores import _graph_store
        try:
            row = _graph_store(inbox.directory).get(project_id, payload.service_network_id)
            if row.kind != 'service':
                raise InvestigationNotFoundError(payload.service_network_id)
        except InvestigationNotFoundError as error:
            raise HTTPException(422, 'Service network must belong to this project') from error
    if payload.capture_id:
        from bson import ObjectId
        from bson.errors import InvalidId
        from pymongo.errors import PyMongoError
        try:
            identifier = ObjectId(payload.capture_id)
        except InvalidId as error:
            raise HTTPException(422, 'Invalid capture ID') from error
        try:
            capture = repositories.traffic().find_one({'_id': identifier, 'project_id': project_id}, {'_id': 1})
        except PyMongoError as error:
            raise HTTPException(503, 'Capture storage is unavailable') from error
        if not capture:
            raise HTTPException(422, 'Capture must be explicitly attributed to this project')


@router.post('/correlations', status_code=201, summary='Register an exact external reference and optional project-owned source links')
def create_correlation(project_id: str, payload: CorrelationInput, inbox=Depends(store), repositories=Depends(get_repository_factory)):
    validate_links(project_id, payload, inbox, repositories)
    with errors():
        return inbox.save_correlation(payload)


@router.put('/correlations/{correlation_id}', summary='Update correlation source links and notes without changing its provider reference')
def update_correlation(project_id: str, correlation_id: str, payload: CorrelationUpdate, inbox=Depends(store), repositories=Depends(get_repository_factory)):
    validate_links(project_id, payload, inbox, repositories)
    with errors():
        return inbox.save_correlation(payload, correlation_id)


def filters(provider_id, protocol, review_status, correlation_id, search, unmatched):
    return dict(provider=provider_id, protocol=protocol, status=review_status, correlation=correlation_id, search=search, unmatched=unmatched)


@router.get('/interactions', summary='Search and page lightweight interaction rows; wire data is loaded separately')
def interactions(project_id: str, provider_id: str = Query('', max_length=64), protocol: str = Query('', pattern='^(dns|http|https|smtp|tls|other)?$'),
                 review_status: str = Query('', pattern='^(new|reviewed|dismissed)?$'), correlation_id: str = Query('', max_length=64),
                 search: str = Query('', max_length=300), unmatched: bool = False, page: int = Query(1, ge=1, le=10000),
                 page_size: int = Query(50, ge=1, le=200), inbox=Depends(store)):
    return inbox.listing(page, page_size, **filters(provider_id, protocol, review_status, correlation_id, search, unmatched))


@router.get('/export', summary='Export a bounded filtered page with original evidence, reviews, providers and correlations')
def export(project_id: str, provider_id: str = Query('', max_length=64), protocol: str = Query('', pattern='^(dns|http|https|smtp|tls|other)?$'),
           review_status: str = Query('', pattern='^(new|reviewed|dismissed)?$'), correlation_id: str = Query('', max_length=64),
           search: str = Query('', max_length=300), unmatched: bool = False, page: int = Query(1, ge=1, le=10000),
           page_size: int = Query(50, ge=1, le=200), inbox=Depends(store)):
    data = inbox.listing(page, page_size, full=True, **filters(provider_id, protocol, review_status, correlation_id, search, unmatched))
    provider_ids = {item['provider_id'] for item in data['items']}
    correlation_ids = {item['correlation_id'] for item in data['items']}
    return JSONResponse(dict(format='awe-collaborator-export', version=1, project_id=project_id, **data,
                             providers=[p for p in inbox.providers() if p['id'] in provider_ids],
                             correlations=[c for c in inbox.correlations() if c['id'] in correlation_ids]),
                        headers={'Cache-Control': 'no-store', 'Content-Disposition': 'attachment; filename="collaborator-interactions.json"'})


@router.get('/interactions/{interaction_id}', summary='Inspect original imported interaction evidence and explicit attribution')
def interaction(project_id: str, interaction_id: str, inbox=Depends(store)):
    with errors():
        return inbox.get(interaction_id)


@router.patch('/interactions/{interaction_id}', summary='Save review notes and explicit correlation with revision checking')
def review(project_id: str, interaction_id: str, payload: EventReview, inbox=Depends(store)):
    with errors():
        return inbox.review(interaction_id, payload)


@router.post('/interactions/{interaction_id}/evidence', status_code=201, summary='Save or refresh a provider observation as project evidence')
def evidence(project_id: str, interaction_id: str, inbox=Depends(store)):
    with errors():
        item = inbox.get(interaction_id)
    source = item['correlation'] or {}
    return EvidenceStore(inbox.directory).upsert_source(project_id, EvidenceInput(
        title=item['summary'] or f"{item['protocol'].upper()} interaction", summary='Imported provider observation; requires analyst interpretation.',
        kind='http' if item['protocol'] in {'http', 'https'} else 'manual', source_type='collaborator', source_id=item['id'],
        investigation_id=source.get('service_network_id', ''), tags=['collaborator', item['protocol'], 'imported'], data=item))


@router.put('/settings', summary='Set inbox retention eligibility; records are removed only by explicit pruning')
def settings(project_id: str, payload: Retention, inbox=Depends(store)):
    with errors():
        return inbox.configure(payload)


@router.delete('/expired', summary='Permanently remove imports older than the configured retention period by receipt time')
def prune_expired(project_id: str, expected_revision: int = Query(ge=1), inbox=Depends(store)):
    with errors():
        return inbox.prune(expected_revision)


@router.delete('/interactions/{interaction_id}', status_code=204, summary='Permanently delete one interaction with revision checking')
def delete_interaction(project_id: str, interaction_id: str, expected_revision: int = Query(ge=1), inbox=Depends(store)):
    with errors():
        inbox.delete(interaction_id, expected_revision)
