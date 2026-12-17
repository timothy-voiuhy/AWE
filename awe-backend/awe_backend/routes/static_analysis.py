"""Authenticated, project-scoped passive-analysis controls and evidence."""
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import JSONResponse

from ..config import Settings, get_settings
from ..evidence_store import EvidenceStore
from ..projects import ProjectNotFoundError
from ..schemas import EvidenceInput
from ..static_analysis.manager import analysis_manager
from ..static_analysis.models import AnalysisSettings, Review, RULE_IDS
from ..technology import TechnologyBatch

router = APIRouter(prefix='/projects/{project_id}/static-analysis', tags=['static-analysis'])


def manager(settings: Settings = Depends(get_settings)):
    return analysis_manager(settings)


def checked(service, project_id):
    try:
        return service.context(project_id)[0]
    except ProjectNotFoundError as error:
        raise HTTPException(404, 'Project not found') from error


@router.get('/status', summary='Read passive analysis status, coverage and rule metadata')
def status(project_id: str, service=Depends(manager)):
    checked(service, project_id)
    return service.status(project_id)


@router.get('/technology-providers', summary='Describe the passive detector and registered technology-producing transforms')
def technology_providers(project_id: str, service=Depends(manager)):
    checked(service, project_id)
    from ..static_analysis.technology import BUILTIN_SIGNATURES, PACK_VERSION, SUPPORTED_FIELDS
    from .transform_catalog import _graph_transforms
    transforms = _graph_transforms(service.settings, service.projects.project_dir(project_id))
    return dict(contract='awe-technology-observation', version=1, passive_provider=dict(id='awe-passive', signature_pack=PACK_VERSION,
                technologies=len(BUILTIN_SIGNATURES), supported_fields=SUPPORTED_FIELDS, unavailable_fields=['runtime JavaScript values', 'DNS lookups', 'live DOM']),
                transforms=[dict(id=t.id, tool_key=t.tool_key, name=t.display_name, mode=t.mode, output_types=t.output_types) for t in transforms if {'tech', 'technology'} & set(t.output_types)],
                input_shapes=['TechnologyObservation', 'httpx/WhatWeb technologies arrays', 'typed technology transform outputs'])


@router.get('/technology-outputs', summary='Page durable, provider-attributed technology outputs')
def technology_outputs(project_id: str, page: int = Query(1, ge=1), page_size: int = Query(100, ge=1, le=200), service=Depends(manager)):
    return checked(service, project_id).technology_outputs(page, page_size)


@router.post('/technology-outputs', summary='Ingest bounded technology observations from a user tool without executing it')
def ingest_technology_outputs(project_id: str, payload: TechnologyBatch, service=Depends(manager)):
    try:
        changed = checked(service, project_id).ingest_technologies(payload)
        return dict(changed=changed, received=len(payload.observations), source=payload.source, source_id=payload.source_id)
    except ValueError as error:
        raise HTTPException(422, str(error)) from error


@router.put('/settings', summary='Configure passive processing, limits and enabled rules')
def settings(project_id: str, payload: AnalysisSettings, service=Depends(manager)):
    if set(payload.disabled_rules) - RULE_IDS:
        raise HTTPException(422, 'Unknown analysis rule')
    payload.disabled_rules = sorted(set(payload.disabled_rules))
    checked(service, project_id).configure(payload)
    return service.status(project_id)


@router.post('/reanalyze', summary='Restart the capture pass while preserving matching analyst reviews')
def reanalyze(project_id: str, service=Depends(manager)):
    checked(service, project_id).reset()
    return service.status(project_id)


@router.delete('/findings', summary='Clear saved analysis and pause processing; retain captured traffic')
def clear(project_id: str, service=Depends(manager)):
    checked(service, project_id).reset(clear=True)
    return service.status(project_id)


@router.get('/findings', summary='Page and filter current-scope passive observations')
def findings(project_id: str, search: str = Query('', max_length=300), category: str = Query('', max_length=40),
             status: str = Query('', pattern='^(new|reviewed|dismissed)?$'), confidence: str = Query('', pattern='^(high|medium|low)?$'),
             kind: str = Query('', max_length=80), page: int = Query(1, ge=1, le=10000), page_size: int = Query(50, ge=1, le=100), service=Depends(manager)):
    return checked(service, project_id).listing(search=search, category=category, status=status, confidence=confidence, kind=kind, page=page, page_size=page_size)


@router.get('/export', summary='Export observations and notes with original captured values for a category or type')
def export(project_id: str, category: str = Query('', max_length=40), kind: str = Query('', max_length=80), service=Depends(manager)):
    data = checked(service, project_id).listing(category=category, kind=kind, export=True)
    return JSONResponse(dict(format='awe-static-analysis', version=1, project_id=project_id, passive_only=True, **data),
                        headers={'Content-Disposition': 'attachment; filename="static-analysis.json"', 'Cache-Control': 'no-store'})


@router.get('/findings/{identifier}', summary='Inspect an observation and bounded capture-linked evidence')
def finding(project_id: str, identifier: str, service=Depends(manager)):
    try:
        return checked(service, project_id).get(identifier)
    except KeyError as error:
        raise HTTPException(404, 'Observation not found in current scope and analysis generation') from error


@router.patch('/findings/{identifier}', summary='Save review status and analyst notes')
def review(project_id: str, identifier: str, payload: Review, service=Depends(manager)):
    try:
        return checked(service, project_id).review(identifier, payload)
    except KeyError as error:
        raise HTTPException(404, 'Observation not found') from error


@router.post('/findings/{identifier}/evidence', status_code=201, summary='Save or refresh an observation in project evidence')
def evidence(project_id: str, identifier: str, service=Depends(manager)):
    item = finding(project_id, identifier, service)
    return EvidenceStore(service.projects.project_dir(project_id)).upsert_source(project_id, EvidenceInput(
        title=item['title'], summary=item['description'], kind='finding', source_type='static-analysis', source_id=identifier,
        tags=['passive', item['rule_id'], item['confidence']], data=item))
