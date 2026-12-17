"""Project-local service graph management and passive ingestion."""
from datetime import datetime, timezone
import hashlib
import secrets
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import JSONResponse

from ..graph_store import GraphRevisionError, InvestigationNotFoundError
from ..projects import ProjectNotFoundError, ProjectStore
from ..repositories import LegacyRepositoryFactory
from ..schemas import GraphEntity, GraphInvestigation, GraphRelationship, ServiceMembership
from ..selection import selection_entities
from ..service_networks import (
    HOST_KINDS, ServiceMembersInput, ServiceNetworkDocument, ServiceNetworkIngest,
    ServiceNetworkInput, ServiceNetworkUpdate, ServiceSelectionInput, bounded_json,
    entity_hosts, merge_service_records, project_service, seed_entity, service_root_id,
    ServiceEntryPointsInput,
)
from ..service_hosts import service_endpoint
from ..config import Settings, get_settings
from .dependencies import get_project_store, get_repository_factory
from .stores import _graph_store
from .graph import _graph_bundle

router = APIRouter()


def _context(project_id, network_id, store):
    try:
        directory = store.project_dir(project_id)
        graph_store = _graph_store(directory)
        row = graph_store.get(project_id, network_id)
        if row.kind != 'service':
            raise InvestigationNotFoundError(network_id)
        return directory, graph_store, row
    except (ProjectNotFoundError, InvestigationNotFoundError) as exc:
        raise HTTPException(404, 'Service network not found') from exc


def _edit(graph_store, project_id, network_id, updater, revision=None):
    try:
        return graph_store.edit(project_id, network_id, updater, revision)
    except GraphRevisionError as exc:
        raise HTTPException(409, str(exc)) from exc
    except InvestigationNotFoundError as exc:
        raise HTTPException(404, 'Service network not found') from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


def _new_row(project_id, payload):
    identifier = secrets.token_hex(12)
    now = datetime.now(timezone.utc)
    return GraphInvestigation(id=identifier, project_id=project_id, kind='service', root_ids=[service_root_id(identifier)],
                              created_at=now, updated_at=now, **payload.model_dump())


def _edges(existing, incoming):
    return list({item.id: item for item in [*existing, *incoming]}.values())


@router.get('/projects/{project_id}/service-networks', response_model=list[GraphInvestigation], tags=['network'])
def list_service_networks(project_id: str, store: ProjectStore = Depends(get_project_store)):
    try:
        return [row for row in _graph_store(store.project_dir(project_id)).list(project_id) if row.kind == 'service']
    except ProjectNotFoundError as exc:
        raise HTTPException(404, 'Project not found') from exc


@router.post('/projects/{project_id}/service-networks', response_model=GraphInvestigation, status_code=201, tags=['network'])
def create_service_network(project_id: str, payload: ServiceNetworkInput, store: ProjectStore = Depends(get_project_store), repositories: LegacyRepositoryFactory = Depends(get_repository_factory), settings: Settings = Depends(get_settings)):
    try:
        row = _graph_store(store.project_dir(project_id)).create_record(_new_row(project_id, payload))
        if row.membership.auto_discover and row.membership.entry_points:
            _backfill(project_id, repositories, settings)
        return row
    except ProjectNotFoundError as exc:
        raise HTTPException(404, 'Project not found') from exc


@router.post('/projects/{project_id}/service-networks/import', response_model=GraphInvestigation, status_code=201, tags=['network'])
def import_service_network(project_id: str, payload: ServiceNetworkDocument, store: ProjectStore = Depends(get_project_store)):
    try:
        graph_store = _graph_store(store.project_dir(project_id))
        row = _new_row(project_id, payload.network)
        root = service_root_id(row.id)
        entities = [item.model_copy(update={'source': 'imported' if item.source == 'derived' else item.source,
                    'provenance': [*item.provenance, {'source': 'service-import'}]}) for item in payload.entities if item.id != payload.root_id]
        ids = {item.id for item in entities} | {root}
        relationships = [item.model_copy(update={'source_id': root if item.source_id == payload.root_id else item.source_id,
                                                'target_id': root if item.target_id == payload.root_id else item.target_id}) for item in payload.relationships]
        if any(item.source_id not in ids or item.target_id not in ids for item in relationships):
            raise HTTPException(422, 'Invalid service root or relationship endpoints')
        preferences = _copy_preferences(payload.preferences, payload.root_id, root)
        row = row.model_copy(update={'preferences': preferences, 'entity_ids': [item.id for item in entities], 'relationship_ids': [item.id for item in relationships]})
        return graph_store.create_record(row, entities, relationships)
    except ProjectNotFoundError as exc:
        raise HTTPException(404, 'Project not found') from exc


def _copy_preferences(preferences, old_root, root):
    result = dict(preferences)
    if isinstance(result.get('positions'), dict):
        positions = dict(result['positions'])
        if old_root in positions:
            positions[root] = positions.pop(old_root)
        result['positions'] = positions
    return result


@router.get('/projects/{project_id}/service-networks/{network_id}', response_model=GraphInvestigation, tags=['network'])
def get_service_network(project_id: str, network_id: str, store: ProjectStore = Depends(get_project_store)):
    return _context(project_id, network_id, store)[2]


@router.put('/projects/{project_id}/service-networks/{network_id}', response_model=GraphInvestigation, tags=['network'])
def update_service_network(project_id: str, network_id: str, payload: ServiceNetworkUpdate, store: ProjectStore = Depends(get_project_store), repositories: LegacyRepositoryFactory = Depends(get_repository_factory), settings: Settings = Depends(get_settings)):
    _, graph_store, previous = _context(project_id, network_id, store)
    def update(row, entities, edges):
        fields = {key: getattr(payload, key) for key in ('name', 'description', 'tags') if key in payload.model_fields_set}
        if 'membership' in payload.model_fields_set:
            values = row.membership.model_dump()
            values.update({key: getattr(payload.membership, key) for key in payload.membership.model_fields_set})
            fields['membership'] = ServiceMembership(**values)
        return row.model_copy(update=fields), entities, edges
    row = _edit(graph_store, project_id, network_id, update, payload.expected_revision)
    if row.membership.auto_discover and row.membership.entry_points and (not previous.membership.auto_discover or row.membership.entry_points != previous.membership.entry_points):
        _backfill(project_id, repositories, settings)
    return row


def _backfill(project_id, repositories, settings):
    from ..service_backfill import backfill_entry_points
    from ..static_analysis.manager import analysis_manager
    backfill_entry_points(project_id, repositories, analysis_manager(settings))


@router.delete('/projects/{project_id}/service-networks/{network_id}', status_code=204, tags=['network'])
def delete_service_network(project_id: str, network_id: str, expected_revision: int = Query(ge=1), store: ProjectStore = Depends(get_project_store)):
    _, graph_store, row = _context(project_id, network_id, store)
    # Revision checking and deletion share the same per-project lock.
    with graph_store._lock:
        if graph_store.get(project_id, network_id).revision != expected_revision:
            raise HTTPException(409, 'Network changed; reload before deleting it')
        graph_store.delete(project_id, row.id)


@router.post('/projects/{project_id}/service-networks/{network_id}/duplicate', response_model=GraphInvestigation, status_code=201, tags=['network'])
def duplicate_service_network(project_id: str, network_id: str, store: ProjectStore = Depends(get_project_store)):
    _, graph_store, current = _context(project_id, network_id, store)
    with graph_store._lock:
        current = graph_store.get(project_id, network_id)
        payload = ServiceNetworkInput(name=(current.name[:193] + ' (copy)'), description=current.description, tags=current.tags, membership=current.membership)
        row = _new_row(project_id, payload)
        old_root, root = service_root_id(current.id), service_root_id(row.id)
        entities = graph_store.entities(current)
        edges = [edge.model_copy(update={'source_id': root if edge.source_id == old_root else edge.source_id, 'target_id': root if edge.target_id == old_root else edge.target_id}) for edge in graph_store.relationships(current)]
        row = row.model_copy(update={'preferences': _copy_preferences(current.preferences, old_root, root), 'entity_ids': [item.id for item in entities], 'relationship_ids': [item.id for item in edges]})
        return graph_store.create_record(row, entities, edges)


@router.get('/projects/{project_id}/service-networks/{network_id}/export', tags=['network'])
def export_service_network(project_id: str, network_id: str, store: ProjectStore = Depends(get_project_store), repositories: LegacyRepositoryFactory = Depends(get_repository_factory)):
    directory, _, row = _context(project_id, network_id, store)
    bundle = _graph_bundle(project_id, directory, store.get(project_id).target, repositories, network_id)
    if bundle.warnings:
        raise HTTPException(409, 'Cannot export a complete service network while evidence sources are unavailable. Retry when the sources are available.')
    row = bundle.investigation
    try:
        document = ServiceNetworkDocument(network=ServiceNetworkInput(name=row.name, description=row.description, tags=row.tags, membership=row.membership),
                                          entities=bundle.entities, relationships=bundle.relationships, preferences=row.preferences, root_id=service_root_id(row.id))
    except ValueError as exc:
        raise HTTPException(422, 'This graph exceeds portable document limits. Export a smaller service network (5,000 nodes, 20,000 relationships and 10 MiB).') from exc
    return JSONResponse(document.model_dump(mode='json'), headers={'Content-Disposition': f'attachment; filename="service-network-{row.id}.json"'})


@router.post('/projects/{project_id}/service-networks/{network_id}/members', response_model=GraphInvestigation, tags=['network'])
def update_service_members(project_id: str, network_id: str, payload: ServiceMembersInput, store: ProjectStore = Depends(get_project_store), repositories: LegacyRepositoryFactory = Depends(get_repository_factory)):
    directory, graph_store, row = _context(project_id, network_id, store)
    if payload.action != 'restore' and not payload.entity_ids:
        raise HTTPException(422, 'Choose at least one entity')
    if service_root_id(row.id) in payload.entity_ids:
        raise HTTPException(422, 'The service root cannot be added or excluded')
    try:
        source = _graph_bundle(project_id, directory, store.get(project_id).target, repositories,
                               payload.source_investigation_id if payload.action == 'add' else network_id) if payload.action != 'restore' else None
    except InvestigationNotFoundError as exc:
        raise HTTPException(404, 'Source graph not found in this project') from exc
    available = {item.id: item for item in source.entities} if source else {}
    missing = set(payload.entity_ids) - set(available)
    if missing and payload.action == 'add':
        raise HTTPException(422, 'Some selected entities are no longer available in the source graph')
    if source and any(available[identifier].kind == 'target' or identifier in source.investigation.root_ids for identifier in payload.entity_ids if identifier in available):
        raise HTTPException(422, 'Choose service assets rather than graph roots')
    incoming, incoming_edges = [], []
    if payload.action == 'add':
        temporary = row.model_copy(update={'membership': ServiceMembership(included_entity_ids=payload.entity_ids, include_related=row.membership.include_related)})
        selected = project_service(temporary, [item for item in source.entities if item.id not in source.investigation.root_ids], source.relationships, set())
        chosen = set(payload.entity_ids)
        incoming = [item.model_copy(update={'source': 'imported' if item.id in chosen else 'derived',
                    'provenance': [*item.provenance, {'source': 'service-membership', 'investigation_id': source.investigation.id}]}) for item in selected.entities if item.id != service_root_id(row.id)]
        known = {item.id for item in incoming}
        incoming_edges = [item for item in selected.relationships if item.source_id in known and item.target_id in known]

    def update(current, entities, edges):
        values = current.membership.model_dump()
        if payload.action == 'add':
            values['included_entity_ids'] = list(dict.fromkeys([*values['included_entity_ids'], *payload.entity_ids]))
            values['excluded_entity_ids'] = [value for value in values['excluded_entity_ids'] if value not in payload.entity_ids]
            selected_hosts = {host for identifier in payload.entity_ids for host in entity_hosts(available[identifier])}
            values['excluded_hosts'] = [host for host in values['excluded_hosts'] if host not in selected_hosts]
            entities = merge_service_records(entities, incoming); edges = _edges(edges, incoming_edges)
        elif payload.action == 'exclude':
            values['excluded_entity_ids'] = list(dict.fromkeys([*values['excluded_entity_ids'], *payload.entity_ids]))
            values['excluded_hosts'] = list(dict.fromkeys([*values['excluded_hosts'], *(host for identifier in payload.entity_ids if identifier in available and available[identifier].kind in HOST_KINDS for host in entity_hosts(available[identifier]))]))
        else:
            values['excluded_entity_ids'] = []; values['excluded_hosts'] = []
        return current.model_copy(update={'membership': ServiceMembership(**values)}), entities, edges
    return _edit(graph_store, project_id, network_id, update, payload.expected_revision)


@router.post('/projects/{project_id}/service-networks/{network_id}/selection', response_model=GraphInvestigation, tags=['network'])
def add_service_selection(project_id: str, network_id: str, payload: ServiceSelectionInput, store: ProjectStore = Depends(get_project_store)):
    _, graph_store, _ = _context(project_id, network_id, store)
    try:
        incoming = selection_entities(payload.targets, ['domain', 'subdomain', 'ip', 'url', 'endpoint', 'record'])
        for item in incoming:
            bounded_json(item.model_dump())
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    def update(row, entities, edges):
        membership = row.membership.model_dump()
        identifiers = {item.id for item in incoming}
        membership['excluded_entity_ids'] = [value for value in membership['excluded_entity_ids'] if value not in identifiers]
        selected_hosts = {host for item in incoming for host in entity_hosts(item)}
        membership['excluded_hosts'] = [host for host in membership['excluded_hosts'] if host not in selected_hosts]
        return row.model_copy(update={'membership': ServiceMembership(**membership)}), merge_service_records(entities, incoming), edges
    return _edit(graph_store, project_id, network_id, update, payload.expected_revision)


@router.post('/projects/{project_id}/service-networks/{network_id}/entry-points', response_model=GraphInvestigation, tags=['network'], summary='Mark endpoint selections as passive service discovery entry points')
def mark_service_entry_points(project_id: str, network_id: str, payload: ServiceEntryPointsInput, store: ProjectStore = Depends(get_project_store), repositories: LegacyRepositoryFactory = Depends(get_repository_factory), settings: Settings = Depends(get_settings)):
    _, graph_store, _ = _context(project_id, network_id, store)
    try:
        incoming = selection_entities(payload.targets, ['url', 'endpoint'])
        urls = [service_endpoint(item.value) for item in incoming]
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    def update(row, entities, edges):
        values = row.membership.model_dump()
        values.update(entry_points=list(dict.fromkeys([*values['entry_points'], *urls])), auto_discover=True,
                      entry_path_prefix=payload.entry_path_prefix, include_references=payload.include_references)
        preferences = {**row.preferences, 'entry_point_sources': list({(source.get('surface'), source.get('source_id'), source.get('url')): source
                       for source in [*row.preferences.get('entry_point_sources', []), *(dict(surface=target.surface, source_id=target.source_id, url=service_endpoint(target.value)) for target in payload.targets)]}.values())[-100:]}
        return row.model_copy(update={'membership': ServiceMembership(**values), 'preferences': preferences}), entities, edges
    saved = _edit(graph_store, project_id, network_id, update, payload.expected_revision)
    # Membership is committed before this best-effort, read-only indexing pass.
    # It never advances the analysis cursor or starts a tool.
    _backfill(project_id, repositories, settings)
    return saved


@router.post('/projects/{project_id}/service-networks/{network_id}/ingest', response_model=GraphInvestigation, tags=['network'])
def ingest_service_network(project_id: str, network_id: str, payload: ServiceNetworkIngest, store: ProjectStore = Depends(get_project_store), repositories: LegacyRepositoryFactory = Depends(get_repository_factory)):
    directory, graph_store, row = _context(project_id, network_id, store)
    root = service_root_id(row.id)
    identifiers = {item.external_id: 'service-input:' + hashlib.sha256((row.id + '\0' + payload.source + '\0' + payload.source_id + '\0' + item.external_id).encode()).hexdigest()[:32] for item in payload.entities}
    incoming = [GraphEntity(id=identifiers[item.external_id], source='imported', **item.model_dump(exclude={'external_id'}),
                           provenance=[{'source': payload.source, 'source_id': payload.source_id, 'record_id': item.external_id}]) for item in payload.entities]
    known = {item.id for item in graph_store.entities(row)} | set(identifiers.values()) | {root}
    known.update(seed_entity(host).id for host in [*row.membership.hosts, *payload.hosts] if not host.startswith('*.'))
    referenced = {identifiers.get(value, root if value == '$service' else value) for edge in payload.relationships for value in (edge.source_id, edge.target_id)}
    if referenced - known:
        known.update(item.id for item in _graph_bundle(project_id, directory, store.get(project_id).target, repositories, network_id).entities)
    if referenced - known:
        raise HTTPException(422, 'Relationship endpoints must be in this service or in the incoming batch')
    incoming_edges = []
    for edge in payload.relationships:
        source = identifiers.get(edge.source_id, root if edge.source_id == '$service' else edge.source_id)
        target = identifiers.get(edge.target_id, root if edge.target_id == '$service' else edge.target_id)
        edge_id = 'service-link:' + hashlib.sha256((payload.source + '\0' + payload.source_id + '\0' + source + '\0' + target + '\0' + edge.kind).encode()).hexdigest()[:32]
        incoming_edges.append(GraphRelationship(id=edge_id, **edge.model_dump(exclude={'source_id', 'target_id'}), source_id=source, target_id=target, source='imported',
                             provenance=[{'source': payload.source, 'source_id': payload.source_id}]))
    def update(current, entities, edges):
        values = current.membership.model_dump()
        values['hosts'] = list(dict.fromkeys([*values['hosts'], *payload.hosts]))
        return current.model_copy(update={'membership': ServiceMembership(**values)}), merge_service_records(entities, incoming), _edges(edges, incoming_edges)
    return _edit(graph_store, project_id, network_id, update, payload.expected_revision)
