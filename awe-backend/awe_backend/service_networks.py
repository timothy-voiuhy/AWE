"""Passive service membership, portable inputs and evidence projection."""
from collections import deque
import hashlib
import ipaddress
import json
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .schemas import GraphBundle, GraphEntity, GraphEntityInput, GraphInvestigation, GraphRelationship, GraphRelationshipInput, ServiceMembership
from .selection import SelectionTarget
from .service_hosts import host_matches, service_host

HOST_KINDS = {'domain', 'subdomain', 'ip', 'host', 'hostname'}
SHARED_LEAVES = {'tech', 'technology', 'cdn', 'certificate', 'container_image', 'identity_provider'}
MAX_DOCUMENT_BYTES = 10 * 1024 * 1024


class ServiceNetworkInput(BaseModel):
    model_config = ConfigDict(extra='forbid')
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default='', max_length=10000)
    tags: list[str] = Field(default_factory=list, max_length=50)
    membership: ServiceMembership = Field(default_factory=ServiceMembership)

    @field_validator('name')
    @classmethod
    def valid_name(cls, value):
        value = value.strip()
        if not value:
            raise ValueError('Enter a service name')
        return value

    @field_validator('tags')
    @classmethod
    def valid_tags(cls, values):
        if any(len(value) > 80 for value in values):
            raise ValueError('Tags are limited to 80 characters')
        return list(dict.fromkeys(value.strip() for value in values if value.strip()))


class ServiceNetworkUpdate(ServiceNetworkInput):
    expected_revision: int = Field(ge=1)


class ServiceMembersInput(BaseModel):
    model_config = ConfigDict(extra='forbid')
    source_investigation_id: str = Field(default='', max_length=100)
    entity_ids: list[str] = Field(default_factory=list, max_length=1000)
    action: Literal['add', 'exclude', 'restore'] = 'add'
    expected_revision: int | None = Field(default=None, ge=1)


class ServiceSelectionInput(BaseModel):
    targets: list[SelectionTarget] = Field(min_length=1, max_length=1000)
    expected_revision: int | None = Field(default=None, ge=1)


class ServiceEntryPointsInput(ServiceSelectionInput):
    targets: list[SelectionTarget] = Field(min_length=1, max_length=100)
    entry_path_prefix: bool = True
    include_references: bool = True


class ServiceEntityInput(GraphEntityInput):
    external_id: str = Field(min_length=1, max_length=200)


class ServiceNetworkIngest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    source: str = Field(min_length=1, max_length=100)
    source_id: str = Field(min_length=1, max_length=200)
    entities: list[ServiceEntityInput] = Field(default_factory=list, max_length=1000)
    relationships: list[GraphRelationshipInput] = Field(default_factory=list, max_length=5000)
    hosts: list[str] = Field(default_factory=list, max_length=1000)
    expected_revision: int | None = Field(default=None, ge=1)

    @model_validator(mode='after')
    def bounded_document(self):
        bounded_json(self.model_dump())
        if len({item.external_id for item in self.entities}) != len(self.entities):
            raise ValueError('External entity identifiers must be unique within a batch')
        self.hosts = ServiceMembership(hosts=self.hosts).hosts
        return self


class ServiceNetworkDocument(BaseModel):
    model_config = ConfigDict(extra='forbid')
    format: Literal['awe-service-network'] = 'awe-service-network'
    version: Literal[1] = 1
    network: ServiceNetworkInput
    entities: list[GraphEntity] = Field(default_factory=list, max_length=5000)
    relationships: list[GraphRelationship] = Field(default_factory=list, max_length=20000)
    preferences: dict = Field(default_factory=dict)
    root_id: str = Field(default='', max_length=200)

    @model_validator(mode='after')
    def portable(self):
        bounded_json(self.model_dump())
        ids = {item.id for item in self.entities}
        if len(ids) != len(self.entities) or len({edge.id for edge in self.relationships}) != len(self.relationships):
            raise ValueError('Graph identifiers must be unique')
        if any(edge.source_id not in ids or edge.target_id not in ids for edge in self.relationships):
            raise ValueError('Every relationship endpoint must be in the document')
        if any(not item.id or len(item.id) > 8192 for item in self.entities):
            raise ValueError('Invalid entity identifier')
        if any(item.kind == 'target' for item in self.entities):
            raise ValueError('Service documents cannot contain the project overview root')
        return self


def bounded_json(value):
    try:
        raw = json.dumps(value, allow_nan=False)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValueError('Network data must contain finite JSON values') from exc
    if len(raw.encode()) > MAX_DOCUMENT_BYTES:
        raise ValueError('Service network documents are limited to 10 MiB')


def entity_hosts(entity: GraphEntity) -> set[str]:
    values = [entity.data.get(key) for key in ('host', 'hostname', 'domain', 'ip', 'url', 'endpoint', 'related_host')]
    metadata = entity.data.get('metadata')
    if isinstance(metadata, dict):
        values.extend(metadata.get(key) for key in ('host', 'url', 'input', 'related_host'))
    if entity.kind in HOST_KINDS | {'url', 'endpoint', 'oidc_endpoint'}:
        values.append(entity.value or entity.label)
    hosts = set()
    for value in values:
        if not isinstance(value, str) or not value or len(value) > 8192:
            continue
        try:
            hosts.add(service_host(value, wildcard=False))
        except ValueError:
            continue
    return hosts


def service_root_id(investigation_id: str) -> str:
    return 'service:' + investigation_id


def seed_entity(host: str) -> GraphEntity:
    try:
        ipaddress.ip_address(host)
        kind, prefix = 'ip', 'ip'
    except ValueError:
        kind, prefix = 'subdomain', 'subdomain'
    return GraphEntity(id=f'{prefix}:{host}', kind=kind, label=host, value=host, data={'host': host, 'service_seed': True},
                       source='derived', provenance=[{'source': 'service-membership', 'host': host}])


def project_service(row: GraphInvestigation, entities: list[GraphEntity], relationships: list[GraphRelationship], owned_ids: set[str], automatic_ids: set[str] | None = None) -> GraphBundle:
    """Linear membership projection; shared technology is evidence, not a bridge."""
    membership = row.membership
    root_id = service_root_id(row.id)
    by_id = {item.id: item for item in entities if item.kind != 'target' and item.id != root_id}
    hosts = {identifier: entity_hosts(item) for identifier, item in by_id.items()}
    excluded = set(membership.excluded_entity_ids)
    blocked_hosts = set(membership.excluded_hosts)
    explicit = (set(membership.included_entity_ids) | owned_ids) - excluded
    allowed_hosts = {host for identifier in explicit for host in hosts.get(identifier, set())} - blocked_hosts
    allowed = lambda host: host not in blocked_hosts and (host in allowed_hosts or host_matches(host, membership.hosts))
    included = {identifier for identifier in explicit if identifier in by_id and not hosts[identifier].intersection(blocked_hosts)}
    included.update(identifier for identifier in (automatic_ids or set()) if identifier in by_id and identifier not in excluded
                    and not any(host_matches(host, membership.excluded_hosts) for host in hosts[identifier]))
    aliases = {}
    for identifier, entity in by_id.items():
        if entity.kind in HOST_KINDS and identifier not in excluded and any(allowed(host) for host in hosts[identifier]):
            included.add(identifier)
    host_members: dict[str, list[str]] = {}
    for identifier in by_id:
        if identifier in included and by_id[identifier].kind in HOST_KINDS:
            for host in hosts[identifier]:
                host_members.setdefault(host, []).append(identifier)
    for host in membership.hosts:
        if host.startswith('*.') or host in blocked_hosts:
            continue
        seed = seed_entity(host)
        if seed.id in excluded:
            continue
        matches = host_members.get(host, [])
        if matches:
            if seed.id not in matches:
                aliases[seed.id] = matches[0]
        else:
            by_id.setdefault(seed.id, seed); hosts.setdefault(seed.id, {host}); included.add(seed.id)
    if membership.include_analysis:
        included.update(identifier for identifier, item in by_id.items() if identifier not in excluded
                        and any(source.get('source') == 'static-analysis' for source in item.provenance)
                        and any(allowed(host) for host in hosts[identifier]) and not hosts[identifier].intersection(blocked_hosts))
    if membership.include_related:
        # Some adapters attach a host to a result without emitting an edge.
        included.update(identifier for identifier, item in by_id.items() if item.kind not in HOST_KINDS
                        and identifier not in excluded and hosts[identifier] and any(allowed(host) for host in hosts[identifier])
                        and not hosts[identifier].intersection(blocked_hosts))
        outgoing: dict[str, list[str]] = {}
        for edge in relationships:
            outgoing.setdefault(aliases.get(edge.source_id, edge.source_id), []).append(aliases.get(edge.target_id, edge.target_id))
        queue = deque(included)
        while queue:
            identifier = queue.popleft()
            if by_id[identifier].kind in SHARED_LEAVES:
                continue
            for other in outgoing.get(identifier, []):
                if other in included or other in excluded or other not in by_id:
                    continue
                item_hosts = hosts[other]
                if item_hosts.intersection(blocked_hosts) or (item_hosts and not any(allowed(host) for host in item_hosts)):
                    continue
                if by_id[other].kind in HOST_KINDS and not any(allowed(host) for host in item_hosts):
                    continue
                included.add(other); queue.append(other)
    root = GraphEntity(id=root_id, kind='service', label=row.name, value=row.name, data={'description': row.description, 'tags': row.tags}, source='derived')
    visible = [root, *(item for identifier, item in by_id.items() if identifier in included)]
    visible_edges = []
    if membership.auto_discover:
        from .static_analysis.service_facts import endpoint_id
        for url in membership.entry_points:
            identifier = endpoint_id(url)
            if identifier in included:
                visible_edges.append(GraphRelationship(id=root_id + ':entry:' + identifier, source_id=root_id, target_id=identifier, kind='entry_point', label='Entry point'))
    seen = set()
    for edge in relationships:
        source = aliases.get(edge.source_id, edge.source_id); target = aliases.get(edge.target_id, edge.target_id)
        if source == root_id or target == root_id:
            valid = (source == root_id and target in included) or (target == root_id and source in included)
        else:
            valid = source in included and target in included
        if valid and edge.id not in seen:
            seen.add(edge.id); visible_edges.append(edge.model_copy(update={'source_id': source, 'target_id': target}))
    incoming = {edge.target_id for edge in visible_edges}
    rooted = {edge.target_id for edge in visible_edges if edge.source_id == root_id}
    for entity in visible[1:]:
        if entity.id not in rooted and (entity.kind in HOST_KINDS or entity.id not in incoming):
            edge_id = 'service-member:' + hashlib.sha256((row.id + '\0' + entity.id).encode()).hexdigest()[:32]
            visible_edges.append(GraphRelationship(id=edge_id, source_id=root_id, target_id=entity.id, kind='contains', source='derived'))
    preferences = dict(row.preferences)
    if aliases and isinstance(preferences.get('positions'), dict):
        positions = dict(preferences['positions'])
        for old, new in aliases.items():
            if old in positions and new not in positions:
                positions[new] = positions[old]
        preferences['positions'] = positions
    return GraphBundle(investigation=row.model_copy(update={'root_ids': [root_id], 'preferences': preferences}), entities=visible, relationships=visible_edges, revision=row.revision)


def merge_service_records(existing: list[GraphEntity], incoming: list[GraphEntity]) -> list[GraphEntity]:
    merged = {item.id: item for item in existing}
    for item in incoming:
        previous = merged.get(item.id)
        if previous:
            provenance = list(previous.provenance)
            provenance.extend(value for value in item.provenance if value not in provenance)
            item = previous.model_copy(update={'data': {**previous.data, **item.data}, 'provenance': provenance,
                                              'source': item.source if previous.source == 'derived' else previous.source})
        merged[item.id] = item
    return list(merged.values())
