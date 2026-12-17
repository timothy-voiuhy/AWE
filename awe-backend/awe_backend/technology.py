"""A provider-neutral contract for already-produced technology observations."""
import hashlib
import json
import re
from urllib.parse import urlsplit
from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator, model_validator

from .schemas import GraphEntity, GraphRelationship
from .service_hosts import service_endpoint
from .static_analysis.service_facts import endpoint_id


class TechnologyObservation(BaseModel):
    model_config = ConfigDict(extra='forbid')
    name: str = Field(min_length=1, max_length=200, validation_alias=AliasChoices('name', 'technology'))
    version: str = Field(default='', max_length=128)
    url: str = Field(min_length=1, max_length=4096)
    categories: list[str] = Field(default_factory=list, max_length=20)
    confidence: float = Field(default=0.8, ge=0, le=1, allow_inf_nan=False)
    evidence: list[dict] = Field(default_factory=list, max_length=20)

    @field_validator('name')
    @classmethod
    def clean_name(cls, value):
        value = value.strip()
        if not value or any(ord(c) < 32 for c in value):
            raise ValueError('Enter a technology name')
        return value

    @field_validator('url')
    @classmethod
    def valid_url(cls, value):
        return service_endpoint(value)

    @field_validator('categories')
    @classmethod
    def clean_categories(cls, values):
        if any(len(value) > 100 for value in values):
            raise ValueError('Technology categories are limited to 100 characters')
        return list(dict.fromkeys(value.strip() for value in values if value.strip()))


class TechnologyBatch(BaseModel):
    model_config = ConfigDict(extra='forbid')
    source: str = Field(min_length=1, max_length=100)
    source_id: str = Field(min_length=1, max_length=200)
    observations: list[TechnologyObservation] = Field(min_length=1, max_length=1000)

    @model_validator(mode='after')
    def bounded(self):
        if len(json.dumps(self.model_dump(), allow_nan=False).encode()) > 10 * 1024 * 1024:
            raise ValueError('Technology batches are limited to 10 MiB')
        return self


def technology_id(item):
    origin = service_endpoint(item['url']).split('/', 3)[:3]
    key = '\0'.join(('/'.join(origin), ' '.join(item['name'].casefold().split()), item.get('version', '').casefold()))
    return 'technology:' + hashlib.sha256(key.encode()).hexdigest()[:32]


def technology_graph(records):
    nodes, edges = {}, {}
    for record in records:
        item = TechnologyObservation.model_validate({key: record[key] for key in TechnologyObservation.model_fields if key in record}).model_dump()
        identifier = technology_id(item)
        parent = endpoint_id(item['url'])
        host = urlsplit(item['url']).hostname or ''
        provenance = record.get('provenance') or [{'source': record.get('source', 'technology-output'), 'source_id': record.get('source_id', '')}]
        label = (item['name'] + (' ' + item['version'] if item['version'] else ''))[:500]
        if identifier not in nodes:
            nodes[identifier] = GraphEntity(id=identifier, kind='tech', label=label, value=label, confidence=item['confidence'], source='derived',
                data={**item, 'host': host, 'urls': [item['url']], 'providers': []}, provenance=[])
        node = nodes[identifier]
        node.confidence = max(node.confidence, item['confidence'])
        node.data['urls'] = list(dict.fromkeys([*node.data['urls'], item['url']]))[:100]
        node.data['categories'] = list(dict.fromkeys([*node.data['categories'], *item['categories']]))[:20]
        node.data['evidence'] = [*node.data['evidence'], *(e for e in item['evidence'] if e not in node.data['evidence'])][:20]
        for evidence in provenance:
            if evidence not in node.provenance and len(node.provenance) < 50:
                node.provenance.append(evidence)
        node.data['providers'] = list(dict.fromkeys(p.get('source', '') for p in node.provenance))[:50]
        nodes.setdefault(parent, GraphEntity(id=parent, kind='endpoint', label=item['url'], value=item['url'], source='derived',
                                             data={'url': item['url']}, provenance=provenance))
        edge_id = parent + ':uses:' + identifier
        edges[edge_id] = GraphRelationship(id=edge_id, source_id=parent, target_id=identifier, kind='uses_tech', confidence=item['confidence'], provenance=provenance)
    return list(nodes.values()), list(edges.values())


def adapt_technology_output(data, fallback_url=''):
    """Adapt typed custom outputs and existing httpx/WhatWeb LiveHost results."""
    metadata = data.get('metadata') if isinstance(data.get('metadata'), dict) else {}
    url = data.get('url') or metadata.get('url') or metadata.get('input') or fallback_url
    try:
        url = service_endpoint(str(url))
    except ValueError:
        return []
    values = data.get('technologies') if isinstance(data.get('technologies'), list) else []
    if str(data.get('result_type') or data.get('kind')) in {'technology', 'tech'} or data.get('technology'):
        values = [dict(name=data.get('technology') or data.get('name') or data.get('value'), version=data.get('version') or metadata.get('version', ''),
                       confidence=data.get('confidence', metadata.get('confidence', .8)), categories=data.get('categories', metadata.get('categories', [])),
                       evidence=data.get('evidence', metadata.get('evidence', [])))]
    result = []
    for value in values[:100]:
        if isinstance(value, str):
            match = re.fullmatch(r'(.+?)(?:\s+|:)(v?\d[\w.+-]*)', value)
            value = {'name': match[1] if match else value, 'version': match[2] if match else ''}
        if not isinstance(value, dict):
            continue
        try:
            item = TechnologyObservation.model_validate({**value, 'url': url})
        except ValueError:
            continue
        result.append(item)
    return result
