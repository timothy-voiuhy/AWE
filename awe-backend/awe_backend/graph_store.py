"""Project-scoped persistence for Maltego-style investigations.

The derived graph remains owned by the existing result projection. This store
only persists the investigation shell and analyst-created graph objects, so a
new scan cannot erase a user's work.
"""
from __future__ import annotations

import json
import secrets
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from typing import Callable

from .schemas import (
    GraphEntity,
    GraphInvestigation,
    GraphRelationship,
    InvestigationCreate,
)


def _now() -> datetime:
    return datetime.now(timezone.utc)


class InvestigationNotFoundError(LookupError):
    pass


class GraphRevisionError(RuntimeError):
    pass


_STORE_LOCKS: dict[Path, RLock] = {}
_STORE_LOCKS_GUARD = RLock()


class InvestigationStore:
    """Small atomic JSON store suitable for project-local graph state.

    A Mongo-backed implementation can replace this class later without
    changing the API contract. Keeping investigation edits in project storage
    also makes local workspaces portable and preserves existing AWE behavior.
    """

    filename = ".awe-investigations.json"

    def __init__(self, project_dir: Path):
        self.project_dir = project_dir
        self.path = project_dir / self.filename
        # Routes instantiate stores per request. They must share the project lock.
        with _STORE_LOCKS_GUARD:
            self._lock = _STORE_LOCKS.setdefault(self.path.resolve(), RLock())

    def _read(self) -> dict:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {"investigations": []}
        except (FileNotFoundError, OSError, ValueError):
            return {"investigations": []}

    def _write(self, data: dict) -> None:
        self.project_dir.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps(data, indent=2), encoding="utf-8")
        temporary.replace(self.path)

    @staticmethod
    def _investigation(raw: dict) -> GraphInvestigation:
        return GraphInvestigation.model_validate(raw)

    def list(self, project_id: str) -> list[GraphInvestigation]:
        with self._lock:
            rows = [self._investigation(item) for item in self._read().get("investigations", [])]
        return sorted((row for row in rows if row.project_id == project_id), key=lambda row: row.updated_at, reverse=True)

    def get(self, project_id: str, investigation_id: str) -> GraphInvestigation:
        for row in self.list(project_id):
            if row.id == investigation_id:
                return row
        raise InvestigationNotFoundError(investigation_id)

    def create(self, project_id: str, payload: InvestigationCreate, root_ids: list[str] | None = None) -> GraphInvestigation:
        now = _now()
        row = GraphInvestigation(
            id=secrets.token_hex(12), project_id=project_id, name=payload.name.strip(),
            created_at=now, updated_at=now, root_ids=root_ids or [],
        )
        with self._lock:
            data = self._read()
            data.setdefault("investigations", []).append(row.model_dump(mode="json"))
            self._write(data)
        return row

    def create_record(self, row: GraphInvestigation, entities: list[GraphEntity] | None = None, relationships: list[GraphRelationship] | None = None) -> GraphInvestigation:
        """Create a complete graph in a single durable write."""
        with self._lock:
            data = self._read()
            if any(item['id'] == row.id for item in data.get('investigations', [])):
                raise GraphRevisionError('Graph already exists')
            data.setdefault('investigations', []).append(row.model_dump(mode='json'))
            data.setdefault('entities', {})[row.id] = [item.model_dump(mode='json') for item in entities or []]
            data.setdefault('relationships', {})[row.id] = [item.model_dump(mode='json') for item in relationships or []]
            self._write(data)
        return row

    def edit(self, project_id: str, investigation_id: str, updater: Callable, expected_revision: int | None = None) -> GraphInvestigation:
        """Read, merge and commit metadata and graph objects under one lock."""
        with self._lock:
            data = self._read()
            rows = data.get('investigations', [])
            index = next((i for i, item in enumerate(rows) if item['id'] == investigation_id and item['project_id'] == project_id), None)
            if index is None:
                raise InvestigationNotFoundError(investigation_id)
            current = self._investigation(rows[index])
            if expected_revision is not None and current.revision != expected_revision:
                raise GraphRevisionError(f'Network changed (expected {expected_revision}, got {current.revision})')
            old_entities = [GraphEntity.model_validate(item) for item in data.get('entities', {}).get(current.id, [])]
            old_relationships = [GraphRelationship.model_validate(item) for item in data.get('relationships', {}).get(current.id, [])]
            updated, entities, relationships = updater(current, list(old_entities), list(old_relationships))
            if updated == current and entities == old_entities and relationships == old_relationships:
                return current
            if updated.id != current.id or updated.project_id != project_id:
                raise ValueError('Graph identity cannot change')
            updated = updated.model_copy(update={'entity_ids': [item.id for item in entities], 'relationship_ids': [item.id for item in relationships], 'revision': current.revision + 1, 'updated_at': _now()})
            rows[index] = updated.model_dump(mode='json')
            data.setdefault('entities', {})[current.id] = [item.model_dump(mode='json') for item in entities]
            data.setdefault('relationships', {})[current.id] = [item.model_dump(mode='json') for item in relationships]
            self._write(data)
            return updated

    def ensure_named(self, project_id: str, name: str) -> GraphInvestigation:
        with self._lock:
            existing = next((row for row in self.list(project_id) if row.name == name), None)
            return existing or self.create(project_id, InvestigationCreate(name=name))

    def save(self, row: GraphInvestigation, expected_revision: int | None = None) -> GraphInvestigation:
        with self._lock:
            data = self._read()
            rows = data.setdefault("investigations", [])
            for index, item in enumerate(rows):
                if item.get("id") != row.id:
                    continue
                current = self._investigation(item)
                if expected_revision is not None and current.revision != expected_revision:
                    raise GraphRevisionError(f"Investigation changed (expected {expected_revision}, got {current.revision})")
                updated = row.model_copy(update={"revision": current.revision + 1, "updated_at": _now()})
                rows[index] = updated.model_dump(mode="json")
                self._write(data)
                return updated
        raise InvestigationNotFoundError(row.id)

    def delete(self, project_id: str, investigation_id: str) -> None:
        with self._lock:
            data = self._read()
            before = len(data.get("investigations", []))
            data["investigations"] = [
                item for item in data.get("investigations", [])
                if not (item.get("id") == investigation_id and item.get("project_id") == project_id)
            ]
            if len(data["investigations"]) == before:
                raise InvestigationNotFoundError(investigation_id)
            data.get('entities', {}).pop(investigation_id, None)
            data.get('relationships', {}).pop(investigation_id, None)
            self._write(data)

    def entities(self, row: GraphInvestigation) -> list[GraphEntity]:
        return [GraphEntity.model_validate(item) for item in self._read().get("entities", {}).get(row.id, [])]

    def relationships(self, row: GraphInvestigation) -> list[GraphRelationship]:
        return [GraphRelationship.model_validate(item) for item in self._read().get("relationships", {}).get(row.id, [])]

    def add_entity(self, row: GraphInvestigation, entity: GraphEntity) -> GraphEntity:
        with self._lock:
            data = self._read()
            entities = data.setdefault("entities", {}).setdefault(row.id, [])
            entities.append(entity.model_dump(mode="json"))
            self._write(data)
        return entity

    def upsert_selection(self, row: GraphInvestigation, incoming: list[GraphEntity]) -> None:
        """One atomic write for a collection selection, preserving analyst edits."""
        with self._lock:
            data = self._read()
            investigation = next((item for item in data.get('investigations', []) if item['id'] == row.id and item['project_id'] == row.project_id), None)
            if investigation is None:
                raise InvestigationNotFoundError(row.id)
            entities = data.setdefault('entities', {}).setdefault(row.id, [])
            existing = {item['id']: item for item in entities}
            for entity in incoming:
                if entity.id in existing:
                    provenance = existing[entity.id].setdefault('provenance', [])
                    for source in entity.provenance:
                        if source not in provenance:
                            provenance.append(source)
                else:
                    entities.append(entity.model_dump(mode='json'))
            investigation['revision'] += 1
            investigation['updated_at'] = _now().isoformat()
            self._write(data)

    def update_entity(self, row: GraphInvestigation, entity: GraphEntity) -> GraphEntity:
        with self._lock:
            data = self._read()
            entities = data.setdefault("entities", {}).setdefault(row.id, [])
            for index, item in enumerate(entities):
                if item.get("id") == entity.id:
                    entities[index] = entity.model_dump(mode="json")
                    self._write(data)
                    return entity
        raise KeyError(entity.id)

    def merge_entities(self, row: GraphInvestigation, source_id: str, target_id: str, *, advance_revision: bool = False) -> tuple[GraphEntity, int, int]:
        with self._lock:
            data = self._read()
            entities = data.setdefault("entities", {}).setdefault(row.id, [])
            source_raw = next((item for item in entities if item.get("id") == source_id), None)
            target_raw = next((item for item in entities if item.get("id") == target_id), None)
            if not source_raw or not target_raw:
                raise KeyError(source_id if not source_raw else target_id)
            source = GraphEntity.model_validate(source_raw)
            target = GraphEntity.model_validate(target_raw)
            aliases: list[str] = []
            for value in [*target.aliases, source.label, source.value, *source.aliases]:
                clean = str(value).strip()
                if clean and clean not in aliases and clean not in {target.label, target.value}:
                    aliases.append(clean)
            provenance = [*target.provenance]
            for item in source.provenance:
                if item not in provenance:
                    provenance.append(item)
            merged = target.model_copy(update={
                "canonical_id": target.canonical_id or source.canonical_id or target.id,
                "aliases": aliases[:100],
                "confidence": max(target.confidence, source.confidence),
                "provenance": provenance,
                "data": {**source.data, **target.data, "merged_entity_ids": [*target.data.get("merged_entity_ids", []), source.id]},
            })
            entities[:] = [merged.model_dump(mode="json") if item.get("id") == target_id else item for item in entities if item.get("id") != source_id]
            relationships = data.setdefault("relationships", {}).setdefault(row.id, [])
            rewired = 0
            removed = 0
            seen: set[tuple[str, str, str]] = set()
            updated_relationships: list[dict] = []
            for raw in relationships:
                relationship = dict(raw)
                if relationship.get("source_id") == source_id:
                    relationship["source_id"] = target_id; rewired += 1
                if relationship.get("target_id") == source_id:
                    relationship["target_id"] = target_id; rewired += 1
                if relationship.get("source_id") == relationship.get("target_id"):
                    removed += 1; continue
                key = (str(relationship.get("source_id")), str(relationship.get("target_id")), str(relationship.get("kind")))
                if key in seen:
                    removed += 1; continue
                seen.add(key); updated_relationships.append(relationship)
            data.setdefault("relationships", {})[row.id] = updated_relationships
            if advance_revision:
                investigation = next((item for item in data.get('investigations', []) if item['id'] == row.id and item['project_id'] == row.project_id), None)
                if investigation is None:
                    raise InvestigationNotFoundError(row.id)
                investigation.update(entity_ids=[item['id'] for item in entities], relationship_ids=[item['id'] for item in updated_relationships],
                                     revision=investigation['revision'] + 1, updated_at=_now().isoformat())
            self._write(data)
            return merged, rewired, removed

    def delete_entity(self, row: GraphInvestigation, entity_id: str) -> None:
        with self._lock:
            data = self._read()
            entities = data.setdefault("entities", {}).setdefault(row.id, [])
            data.setdefault("entities", {})[row.id] = [item for item in entities if item.get("id") != entity_id]
            relationships = data.setdefault("relationships", {}).setdefault(row.id, [])
            data["relationships"][row.id] = [item for item in relationships if item.get("source_id") != entity_id and item.get("target_id") != entity_id]
            self._write(data)

    def add_relationship(self, row: GraphInvestigation, relationship: GraphRelationship) -> GraphRelationship:
        with self._lock:
            data = self._read()
            relationships = data.setdefault("relationships", {}).setdefault(row.id, [])
            relationships.append(relationship.model_dump(mode="json"))
            self._write(data)
        return relationship

    def delete_relationship(self, row: GraphInvestigation, relationship_id: str) -> None:
        with self._lock:
            data = self._read()
            relationships = data.setdefault("relationships", {}).setdefault(row.id, [])
            data["relationships"][row.id] = [item for item in relationships if item.get("id") != relationship_id]
            self._write(data)
