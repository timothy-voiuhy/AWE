"""Validated, project-scoped inputs shared by collection actions and transforms."""
import hashlib
import ipaddress
import re
from urllib.parse import urlsplit
from pydantic import BaseModel, ConfigDict, Field, field_validator
from .schemas import GraphEntity


class SelectionTarget(BaseModel):
    model_config = ConfigDict(extra='forbid')
    kind: str = Field(max_length=32)
    value: str = Field(min_length=1, max_length=8192)
    surface: str = Field(default='', max_length=80)
    source_id: str = Field(default='', max_length=16384)

    @field_validator('kind')
    @classmethod
    def supported_kind(cls, value):
        if not re.fullmatch(r'[a-z][a-z0-9_]{0,31}', value):
            raise ValueError('Unsupported selection target kind')
        return value

    @field_validator('value')
    @classmethod
    def clean_value(cls, value):
        if value != value.strip() or any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError('Target contains whitespace or control characters')
        return value


class SelectionTransformInput(BaseModel):
    model_config = ConfigDict(extra='forbid')
    transform_id: str = Field(min_length=1, max_length=200)
    targets: list[SelectionTarget] = Field(min_length=1, max_length=1000)
    parameters: dict = Field(default_factory=dict)
    approved: bool = False
    investigation_id: str = Field(default='', max_length=100)


def selection_entities(targets: list[SelectionTarget], accepted: list[str]) -> list[GraphEntity]:
    """Reject the entire incompatible selection; never silently drop rows."""
    result = {}
    for target in targets:
        kind, value = target.kind, target.value
        if kind in {'url', 'endpoint'}:
            parsed = urlsplit(value)
            if parsed.scheme.lower() not in {'http', 'https'} or not parsed.hostname or parsed.username is not None or parsed.password is not None:
                raise ValueError('Targets must be HTTP(S) URLs without embedded credentials')
            parsed.port  # validates malformed/out-of-range ports
            if any(char.isspace() for char in value) or '\\' in value:
                raise ValueError('Backslashes are not allowed in targets')
            if kind not in accepted:
                kind = 'url' if 'url' in accepted else 'endpoint'
        elif kind in {'domain', 'subdomain', 'ip'}:
            # Domain and IP inputs may include a port, but never paths or options.
            if any(char.isspace() for char in value):
                raise ValueError('Invalid host target')
            parsed = urlsplit('//' + value)
            host = parsed.hostname or ''
            parsed.port
            if parsed.username is not None or parsed.password is not None or parsed.path or parsed.query or parsed.fragment:
                raise ValueError('Host targets cannot include credentials, paths, or queries')
            try:
                ipaddress.ip_address(host)
                kind = 'ip'
            except ValueError:
                if target.kind == 'ip':
                    raise ValueError('Invalid IP target')
                if len(host) > 253 or not all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', label) for label in host.rstrip('.').split('.')):
                    raise ValueError('Invalid host target')
        if kind not in accepted:
            raise ValueError(f'Transform does not accept {kind} targets')
        identity = 'selection:' + hashlib.sha256((kind + '\0' + value).encode()).hexdigest()[:32]
        source = {'surface': target.surface, 'source_id': target.source_id, 'source': 'selection'}
        if identity in result:
            if source not in result[identity].provenance:
                result[identity].provenance.append(source)
        else:
            result[identity] = GraphEntity(id=identity, kind=kind, label=value, value=value, source='imported', provenance=[source])
    return list(result.values())
