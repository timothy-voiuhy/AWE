"""Portable project models, backed by the embedded drawing editor's scene format."""
import base64
import json
import math
import re
from typing import Any
from pydantic import BaseModel, Field, ValidationInfo, field_validator, model_validator

MAX_MODEL_BYTES = 10 * 1024 * 1024
ELEMENT_TYPES = {'rectangle', 'diamond', 'ellipse', 'line', 'arrow', 'text', 'image', 'freedraw', 'frame'}

class ModelScene(BaseModel):
    elements: list[dict[str, Any]] = Field(default_factory=list, max_length=10000)
    appState: dict[str, Any] = Field(default_factory=dict)
    files: dict[str, dict[str, Any]] = Field(default_factory=dict, max_length=100)
    libraryItems: list[dict[str, Any]] = Field(default_factory=list, max_length=500)

    @model_validator(mode='after')
    def portable_scene(self):
        ids = set()
        all_elements = list(self.elements)
        for item in self.libraryItems:
            if not isinstance(item.get('elements'), list):
                raise ValueError('Invalid shape library item')
            all_elements.extend(item['elements'])
        if len(all_elements) > 15000:
            raise ValueError('The drawing and shape library contain too many elements')
        for element in all_elements:
            if not isinstance(element, dict) or element.get('type') not in ELEMENT_TYPES:
                raise ValueError('Unsupported drawing element; embedded web pages are not supported')
            identifier = element.get('id')
            if not isinstance(identifier, str) or not re.fullmatch(r'[a-zA-Z0-9_-]{1,100}', identifier):
                raise ValueError('Drawing elements need valid identifiers')
            for field in ('x', 'y', 'width', 'height', 'angle'):
                number = element.get(field, 0)
                if not isinstance(number, (int, float)) or not math.isfinite(number) or abs(number) > 10_000_000:
                    raise ValueError('Invalid element geometry')
            if not isinstance(element.get('text', ''), str) or len(element.get('text', '')) > 500000:
                raise ValueError('Element text is too large')
            for field in ('strokeColor', 'backgroundColor'):
                color = element.get(field, '#000000' if field == 'strokeColor' else 'transparent')
                if not isinstance(color, str) or not re.fullmatch(r'#[a-fA-F0-9]{3,8}|transparent|white|black', color):
                    raise ValueError('Invalid element color')
            for field in ('strokeWidth', 'roughness', 'opacity', 'fontSize', 'fontFamily'):
                number = element.get(field, 1)
                if not isinstance(number, (int, float)) or not math.isfinite(number) or number < 0 or number > 10000:
                    raise ValueError('Invalid element appearance')
            if not isinstance(element.get('groupIds', []), list) or len(element.get('groupIds', [])) > 100:
                raise ValueError('Invalid element grouping')
            link = element.get('link')
            if link and (not isinstance(link, str) or len(link) > 4000 or not re.match(r'^(https?://|/projects/|#)', link, re.I)):
                raise ValueError('Drawing links must use HTTP, HTTPS, or AWE project paths')
        for element in self.elements:
            if element['id'] in ids:
                raise ValueError('Drawing element IDs must be unique')
            ids.add(element['id'])
        for key, item in self.files.items():
            if not re.fullmatch(r'[a-zA-Z0-9_-]{1,100}', key):
                raise ValueError('Invalid drawing image identifier')
            media = item.get('mimeType', '')
            source = item.get('dataURL', '')
            if media not in {'image/png', 'image/jpeg', 'image/gif', 'image/webp'} or not isinstance(source, str) or not source.startswith(f'data:{media};base64,'):
                raise ValueError('Drawing images must be embedded PNG, JPEG, GIF, or WebP files')
            try:
                decoded = base64.b64decode(source.split(',', 1)[1], validate=True)
            except (ValueError, TypeError) as error:
                raise ValueError('Invalid embedded image data') from error
            if len(decoded) > 5 * 1024 * 1024:
                raise ValueError('Each drawing image is limited to 5 MiB')
        self.appState = {key:value for key, value in self.appState.items() if key in {'viewBackgroundColor', 'gridSize', 'scrollX', 'scrollY', 'zoom'}}
        color = self.appState.get('viewBackgroundColor', '#ffffff')
        if not isinstance(color, str) or not re.fullmatch(r'#[a-fA-F0-9]{3,8}|transparent|white|black', color):
            raise ValueError('Invalid canvas background')
        for field in ('scrollX', 'scrollY'):
            value = self.appState.get(field, 0)
            if not isinstance(value, (int, float)) or not math.isfinite(value) or abs(value) > 10_000_000:
                raise ValueError('Invalid canvas viewport')
        zoom = self.appState.get('zoom', {'value': 1})
        if not isinstance(zoom, dict) or not isinstance(zoom.get('value'), (int, float)) or not 0.1 <= zoom['value'] <= 30:
            raise ValueError('Invalid canvas zoom')
        grid = self.appState.get('gridSize')
        if grid is not None and (not isinstance(grid, (int, float)) or not 1 <= grid <= 100):
            raise ValueError('Invalid canvas grid')
        try:
            raw = json.dumps(self.model_dump(), allow_nan=False)
        except (TypeError, ValueError, RecursionError) as error:
            raise ValueError('The model must contain finite, portable JSON data') from error
        if len(raw.encode()) > MAX_MODEL_BYTES:
            raise ValueError('Models are limited to 10 MiB including embedded images')
        return self

class ModelInput(BaseModel):
    title: str = Field(min_length=1, max_length=160)
    folder: str = Field(default='', max_length=500)
    description: str = Field(default='', max_length=10000)
    tags: list[str] = Field(default_factory=list, max_length=50)
    pinned: bool = False
    is_template: bool = False
    scene: ModelScene = Field(default_factory=ModelScene)

    @field_validator('title', 'folder')
    @classmethod
    def portable_name(cls, value, info: ValidationInfo):
        value = value.strip()
        if info.field_name == 'title' and not value: raise ValueError('Give the model a title')
        if '\x00' in value or any(ord(char) < 32 for char in value):
            raise ValueError('Names cannot contain control characters')
        return value

    @field_validator('folder')
    @classmethod
    def portable_folder(cls, value):
        if value and (value.startswith('/') or '\\' in value or any(part in {'', '.', '..'} or part.startswith('.') for part in value.split('/'))):
            raise ValueError('Use a relative folder path without empty or hidden segments')
        return value

    @field_validator('tags')
    @classmethod
    def clean_tags(cls, value):
        tags = list(dict.fromkeys(tag.strip().lstrip('#') for tag in value if tag.strip().lstrip('#')))
        if any(len(tag) > 100 for tag in tags):
            raise ValueError('Tags are limited to 100 characters')
        return tags

class ModelUpdate(ModelInput):
    expected_revision: str = Field(pattern=r'^[a-f0-9]{64}$')

class ModelRevision(BaseModel):
    expected_revision: str = Field(pattern=r'^[a-f0-9]{64}$')

class ModelCopy(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=160)
    folder: str | None = Field(default=None, max_length=500)
    is_template: bool | None = None
