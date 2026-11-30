"""Portable project notebook payloads."""
import math
from pydantic import BaseModel, Field, field_validator


class NoteCreate(BaseModel):
    title: str = Field(min_length=1, max_length=160)
    folder: str = Field(default='', max_length=500)
    content: str = Field(default='', max_length=500_000)
    tags: list[str] = Field(default_factory=list, max_length=50)
    aliases: list[str] = Field(default_factory=list, max_length=50)
    properties: dict = Field(default_factory=dict, max_length=50)
    pinned: bool = False
    is_template: bool = False
    template_id: str | None = None

    @field_validator('properties')
    @classmethod
    def valid_properties(cls, value):
        for key, item in value.items():
            if not isinstance(key, str) or not key.strip() or len(key) > 100 or key in {'tags', 'aliases'}:
                raise ValueError('Property names must be unique text; use the Tags and Aliases fields for those values')
            entries = item if isinstance(item, list) else [item]
            if len(entries) > 100 or any(not isinstance(entry, (str, int, float, bool, type(None))) for entry in entries):
                raise ValueError('Properties support text, numbers, checkboxes, dates, and simple lists')
            if any(isinstance(entry, str) and len(entry) > 5000 or isinstance(entry, float) and not math.isfinite(entry) for entry in entries):
                raise ValueError('Invalid property value')
        return value


class NoteUpdate(NoteCreate):
    expected_revision: str = Field(min_length=1, max_length=64)


class FolderCreate(BaseModel):
    path: str = Field(min_length=1, max_length=500)


class FolderMove(FolderCreate):
    new_path: str = Field(min_length=1, max_length=500)


class NoteRestore(BaseModel):
    title: str | None = Field(default=None, max_length=160)
    folder: str | None = Field(default=None, max_length=500)


class RevisionRestore(BaseModel):
    expected_revision: str = Field(min_length=1, max_length=64)


class DailyNote(BaseModel):
    date: str = Field(pattern=r'^\d{4}-\d{2}-\d{2}$')


class NoteClone(NoteRestore):
    is_template: bool | None = None


class JsonAttachmentUpdate(BaseModel):
    content: str = Field(max_length=20 * 1024 * 1024)
    expected_revision: str = Field(pattern=r'^[a-f0-9]{64}$')
