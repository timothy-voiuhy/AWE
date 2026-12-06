"""Validated configuration; credentials are encrypted by the crawl store."""
from __future__ import annotations

import re
import json
from typing import Literal
from urllib.parse import urlsplit
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


def http_url(value: str) -> str:
    value = value.strip()
    parsed = urlsplit(value)
    if parsed.scheme not in {'http', 'https'} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError('Use an absolute HTTP(S) URL without embedded credentials')
    if any(ord(c) < 32 for c in value) or len(value) > 8192:
        raise ValueError('Invalid or oversized URL')
    if parsed.port is not None and not 1 <= parsed.port <= 65535:
        raise ValueError('Invalid URL port')
    return value


class Action(BaseModel):
    model_config = ConfigDict(extra='forbid')
    action: Literal['navigate', 'fill', 'click', 'select', 'check', 'press', 'wait', 'wait_visible', 'upload', 'scroll']
    selector: str = Field(default='', max_length=2000)
    value: str = Field(default='', max_length=100000)
    frame: str = Field(default='', max_length=2000)


class Persona(BaseModel):
    model_config = ConfigDict(extra='forbid')
    name: str = Field(default='Anonymous', min_length=1, max_length=100)
    session_id: str = Field(default='', max_length=100)
    headers: dict[str, str] = Field(default_factory=dict, max_length=100)
    params: dict[str, str] = Field(default_factory=dict, max_length=100)
    storage_state: dict = Field(default_factory=dict)
    username: str = Field(default='', max_length=1000)
    password: str = Field(default='', max_length=10000)
    totp_secret: str = Field(default='', max_length=500)
    login_url: str = Field(default='', max_length=8192)
    username_selector: str = Field(default='input[type=email], input[name=username], input[name=email]', max_length=2000)
    password_selector: str = Field(default='input[type=password]', max_length=2000)
    submit_selector: str = Field(default='button[type=submit], input[type=submit]', max_length=2000)
    steps: list[Action] = Field(default_factory=list, max_length=100)
    success_selector: str = Field(default='', max_length=2000)
    logged_out_selector: str = Field(default='', max_length=2000)
    check_url: str = Field(default='', max_length=8192)
    check_text: str = Field(default='', max_length=2000)

    @field_validator('login_url', 'check_url')
    @classmethod
    def url(cls, value): return http_url(value) if value else value

    @field_validator('headers')
    @classmethod
    def headers_valid(cls, values):
        for key, value in values.items():
            if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", key) or any(c in value for c in '\r\n\x00'):
                raise ValueError('Invalid header')
            if key.lower() in {'host', 'proxy-authorization', 'proxy-connection', 'connection'} or key.lower().startswith('x-awe-'):
                raise ValueError('Proxy and routing headers cannot be overridden')
        return values


class CrawlOptions(BaseModel):
    model_config = ConfigDict(extra='forbid')
    name: str = Field(default='Application crawl', min_length=1, max_length=150)
    seeds: list[str] = Field(min_length=1, max_length=100)
    mode: Literal['hybrid', 'browser', 'http'] = 'hybrid'
    personas: list[Persona] = Field(default_factory=lambda: [Persona()], min_length=1, max_length=8)
    concurrency: int = Field(default=2, ge=1, le=16)
    requests_per_second: float = Field(default=5, ge=.1, le=100)
    max_requests: int = Field(default=5000, ge=1, le=1000000)
    max_pages: int = Field(default=1000, ge=1, le=100000)
    max_depth: int = Field(default=8, ge=0, le=50)
    max_seconds: int = Field(default=1800, ge=5, le=86400)
    max_response_bytes: int = Field(default=2 * 1024 * 1024, ge=1024, le=16 * 1024 * 1024)
    max_frontier: int = Field(default=20000, ge=10, le=200000)
    max_storage_bytes: int = Field(default=512 * 1024 * 1024, ge=1024 * 1024, le=4 * 1024 ** 3)
    max_states_per_url: int = Field(default=12, ge=1, le=100)
    max_variants_per_path: int = Field(default=20, ge=1, le=500)
    max_actions_per_state: int = Field(default=20, ge=0, le=200)
    max_retries: int = Field(default=2, ge=0, le=5)
    max_reauth: int = Field(default=3, ge=0, le=20)
    timeout_seconds: int = Field(default=20, ge=2, le=120)
    settle_ms: int = Field(default=500, ge=0, le=10000)
    wait_for_network_idle: bool = True
    forms: bool = False
    allow_writes: bool = False
    allow_destructive: bool = False
    allow_uploads: bool = False
    screenshots: bool = False
    explore_clicks: bool = True
    infinite_scroll_steps: int = Field(default=2, ge=0, le=20)
    javascript: bool = True
    known_files: bool = True
    respect_robots: bool = False
    api_discovery: bool = True
    graphql_introspection: bool = True
    record_bodies: bool = True
    dependency_hosts: list[str] = Field(default_factory=list, max_length=100)
    exclude_patterns: list[str] = Field(default_factory=list, max_length=100)
    volatile_parameters: list[str] = Field(default_factory=lambda: ['csrf', 'csrf_token', '_csrf', 'nonce', 'cachebuster', '_', 'sid', 'sessionid'], max_length=100)
    field_values: dict[str, str] = Field(default_factory=dict, max_length=100)
    click_selectors: list[str] = Field(default_factory=lambda: ['a[href]', 'button', '[role=button]', 'input[type=submit]', '[onclick]'], max_length=30)
    definitions: list[dict] = Field(default_factory=list, max_length=20)
    user_agent: str = Field(default='AWE-Crawler/1.0', min_length=1, max_length=500)

    @field_validator('seeds')
    @classmethod
    def urls(cls, values): return list(dict.fromkeys(http_url(value) for value in values))

    @field_validator('exclude_patterns')
    @classmethod
    def patterns(cls, values):
        for value in values:
            if len(value) > 500: raise ValueError('Exclusion pattern too long')
            re.compile(value)
        return values

    @field_validator('dependency_hosts')
    @classmethod
    def hosts(cls, values):
        if any(not re.fullmatch(r'[A-Za-z0-9.*:_\[\]-]{1,253}', value) for value in values):
            raise ValueError('Dependency hosts must be hostnames or IP addresses')
        return values

    @model_validator(mode='after')
    def validate_actions(self):
        if len(json.dumps(self.model_dump())) > 10 * 1024 * 1024:
            raise ValueError('Crawl configuration exceeds 10 MiB')
        for persona in self.personas:
            for step in persona.steps:
                if step.action == 'navigate': http_url(step.value)
        if len({persona.name for persona in self.personas}) != len(self.personas):
            raise ValueError('Persona names must be unique')
        if any(c in self.user_agent for c in '\r\n\x00'): raise ValueError('Invalid user agent')
        return self


def public_options(options: CrawlOptions) -> dict:
    value = options.model_dump()
    value['personas'] = [{'name': p.name, 'session_id': p.session_id, 'authenticated': bool(p.login_url or p.steps or p.storage_state or p.headers or p.params),
                          'login_url': p.login_url, 'success_selector': p.success_selector, 'steps_count': len(p.steps)} for p in options.personas]
    value['field_values'] = {name: '[configured]' for name in options.field_values}
    value['definitions'] = [{'format': item.get('format', 'auto'), 'name': item.get('name', 'API definition')} for item in options.definitions]
    return value
