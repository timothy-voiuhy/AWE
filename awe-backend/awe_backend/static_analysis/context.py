"""Bounded original capture values, evidence locations and stable identifiers."""
import base64
import hashlib
import hmac
import json
import math
import re
import time
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

TOKEN = re.compile(r'\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{25,}|github_pat_[A-Za-z0-9_]{30,}|sk_live_[A-Za-z0-9]{16,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b')


def display_url(value: str) -> str:
    """Retain the original URL, including encoding, query, userinfo and fragment."""
    return value[:4096]


def identity_url(value: str) -> str:
    """Legacy normalization exclusively for hashed IDs; never use as evidence.

    Retaining this format preserves reviews and deduplication when reprocessing
    observations created before original-value display was introduced.
    """
    try:
        parts = urlsplit(value)
        hostname = parts.hostname or ''
        if ':' in hostname:
            hostname = f'[{hostname}]'
        netloc = hostname + (f':{parts.port}' if parts.port else '')
        return urlunsplit((parts.scheme, netloc, parts.path, urlencode([(k, '[redacted]') for k, _ in parse_qsl(parts.query, keep_blank_values=True, max_num_fields=300)]), ''))[:4096]
    except (ValueError, TypeError):
        return '[invalid URL]'


def headers(message: dict) -> dict[str, str]:
    raw = message.get('headers') or {}
    if not isinstance(raw, dict):
        return {}
    return {str(k).lower(): ', '.join(map(str, v)) if isinstance(v, list) else str(v) for k, v in raw.items()}


def body_text(message: dict, limit: int) -> tuple[str, bool]:
    value = message.get('body') or ''
    if not isinstance(value, (str, bytes)):
        return '', False
    clipped = len(value) > limit * 2
    value = value[:limit * 2]
    try:
        raw = base64.b64decode(value, validate=False) if message.get('body_encoding') == 'base64' else value.encode('utf-8') if isinstance(value, str) else value
    except (ValueError, TypeError):
        return '', True
    clipped |= len(raw) > limit or bool(message.get('body_truncated'))
    raw = raw[:limit]
    mime = headers(message).get('content-type', '').lower()
    if '\x00'.encode() in raw or (mime and not any(t in mime for t in ('text', 'json', 'javascript', 'xml', 'html', 'graphql', 'form-urlencoded', 'svg'))):
        return '', clipped
    return raw.decode('utf-8', errors='replace'), clipped


def request_inputs(request: dict, text: str) -> list[dict]:
    items: list[dict] = []
    try:
        items += [dict(name=k[:200], value=v[:4096], location='query') for k, v in parse_qsl(urlsplit(str(request.get('url', ''))).query, keep_blank_values=True, max_num_fields=300)]
    except ValueError:
        pass
    content_type = headers(request).get('content-type', '')
    if 'form-urlencoded' in content_type:
        try:
            items += [dict(name=k[:200], value=v[:4096], location='form') for k, v in parse_qsl(text, keep_blank_values=True, max_num_fields=300)]
        except ValueError:
            pass
    elif 'json' in content_type:
        try:
            stack = [('', json.loads(text), 0)]
            while stack and len(items) < 300:
                name, value, depth = stack.pop()
                if depth > 8:
                    continue
                if isinstance(value, dict):
                    stack.extend((f'{name}.{k}'.lstrip('.')[:200], v, depth + 1) for k, v in list(value.items())[:100])
                elif isinstance(value, list):
                    stack.extend((f'{name}[{i}]', v, depth + 1) for i, v in enumerate(value[:30]))
                elif isinstance(value, (str, int, float)):
                    items.append(dict(name=name, value=str(value)[:4096], location='json'))
        except (ValueError, RecursionError):
            pass
    return items[:300]


@dataclass
class Context:
    capture: dict
    secret_key: str
    max_body_bytes: int
    matches: object

    def __post_init__(self):
        self.request = self.capture.get('request') or {}
        self.response = self.capture.get('response') or {}
        self.url = str(self.request.get('url') or '')
        self.method = str(self.request.get('method') or self.capture.get('method') or 'GET')[:20]
        self.request_text, request_clipped = body_text(self.request, self.max_body_bytes)
        self.text, response_clipped = body_text(self.response, self.max_body_bytes)
        self.inputs = request_inputs(self.request, self.request_text)
        self.findings: list[dict] = []
        self.deadline = time.monotonic() + 3
        self.warnings = ['Body truncated; coverage is partial.'] if request_clipped or response_clipped else []
        if self.response.get('body') and not self.text and not response_clipped:
            self.warnings.append('Binary or unsupported response body excluded from text analysis.')

    def fingerprint(self, value: str) -> str:
        return hmac.new(self.secret_key.encode(), value.encode(), hashlib.sha256).hexdigest()

    def budget(self):
        if time.monotonic() <= self.deadline:
            return True
        if 'Capture analysis time budget reached.' not in self.warnings:
            self.warnings.append('Capture analysis time budget reached.')
        return False

    def snippet(self, source, start, end):
        return source[start:end][:2048]

    def emit(self, rule: str, kind: str, title: str, description: str, *, key: str = '', confidence: str = 'medium', severity: str = 'info', offset: int = 0, length: int = 0, section: str = 'response.body', details: dict | None = None, source: str | None = None):
        if not self.budget():
            return
        if len(self.findings) >= 200:
            if 'Observation limit reached.' not in self.warnings:
                self.warnings.append('Observation limit reached.')
            return
        source = self.text if source is None else source
        offset = max(0, min(offset, len(source)))
        start, end = max(0, offset - 100), min(len(source), offset + min(length, 400) + 140)
        # Stable across captures and generations; raw sensitive discriminators are HMACed.
        identity = '\n'.join((rule, kind, self.method, identity_url(self.url), key))
        evidence = dict(capture_id=str(self.capture.get('_id', '')), section=section, offset=offset, length=length,
                        line=source.count('\n', 0, offset) + 1, column=offset - source.rfind('\n', 0, offset),
                        snippet=self.snippet(source, start, end), snippet_start=start)
        self._detail_nodes = 300
        data = self._bounded_data(details or {})
        self.findings.append(dict(id=self.fingerprint(identity)[:32], rule_id=rule, kind=kind, title=title[:300],
                                  description=description, confidence=confidence, severity=severity, url=display_url(self.url), method=self.method,
                                  details=data, evidence=evidence))

    def _bounded_data(self, value, depth=0):
        self._detail_nodes -= 1
        if depth > 5 or self._detail_nodes < 0:
            return '[bounded]'
        if isinstance(value, str):
            return value[:1000]
        if isinstance(value, dict):
            return {str(k)[:200]: self._bounded_data(v, depth + 1) for k, v in list(value.items())[:100]}
        if isinstance(value, list):
            return [self._bounded_data(v, depth + 1) for v in value[:100]]
        if isinstance(value, float) and not math.isfinite(value):
            return None
        return value
