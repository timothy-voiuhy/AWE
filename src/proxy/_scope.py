"""Project scope matching for interception, with live project-file updates."""
from __future__ import annotations

import fnmatch
import ipaddress
import json
from pathlib import Path
import re
import threading
from urllib.parse import urlsplit


def _host(value):
    try:
        return str(ipaddress.ip_address(value.strip('[]')))
    except ValueError:
        pass
    parsed = urlsplit(value if '://' in value else '//' + value)
    host = (parsed.hostname or '').lower().rstrip('.')
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return host.encode('idna').decode('ascii')


class ProjectScope:
    def __init__(self, target: str, scope: dict):
        self.target = _host(target)
        self.subdomains = scope.get('include_subdomains', True)
        entries = scope.get('entries', [])
        if type(self.subdomains) is not bool or not isinstance(entries, list) or len(entries) > 1000:
            raise ValueError('Invalid project scope')
        self.valid = True
        self.rules = []
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get('value'), str) or not entry['value'].strip() or len(entry['value']) > 2048 or type(entry.get('in_scope', True)) is not bool:
                raise ValueError('Invalid project scope entry')
            value, kind = entry['value'].strip(), entry.get('entry_type', 'domain')
            if kind not in {'domain', 'wildcard', 'url', 'regex'}:
                raise ValueError('Unknown project scope type')
            match = None
            if kind == 'regex':
                try: match = re.compile(value, re.IGNORECASE)
                except re.error: pass
            elif kind == 'url':
                parsed = urlsplit(value if '://' in value else 'https://' + value)
                try:
                    match = (parsed.scheme.lower(), _host(value), parsed.port or (443 if parsed.scheme.lower() == 'https' else 80), parsed.path or '/', parsed.query)
                except ValueError:
                    pass
            elif kind == 'wildcard':
                match = _host(value if '*' in value else '*.' + value.lstrip('.'))
            elif kind == 'domain':
                match = _host(value.lstrip('*.'))
            if not match: self.valid = False
            self.rules.append((entry.get('in_scope', True), kind, match))

    @staticmethod
    def _domain(host, domain, children):
        if not domain: return False
        try:
            ipaddress.ip_address(domain)
            children = False
        except ValueError:
            pass
        return host == domain or (children and host.endswith('.' + domain))

    def matches(self, url: str) -> bool:
        if not self.valid: return False
        try:
            parsed = urlsplit(url)
            if parsed.scheme.lower() not in {'http', 'https'} or not parsed.hostname: return False
            host = _host(url)
            port = parsed.port or (443 if parsed.scheme.lower() == 'https' else 80)
        except ValueError:
            return False
        def matches(kind, rule, excluded=False):
            if rule is None: return False
            if kind == 'regex': return bool(rule.search(host))
            if kind == 'url':
                scheme, domain, required_port, path, query = rule
                # Literal path prefix; path case is significant, host case is not.
                if parsed.scheme.lower() != scheme or host != domain or port != required_port:
                    return False
                request_path = parsed.path or '/'
                if query:
                    return request_path == path and parsed.query.startswith(query)
                return request_path.startswith(path)
            if kind == 'wildcard':
                return fnmatch.fnmatchcase(host, rule) or (rule.startswith('*.') and host == rule[2:])
            return self._domain(host, rule, self.subdomains or excluded)
        if any(matches(kind, rule, True) for included, kind, rule in self.rules if not included): return False
        included = [(kind, rule) for include, kind, rule in self.rules if include]
        if not included: return self._domain(host, self.target, self.subdomains)
        return any(matches(kind, rule) for kind, rule in included)


class ProjectScopeSource:
    """Cache compiled rules; stat the atomically replaced scope files on each check."""
    def __init__(self, project_id: str, directory: str):
        self.project_id = project_id
        self.directory = Path(directory)
        self._stamp = None
        self._scope = None
        self._lock = threading.RLock()

    def matches(self, url: str) -> bool:
        with self._lock:
            try:
                metadata = self.directory / '.awe-project.json'
                scope_file = self.directory / '.awe-scope.json'
                def stamp(path):
                    try:
                        stat = path.stat()
                        return stat.st_mtime_ns, stat.st_size, stat.st_ino
                    except FileNotFoundError:
                        return None
                signature = stamp(metadata), stamp(scope_file)
                if signature != self._stamp or self._scope is None:
                    project = json.loads(metadata.read_text(encoding='utf-8'))
                    if project.get('id') != self.project_id: return False
                    scope = json.loads(scope_file.read_text(encoding='utf-8')) if signature[1] is not None else {}
                    self._scope = ProjectScope(project['target'], scope)
                    self._stamp = signature
                return self._scope.matches(url)
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                # Unknown scope must never widen interception to all hosts.
                self._scope = None
                return False
