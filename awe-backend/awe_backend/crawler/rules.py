"""Scope, canonical request identity and bounded crawl-trap recognition."""
import fnmatch
import hashlib
import json
import re
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit, quote, unquote
from .models import CrawlOptions, http_url

DANGEROUS = re.compile(r'(?i)(?:^|[\W_])(logout|log.?out|sign.?out|delete|destroy|remove|purchase|checkout|unsubscribe|deactivate|terminate|reset.?password|pay.?now)(?:$|[\W_])')
STATIC = re.compile(r'\.(?:png|jpe?g|gif|webp|ico|woff2?|ttf|otf|mp[34]|avi|mov|zip|tar|gz|pdf|exe|dmg)(?:$|[?#])', re.I)


def canonical(value, base='', volatile=(), keep_fragment=False):
    value = http_url(urljoin(base, value))
    parsed = urlsplit(value)
    host = parsed.hostname.lower().encode('idna').decode()
    if ':' in host: host = '[' + host + ']'
    port = parsed.port
    netloc = host + (f':{port}' if port and port != {'http': 80, 'https': 443}[parsed.scheme] else '')
    # Decode only unreserved characters; an encoded slash must stay distinct.
    path = re.sub(r'%([0-9a-fA-F]{2})', lambda m: chr(int(m[1], 16)) if re.fullmatch(r'[A-Za-z0-9._~-]', chr(int(m[1], 16))) else '%' + m[1].upper(), parsed.path or '/')
    decoded_path=path
    for _ in range(3):decoded_path=unquote(decoded_path)
    if '\\' in decoded_path or any(part in {'.', '..'} for part in decoded_path.split('/')):
        # Browsers and origin servers can normalize these differently.
        raise ValueError('Ambiguous URL path')
    query = urlencode([(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True) if k.lower() not in {x.lower() for x in volatile}], doseq=True)
    return urlunsplit((parsed.scheme, netloc, path, query, parsed.fragment if keep_fragment else ''))


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(',', ':')).encode()).hexdigest()


def path_pattern(url):
    parsed = urlsplit(url)
    path = re.sub(r'(?i)(?<=/)(?:\d+|[a-f0-9]{16,}|[a-f0-9-]{32,})(?=/|$)', '{id}', parsed.path)
    return parsed.netloc + path + '?' + '&'.join(sorted({key for key, _ in parse_qsl(parsed.query)}))


class CrawlScope:
    def __init__(self, target, scope, options: CrawlOptions):
        self.options = options
        self.target = canonical(target or options.seeds[0])
        self.entries = scope.get('entries', []) if isinstance(scope, dict) else scope.model_dump()['entries']
        self.subdomains = scope.get('include_subdomains', True) if isinstance(scope, dict) else scope.include_subdomains
        self.exclusions = [re.compile(pattern, re.I) for pattern in options.exclude_patterns]

    def _matches(self, url, entry):
        value, kind = entry['value'], entry.get('entry_type', 'domain')
        parsed = urlsplit(url)
        if kind == 'regex':
            try: return bool(re.search(value, url))
            except re.error: return False
        if kind == 'url':
            try:
                base = urlsplit(canonical(value))
                return (parsed.scheme, parsed.netloc) == (base.scheme, base.netloc) and (parsed.path == base.path or parsed.path.startswith(base.path.rstrip('/') + '/'))
            except ValueError: return False
        host = (urlsplit(value if '://' in value else 'https://' + value).hostname or value).lower()
        if kind == 'wildcard' or host.startswith('*.'): return fnmatch.fnmatch(parsed.hostname, host) or parsed.hostname == host.removeprefix('*.')
        return parsed.hostname == host or (self.subdomains and parsed.hostname.endswith('.' + host))

    def reason(self, url, *, navigation=True, action=''):
        try: clean = canonical(url)
        except (ValueError, UnicodeError): return 'unsupported_url'
        decoded = unquote(unquote(unquote(clean)))
        if any(rx.search(clean) or rx.search(decoded) for rx in self.exclusions): return 'excluded_pattern'
        if any(self._matches(candidate, entry) for candidate in {clean, decoded} for entry in self.entries if not entry['in_scope']): return 'excluded_project_scope'
        includes = [entry for entry in self.entries if entry['in_scope']]
        if includes:
            allowed = any(self._matches(clean, entry) for entry in includes)
        else:
            base, parsed = urlsplit(self.target), urlsplit(clean)
            allowed = parsed.hostname == base.hostname or (self.subdomains and parsed.hostname.endswith('.' + base.hostname))
        if not allowed and not navigation:
            allowed = any(fnmatch.fnmatch(urlsplit(clean).hostname, host) for host in self.options.dependency_hosts)
        if not allowed: return 'outside_scope'
        label=re.sub(r'([a-z])([A-Z])',r'\1 \2',unquote(clean) + ' ' + action)
        if navigation and not self.options.allow_destructive and DANGEROUS.search(label): return 'excluded_action'
        return ''
