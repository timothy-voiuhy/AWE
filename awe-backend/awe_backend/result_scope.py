"""Read-only result classification using the proxy's project scope policy."""
import ipaddress
import re
import sys
from urllib.parse import urljoin, urlsplit


def web_url(value):
    if not isinstance(value, str) or not value or len(value) > 16384 or any(c.isspace() or ord(c) < 32 for c in value) or '\\' in value:
        return None
    try:
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in {'http', 'https'} or not parsed.hostname or parsed.username is not None or parsed.password is not None:
            return None
        parsed.port
        if host_url(parsed.netloc) is None:
            return None
        return value
    except ValueError:
        return None


def host_url(value, port=None):
    if not isinstance(value, str) or not value or len(value) > 2048 or any(c.isspace() for c in value) or any(c in value for c in '/\\@?#|'):
        return None
    value = value.rstrip('.')
    try:
        address = ipaddress.ip_address(value.strip('[]'))
        host = '[' + str(address) + ']' if address.version == 6 else str(address)
        value = host
    except ValueError:
        pass
    try:
        parsed = urlsplit('https://' + value)
        host = parsed.hostname
        if not host:
            return None
        ip = None
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            domain = host.encode('idna').decode('ascii')
            if len(domain) > 253 or not all(re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', label) for label in domain.split('.')):
                return None
        explicit_port = parsed.port
        if explicit_port is None and port is not None:
            if isinstance(port, bool) or not str(port).isdigit() or not 0 <= int(port) <= 65535:
                return None
            value += ':' + str(port)
        if ip and ip.version == 6 and not value.startswith('['):
            return None
        return 'https://' + value + '/'
    except (ValueError, UnicodeError):
        return None


def result_target(row):
    """Return (URL, complete URL vs host-only). Never scope DNS answers,
    redirect destinations or related_host provenance as the result's owner."""
    data = row.data
    for field in ('url', 'endpoint'):
        value = data.get(field)
        if value:
            url = web_url(value)
            if url and row.category == 'fuzz' and isinstance(data.get('path'), str) and data['path']:
                url = web_url(urljoin(url.rstrip('/') + '/', data['path']))
            return (url, True) if url else (None, False)
    if row.category == 'subdomain':
        return host_url(data.get('domain') or row.result_key), False
    if row.category == 'dns':
        return host_url(data.get('name')), False
    for field in ('host', 'hostname', 'domain', 'subdomain', 'ip', 'address'):
        if data.get(field):
            return host_url(data[field], data.get('port') if row.category == 'portscan' else None), False
    # Generic typed outputs may carry an explicit URL as their value or key.
    # Names, technologies, wordlists and organizational text stay unclassified.
    for field in ('value', 'extra'):
        if url := web_url(data.get(field)):
            return url, True
    return web_url(row.result_key), True


class ResultScope:
    def __init__(self, target, scope, legacy_src_dir):
        source = str(legacy_src_dir)
        if source not in sys.path:
            sys.path.insert(0, source)
        from proxy._scope import ProjectScope
        self.policy = None
        try:
            values = scope.model_dump(mode='json')
            self.policy = ProjectScope(target, values)
            if not self.policy.valid:
                return
            host_entries = [entry for entry in values['entries'] if entry['entry_type'] != 'url']
            self.host_policy = ProjectScope(target, {**values, 'entries': host_entries})
            # The canonical matcher handles exclusions independently of positive
            # URL-only rules when a record identifies just a host.
            self.exclusions = ProjectScope(target, {**values, 'entries': [entry for entry in host_entries if not entry['in_scope']]
                                          + [dict(value='*', entry_type='wildcard', in_scope=True)]})
            self.host_inclusions = any(entry['in_scope'] for entry in host_entries)
            self.url_hosts = {urlsplit(entry['value'] if '://' in entry['value'] else 'https://' + entry['value']).hostname
                              for entry in values['entries'] if entry['entry_type'] == 'url' and entry['in_scope']}
            self.url_hosts = {host.lower().rstrip('.').encode('idna').decode('ascii') for host in self.url_hosts if host}
        except (ValueError, UnicodeError):
            self.policy = None

    def classify(self, row):
        if self.policy is None or not self.policy.valid:
            return None
        url, complete = result_target(row)
        if not url:
            return None
        if complete:
            return self.policy.matches(url)
        if not self.exclusions.matches(url):
            return False
        if self.host_inclusions and self.host_policy.matches(url):
            return True
        host = urlsplit(url).hostname.lower().rstrip('.').encode('idna').decode('ascii')
        if host in self.url_hosts:
            return None  # A host-only record cannot establish a path/scheme/port match.
        if self.url_hosts:
            return False
        return self.host_policy.matches(url)

    def annotate(self, rows):
        return [row.model_copy(update={'in_scope': self.classify(row)}) for row in rows]
