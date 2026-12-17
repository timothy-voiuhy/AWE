"""Host membership parsing only. No DNS lookups or outbound requests."""
import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit


def service_endpoint(value: str) -> str:
    """Endpoint identity: origin and path, with query/fragment kept in evidence only."""
    if not isinstance(value, str) or len(value) > 4096 or any(char.isspace() or ord(char) < 32 for char in value) or '\\' in value:
        raise ValueError('Enter an HTTP(S) endpoint URL')
    try:
        value.encode('utf-8')
    except UnicodeError as exc:
        raise ValueError('Endpoint URLs must contain valid Unicode') from exc
    parts = urlsplit(value)
    if parts.scheme.lower() not in {'http', 'https'} or not parts.hostname or parts.username is not None or parts.password is not None:
        raise ValueError('Entry points must be HTTP(S) URLs without credentials')
    host = service_host(parts.hostname, wildcard=False)
    if ':' in host:
        host = '[' + host + ']'
    port = parts.port
    if port is not None and port != (443 if parts.scheme.lower() == 'https' else 80):
        host += ':' + str(port)
    return urlunsplit((parts.scheme.lower(), host, parts.path or '/', '', ''))


def service_host(value: str, *, wildcard: bool = True) -> str:
    value = value.strip()
    if not value or any(char.isspace() or ord(char) < 32 for char in value) or '\\' in value:
        raise ValueError('Enter a hostname, IP address or HTTP(S) URL')
    prefix = '*.' if value.startswith('*.') else ''
    if prefix:
        if not wildcard:
            raise ValueError('Wildcards are not supported here')
        value = value[2:]
    try:
        return ipaddress.ip_address(value.strip('[]')).compressed if not prefix else _domain(value, prefix)
    except ValueError:
        pass
    parsed = urlsplit(value if '://' in value else '//' + value)
    if parsed.scheme and parsed.scheme.lower() not in {'http', 'https'}:
        raise ValueError('Only HTTP(S) URLs are supported')
    if not parsed.hostname or parsed.username is not None or parsed.password is not None:
        raise ValueError('Hosts cannot contain credentials')
    parsed.port
    host = parsed.hostname.rstrip('.').lower()
    try:
        address = ipaddress.ip_address(host)
        if prefix:
            raise ValueError('IP addresses cannot use wildcards')
        return address.compressed
    except ValueError:
        return _domain(host, prefix)


def _domain(value: str, prefix: str = '') -> str:
    try:
        domain = value.rstrip('.').lower().encode('idna').decode('ascii')
    except UnicodeError as exc:
        raise ValueError('Invalid hostname') from exc
    if len(domain) > 253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in domain.split('.')):
        raise ValueError('Invalid hostname')
    if prefix and ('.' not in domain or re.fullmatch(r'[0-9.]+', domain)):
        raise ValueError('Use wildcard suffixes with domain names')
    return prefix + domain


def host_matches(host: str, patterns: list[str]) -> bool:
    return any(host.endswith(pattern[1:]) and host != pattern[2:] if pattern.startswith('*.') else host == pattern for pattern in patterns)
