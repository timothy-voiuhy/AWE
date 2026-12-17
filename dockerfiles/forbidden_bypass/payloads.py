"""Deterministic, interleaved mutations; the connection origin never changes."""
from dataclasses import dataclass, field
from itertools import zip_longest

FAMILIES = ('paths', 'encodings', 'headers', 'rewrite', 'methods', 'protocol', 'query')


@dataclass
class Probe:
    id: str
    family: str
    target: str
    control: str
    headers: dict = field(default_factory=dict)
    control_headers: dict = field(default_factory=dict)
    method: str = 'GET'
    version: str = '1.1'
    strip_headers: bool = False
    omit_host: bool = False


def generate(path, control, query='', *, families=FAMILIES, allow_writes=False, tokens=(), header_payloads=()):
    groups = {family: [] for family in FAMILIES}

    def add(family, label, mutate=lambda p: p, headers=None, **kwargs):
        def request_target(p):
            changed = mutate(p)
            return (changed if changed.startswith('/') else '/' + changed) + ('?' + query if query else '')
        groups[family].append(Probe(
            f'{family}:{label}', family, request_target(path), request_target(control),
            headers(path) if headers else {}, headers(control) if headers else {}, **kwargs))

    for label, mutate in [
        ('trailing-slash', lambda p: p + '/'), ('double-trailing-slash', lambda p: p + '//'),
        ('dot-suffix', lambda p: p + '/.'), ('parent-suffix', lambda p: p + '/x/..'),
        ('semicolon-suffix', lambda p: p + ';'), ('semicolon-path', lambda p: p + ';/'),
        ('json-suffix', lambda p: p + '.json'), ('html-suffix', lambda p: p + '.html'),
        ('dot-prefix', lambda p: '/.' + p), ('parent-prefix', lambda p: '/x/..' + p),
        ('semicolon-prefix', lambda p: '/..;' + p), ('double-prefix', lambda p: '/' + p),
        ('upper-case', lambda p: p.upper()), ('lower-case', lambda p: p.lower()),
    ]:
        add('paths', label, mutate)
    # Insert parser-normalization tokens before, after, and between each slash.
    for index in range(min(path.count('/'), 12)):
        for token_index, token in enumerate(('.', '..;', ';', '%2e', '%252e', *tokens)):
            for placement in ('before', 'after', 'segment'):
                def mutate(p, index=index, token=token, placement=placement):
                    positions = [offset for offset, char in enumerate(p) if char == '/']
                    offset = positions[min(index, len(positions) - 1)]
                    return p[:offset] + token + p[offset:] if placement == 'before' else p[:offset + 1] + token + ('/' if placement == 'segment' else '') + p[offset + 1:]
                add('paths', f'slash-{index}-{token_index}-{placement}', mutate)
    for label, mutate in [
        ('encoded-slash', lambda p: p.replace('/', '%2f')),
        ('double-encoded-slash', lambda p: p.replace('/', '%252f')),
        ('encoded-letters', lambda p: ''.join(f'%{ord(c):02x}' if c.isascii() and c.isalpha() else c for c in p)),
        ('encoded-dot-prefix', lambda p: '/%2e' + p),
        ('encoded-parent-prefix', lambda p: '/%2e%2e' + p),
        ('encoded-backslash', lambda p: p.replace('/', '/%5c')),
        ('backslash', lambda p: p.replace('/', '/\\')),
        ('encoded-tab', lambda p: p + '%09'), ('encoded-space', lambda p: p + '%20'),
        ('encoded-question', lambda p: p + '%3f'), ('encoded-fragment', lambda p: p + '%23'),
        ('encoded-semicolon', lambda p: p + '%3b'), ('double-dot', lambda p: p + '/..%2f'),
        ('double-encoded-dot', lambda p: p + '/%252e'),
    ]:
        add('encodings', label, mutate)
    for index, values in enumerate(header_payloads):
        add('headers', f'custom-{index}', headers=lambda p, values=values: {key: value.replace('{path}', p) for key, value in values.items()})
    ip_headers = ('X-Forwarded-For', 'X-Real-IP', 'X-Originating-IP', 'X-Remote-IP',
                  'X-Remote-Addr', 'X-Client-IP', 'Client-IP', 'True-Client-IP',
                  'CF-Connecting-IP', 'Fastly-Client-IP', 'X-Cluster-Client-IP', 'X-ProxyUser-IP')
    for header in ip_headers:
        for suffix, value in [('v4', '127.0.0.1'), ('v6', '::1'), ('localhost', 'localhost')]:
            add('headers', header.lower() + '-' + suffix, headers=lambda _, h=header, v=value: {h: v})
    for label, headers in [
        ('forwarded', {'Forwarded': 'for=127.0.0.1;proto=https'}),
        ('forwarded-proto', {'X-Forwarded-Proto': 'https'}),
        ('forwarded-host', {'X-Forwarded-Host': 'localhost'}),
        ('forwarded-port', {'X-Forwarded-Port': '443'}),
        ('host-localhost', {'Host': 'localhost'}),
        ('host-loopback', {'Host': '127.0.0.1'}),
        ('trusted-pair', {'X-Forwarded-For': '127.0.0.1', 'X-Forwarded-Proto': 'https'}),
    ]:
        add('headers', label, headers=lambda _, h=headers: h)
    for header in ('X-Original-URL', 'X-Rewrite-URL', 'X-Original-URI', 'X-Forwarded-Uri'):
        add('rewrite', header.lower(), headers=lambda p, h=header: {h: p})
        add('rewrite', header.lower() + '-root', lambda _: '/', headers=lambda p, h=header: {h: p})
    for method in ('HEAD', 'OPTIONS', 'TRACE'):
        add('methods', method.lower(), method=method)
    for header in ('X-HTTP-Method-Override', 'X-Method-Override', 'X-HTTP-Method'):
        add('methods', header.lower(), headers=lambda _, h=header: {h: 'GET'})
        if allow_writes:
            add('methods', header.lower() + '-post', headers=lambda _, h=header: {h: 'GET'}, method='POST')
    if allow_writes:
        add('methods', 'empty-post', method='POST')
    add('protocol', 'http-1.0', version='1.0')
    add('protocol', 'http-1.0-minimal', version='1.0', strip_headers=True)
    add('protocol', 'http-1.0-no-host', version='1.0', strip_headers=True, omit_host=True)
    for label, suffix in [('slash', '/'), ('dot', '.'), ('semicolon', ';'), ('cache-buster', 'awe-bypass=1')]:
        sep = '&' if query else '?'
        groups['query'].append(Probe('query:' + label, 'query', path + ('?' + query if query else '') + sep + suffix,
                                    control + ('?' + query if query else '') + sep + suffix))
    seen = set()
    # Fair scheduling gives each selected family coverage even with a small budget.
    for batch in zip_longest(*(groups[family] for family in families)):
        for probe in batch:
            if probe is None:
                continue
            key = (probe.target, tuple(probe.headers.items()), probe.method, probe.version, probe.strip_headers, probe.omit_host)
            if key not in seen:
                seen.add(key)
                yield probe
