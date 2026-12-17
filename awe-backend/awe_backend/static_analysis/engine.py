"""Versioned rule registry for passive, captured-message analysis."""
import html
from html.parser import HTMLParser
import json
import math
import re
from urllib.parse import quote, urljoin, urlsplit

from .context import Context, TOKEN, headers, display_url, identity_url
from .javascript import JavaScript
from .models import AnalysisSettings, RULE_IDS
from .technology import technology_rule
from .service_facts import capture_facts

URL_INPUT = re.compile(r'(?:^|[._\[\]-])(?:url|uri|endpoint|callback|webhook|redirect|redirect_uri|destination|proxy|feed|image_url|remote|target|return_url)(?:$|[._\[\]-])', re.I)
SECRET = re.compile(r'''(?i)(?<![\w.-])([\w.-]{0,80}(?:api[_-]?key|secret|password|access[_-]?token|client[_-]?secret)[\w.-]{0,80})["']?\s{0,12}[:=]\s{0,12}["']([^\s"'<>]{12,200})["']''')
PLACEHOLDER = re.compile(r'example|placeholder|your[_-]|changeme|replace|sample|dummy|\$\{|process\.env|import\.meta|^x+$|^0+$', re.I)


def credential_matches(text):
    for match in TOKEN.finditer(text):
        yield match.start(), match[0], 'Provider token or signed token'
    for match in SECRET.finditer(text):
        value = match[2]
        counts = {c: value.count(c) for c in set(value)}
        entropy = -sum((n / len(value)) * math.log2(n / len(value)) for n in counts.values())
        if not PLACEHOLDER.search(value) and entropy >= 3.2:
            yield match.start(2), value, 'Credential assignment'
    for match in re.finditer(r'-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----', text):
        end = text.find('-----END ', match.end())
        yield match.start(), text[match.start():min(len(text), end + 60 if end >= 0 else match.end() + 2000)], 'Private key material'


def secrets(ctx):
    for offset, value, label in ctx.credentials:
        ctx.emit('secrets', 'credential', label, 'Credential-shaped material is present in a captured response. The captured value has not been validated.',
                 key=ctx.fingerprint(value), confidence='medium', severity='medium', offset=offset, length=len(value), details=dict(type=label, value=value, fingerprint=ctx.fingerprint(value)[:16]))


def reflections(ctx):
    mime = headers(ctx.response).get('content-type', '').lower()
    for item in ctx.inputs:
        if not ctx.budget():
            break
        value = item['value']
        if len(value) < 4 or value.isdigit() or len(value) > 2048 or value.isspace():
            continue
        variants = dict.fromkeys([(value, 'literal'), (html.escape(value, quote=True), 'HTML-escaped'), (quote(value, safe=''), 'URL-encoded'), (json.dumps(value, ensure_ascii=False)[1:-1], 'JSON-escaped')])
        seen = set()
        for (encoded, encoding) in variants:
            if encoded in seen:
                continue
            seen.add(encoded)
            start = 0
            for _ in range(3):
                offset = ctx.text.find(encoded, start)
                if offset < 0:
                    break
                context = 'text'
                if 'html' in mime:
                    before = ctx.text[max(0, offset - 4096):offset].lower()
                    if before.rfind('<script') > before.rfind('</script'):
                        context = 'script'
                    elif before.rfind('<!--') > before.rfind('-->'):
                        context = 'HTML comment'
                    elif before.rfind('<') > before.rfind('>'):
                        context = 'HTML tag or attribute'
                    else:
                        context = 'HTML text'
                elif 'json' in mime:
                    context = 'JSON'
                elif 'javascript' in mime:
                    context = 'JavaScript'
                ctx.emit('reflection', 'reflection', 'Reflected input: ' + item['name'], 'A captured request value occurs in the response. The surrounding syntax, encoding and browser behavior must be reviewed before drawing a security conclusion.',
                         key=item['location'] + ':' + item['name'] + ':' + context + ':' + encoding, confidence='high', offset=offset, length=len(encoded),
                         details=dict(parameter=item['name'], value=value, input_location=item['location'], context=context, encoding=encoding, context_analysis='bounded lexical context'))
                start = offset + len(encoded)


def url_inputs(ctx):
    for item in ctx.inputs:
        value = item['value']
        url_value = bool(re.match(r'^(?:https?|ftp|file|gopher)://|^//[^/]', value, re.I))
        if url_value or URL_INPUT.search(item['name']):
            ctx.emit('url-input', 'url-input', 'URL-taking input: ' + item['name'], 'This request field may select a destination. A field name or URL value does not prove a server-side fetch or SSRF.',
                     key=item['location'] + ':' + item['name'], confidence='medium' if url_value else 'low', section='request.inputs', source=item['name'] + '=' + value,
                     details=dict(parameter=item['name'], value=value, input_location=item['location'], contains_url=url_value, observed_scheme=urlsplit(value).scheme[:20] if url_value else '', server_fetch_verified=False))


class Document(HTMLParser):
    def __init__(self, ctx):
        super().__init__(convert_charrefs=True)
        self.ctx = ctx
        self.lines = [0]
        self.lines.extend(m.end() for m in re.finditer('\n', ctx.text))
        self.script_start = None
        self.scripts = []
        self.elements = 0

    def position(self):
        line, column = self.getpos()
        return self.lines[min(line - 1, len(self.lines) - 1)] + column

    def handle_starttag(self, tag, attrs):
        self.elements += 1
        if self.elements > 15000 or not self.ctx.budget():
            raise ValueError('HTML element budget reached.')
        attrs = dict(attrs)
        offset = self.position()
        if tag == 'script' and not attrs.get('src') and attrs.get('type', '').lower() in ('', 'module', 'text/javascript', 'application/javascript', 'text/ecmascript', 'application/ecmascript'):
            self.script_start = offset + len(self.get_starttag_text() or '')
        if 'discovery' not in self.ctx.disabled:
            for attribute in ('href', 'src', 'action', 'formaction'):
                value = attrs.get(attribute)
                if not value or value.startswith(('#', 'javascript:', 'data:', 'mailto:')):
                    continue
                endpoint = urljoin(self.ctx.url, value)
                if urlsplit(endpoint).scheme not in ('http', 'https'):
                    continue
                if tag in ('img', 'link', 'source', 'video', 'audio') and attribute == 'src':
                    continue
                self.ctx.emit('discovery', 'endpoint', 'HTML reference', 'A link, form action or resource reference is present in the captured document. No request was sent.',
                              key=identity_url(endpoint) + ':' + tag, confidence='high', offset=offset, length=len(self.get_starttag_text() or ''),
                              details=dict(endpoint=display_url(endpoint), element=tag, attribute=attribute, method=attrs.get('method', 'GET').upper() if tag == 'form' else 'UNKNOWN', in_scope=bool(self.ctx.matches(endpoint))))
            if tag in ('input', 'select', 'textarea', 'button') and attrs.get('name'):
                parameter = attrs['name'][:200]
                self.ctx.emit('discovery', 'parameter', 'Form parameter: ' + parameter, 'A named form control is present in captured HTML.', key=parameter, confidence='high', offset=offset,
                              details=dict(parameter=parameter, input_type=attrs.get('type', tag)))

    def handle_endtag(self, tag):
        if tag == 'script' and self.script_start is not None:
            if len(self.scripts) < 20:
                self.scripts.append((self.script_start, self.ctx.text[self.script_start:self.position()]))
            self.script_start = None


def discovery(ctx):
    for item in ctx.inputs:
        ctx.emit('discovery', 'parameter', 'Request parameter: ' + item['name'], 'A named input and its value were observed in a captured request.',
                 key=item['location'] + ':' + item['name'], confidence='high', section='request.inputs', source=item['name'] + '=' + item['value'], details=dict(parameter=item['name'], value=item['value'], input_location=item['location']))
    if 'json' in headers(ctx.response).get('content-type', ''):
        try:
            value = json.loads(ctx.text)
            if isinstance(value, dict) and ('openapi' in value or 'swagger' in value) and isinstance(value.get('paths'), dict):
                bases = [urljoin(ctx.url, server['url']) for server in value.get('servers', [])[:5] if isinstance(server, dict) and isinstance(server.get('url'), str)] if isinstance(value.get('servers'), list) else []
                if not bases and isinstance(value.get('host'), str):
                    schemes = value.get('schemes')
                    scheme = next((s for s in schemes if s in ('http', 'https')), urlsplit(ctx.url).scheme) if isinstance(schemes, list) else urlsplit(ctx.url).scheme
                    bases = [scheme + '://' + value['host'] + (value.get('basePath', '') if isinstance(value.get('basePath', ''), str) else '')]
                bases = bases or [urljoin(ctx.url, '/')]
                for path, operations in list(value['paths'].items())[:100]:
                    for method, operation in (operations.items() if isinstance(operations, dict) else []):
                        if method.lower() not in ('get', 'put', 'post', 'delete', 'options', 'head', 'patch', 'trace'):
                            continue
                        params = operation.get('parameters', []) if isinstance(operation, dict) else []
                        shared_params = operations.get('parameters', [])
                        params = (params if isinstance(params, list) else []) + (shared_params if isinstance(shared_params, list) else [])
                        for base in bases:
                            endpoint = base.rstrip('/') + '/' + path.lstrip('/')
                            if urlsplit(endpoint).scheme not in ('http', 'https'):
                                continue
                            ctx.emit('discovery', 'endpoint', 'API definition endpoint', 'An operation is declared in a captured OpenAPI document. It has not been requested.', key=method + ':' + identity_url(endpoint),
                                     confidence='high', details=dict(endpoint=display_url(endpoint), method=method.upper(), in_scope=bool(ctx.matches(endpoint)), parameters=[p.get('name', '') for p in params[:50] if isinstance(p, dict)]))
        except (ValueError, RecursionError, AttributeError):
            pass


def disclosure(ctx):
    patterns = [
        ('stack-trace', 'Debug stack trace', r'Traceback \(most recent call last\):|\bat [\w.$]+\([^\n]{1,200}:\d+:?\d*\)|(?:Fatal error|Warning):[^\n]{1,120}\bon line \d+|Exception in thread'),
        ('source-map', 'Source-map reference', r'(?:sourceMappingURL|sourceURL)\s*=\s*[^\s*<>]{1,2048}'),
        ('internal-address', 'Internal address reference', r'\b(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})\b'),
    ]
    for kind, title, pattern in patterns:
        for match in list(re.finditer(pattern, ctx.text))[:10]:
            ctx.emit('disclosure', kind, title, 'This metadata occurs in captured content. Review its sensitivity and deployment context.', key=kind + ':' + ctx.fingerprint(match[0]),
                     confidence='medium', severity='low' if kind == 'stack-trace' else 'info', offset=match.start(), length=len(match[0]))
    if 'json' in headers(ctx.response).get('content-type', '') or ctx.url.split('?', 1)[0].endswith('.map'):
        try:
            value = json.loads(ctx.text)
            if isinstance(value, dict) and value.get('version') == 3 and isinstance(value.get('sources'), list):
                ctx.emit('disclosure', 'source-map', 'Captured JavaScript source map', 'Source-map metadata is already present in the captured response. Referenced files are not fetched.', key='source-map', confidence='high',
                         details=dict(sources=value['sources'][:50], embedded_sources=sum(isinstance(s, str) and bool(s) for s in value.get('sourcesContent', [])[:100]), referenced_files_fetched=False))
        except (ValueError, RecursionError, TypeError):
            pass


def configuration(ctx):
    raw_headers = ctx.response.get('headers') or {}
    for name, values in raw_headers.items() if isinstance(raw_headers, dict) else []:
        if name.lower() != 'set-cookie':
            continue
        for cookie in values if isinstance(values, list) else [str(values)]:
            segments = cookie.split(';')
            cookie_name = segments[0].split('=', 1)[0].strip()[:100]
            flags = {s.strip().split('=', 1)[0].lower() for s in segments[1:]}
            missing = (['Secure'] if ctx.url.startswith('https:') and 'secure' not in flags else []) + (['HttpOnly'] if 'httponly' not in flags else []) + (['SameSite'] if 'samesite' not in flags else [])
            if missing:
                ctx.emit('configuration', 'cookie-flags', 'Cookie attributes: ' + cookie_name, 'Some cookie attributes are absent. JavaScript-readable or cross-site cookies can be intentional; review the cookie purpose.',
                         key=cookie_name, confidence='high', section='response.headers', source='Set-Cookie: ' + cookie, details=dict(cookie=cookie_name, missing=missing))
    hdr = headers(ctx.response)
    if hdr.get('access-control-allow-origin') == 'null' or (hdr.get('access-control-allow-origin') == '*' and hdr.get('access-control-allow-credentials', '').lower() == 'true'):
        ctx.emit('configuration', 'cors', 'CORS configuration observation', 'Review the captured CORS header combination. Browser enforcement and origin handling must be assessed before concluding exposure.', key='cors', confidence='high', section='response.headers', source='CORS headers', details={k: v for k, v in hdr.items() if k.startswith('access-control-')})


REGISTRY = {'technology': technology_rule, 'reflection': reflections, 'url-input': url_inputs, 'discovery': discovery, 'secrets': secrets, 'disclosure': disclosure, 'configuration': configuration}


def analyze(capture: dict, settings: AnalysisSettings, secret_key: str, matches) -> dict:
    ctx = Context(capture, secret_key, settings.max_body_bytes, matches)
    ctx.disabled = set(settings.disabled_rules)
    ctx.credentials = list(credential_matches(ctx.text))[:100]
    for rule_id, rule in REGISTRY.items():
        if rule_id not in ctx.disabled and ctx.budget():
            try:
                rule(ctx)
            except Exception:
                ctx.warnings.append(f'{rule_id}: rule failed; coverage is partial.')
    mime = headers(ctx.response).get('content-type', '').lower()
    if 'html' in mime or ctx.text.lstrip().lower().startswith(('<!doctype html', '<html')):
        document = Document(ctx)
        try:
            document.feed(ctx.text)
            document.close()
        except (ValueError, RecursionError):
            ctx.warnings.append('HTML parsing budget reached; extraction is partial.')
        if 'javascript' not in ctx.disabled:
            if len(document.scripts) > 10 or document.script_start is not None:
                ctx.warnings.append('Inline script count or completeness limit reached; extraction is partial.')
            for offset, code in document.scripts[:10]:
                if not ctx.budget():
                    break
                if code.strip():
                    JavaScript(ctx, code, offset).run()
    elif 'javascript' not in ctx.disabled and ('javascript' in mime or re.search(r'\.(?:m?js)(?:\?|$)', ctx.url)):
        JavaScript(ctx, ctx.text).run()
    facts = capture_facts(ctx)
    assert set(REGISTRY) | {'javascript', 'service-discovery'} == RULE_IDS
    # One occurrence per finding/capture, retaining multiple bounded evidence locations.
    findings = {}
    for finding in ctx.findings:
        identifier = finding['id']
        if identifier not in findings:
            findings[identifier] = {**finding, 'evidence': []}
        if len(findings[identifier]['evidence']) < 5 and finding['evidence'] not in findings[identifier]['evidence']:
            findings[identifier]['evidence'].append(finding['evidence'])
    return dict(findings=list(findings.values()), service_facts=facts, warnings=list(dict.fromkeys(ctx.warnings)), coverage='partial' if ctx.warnings else 'complete')
