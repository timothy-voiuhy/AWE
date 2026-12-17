"""Passive, bounded Wappalyzer-style signatures. Built-in rules are authored for AWE."""
from html.parser import HTMLParser
import time
import regex

from .context import headers

PACK_VERSION = 'awe-passive-1'
SUPPORTED_FIELDS = ['headers', 'cookies', 'meta', 'scriptSrc', 'html', 'scripts', 'url', 'implies', 'requires', 'excludes']


def builtin_signatures():
    rules = {}
    def header(name, key, pattern, category='Web servers', **extra):
        rules[name] = dict(headers={key: pattern}, categories=[category], **extra)
    def resource(name, pattern, category='JavaScript libraries', **extra):
        rules[name] = dict(scriptSrc=pattern, categories=[category], **extra)
    for name, token in [('nginx', 'nginx'), ('Apache HTTP Server', 'Apache'), ('Microsoft IIS', 'Microsoft-IIS'), ('Caddy', 'Caddy'),
                        ('LiteSpeed', 'LiteSpeed'), ('OpenResty', 'openresty'), ('Apache Tomcat', 'Apache-Coyote'), ('Jetty', 'Jetty'), ('Envoy', 'envoy'), ('Traefik', 'Traefik')]:
        header(name, 'server', r'\b' + token + r'(?:/([\d.]+))?\b\;version:\1')
    header('PHP', 'x-powered-by', r'\bPHP(?:/([\d.]+))?\b\;version:\1', 'Programming languages')
    header('ASP.NET', 'x-powered-by', r'\bASP\.NET\b', 'Web frameworks')
    rules['ASP.NET']['headers']['x-aspnet-version'] = r'^([\d.]+)$\;version:\1'
    header('Express', 'x-powered-by', r'^Express$', 'Web frameworks')
    header('Next.js', 'x-powered-by', r'^Next\.js$', 'Web frameworks')
    rules['Next.js']['html'] = r'<script[^>]{0,2048}\bid=["\x27]__NEXT_DATA__|/_next/static/'
    header('Cloudflare', 'server', r'\bcloudflare\b', 'CDN')
    rules['Cloudflare']['headers']['cf-ray'] = r'.+'
    header('CloudFront', 'x-cache', r'\bcloudfront\b', 'CDN')
    header('Fastly', 'x-served-by', r'\bcache-[\w-]+\b', 'CDN', confidence=60)
    header('Varnish', 'via', r'\bvarnish\b', 'Caching')
    rules['Varnish']['headers']['x-varnish'] = r'^\d'
    header('Akamai', 'server', r'\bAkamaiGHost\b', 'CDN')
    header('Amazon S3', 'server', r'^AmazonS3$', 'Storage')
    header('Google Frontend', 'server', r'^Google Frontend$', 'Web servers')
    for name, pattern in [('jQuery', r'jquery(?:-|\.)([\d.]+)(?:\.min)?\.js\;version:\1'),
                          ('React', r'(?:^|/)react(?:-dom)?(?:@|-|/)([\d.]+)[^/]*\.js\;version:\1'),
                          ('Vue.js', r'(?:^|/)vue(?:@|-|/)([\d.]+)[^/]*\.js\;version:\1'),
                          ('AngularJS', r'angular(?:-|\.)([\d.]+)(?:\.min)?\.js\;version:\1'),
                          ('Bootstrap', r'bootstrap(?:@|-|/)([\d.]+)[^/]*\.js\;version:\1'),
                          ('Lodash', r'lodash(?:@|-|/)([\d.]+)[^/]*\.js\;version:\1'),
                          ('Alpine.js', r'(?:^|/)alpinejs(?:@|/)'), ('HTMX', r'(?:^|/)htmx(?:\.min)?\.js'),
                          ('Axios', r'(?:^|/)axios(?:[./@-])'), ('Moment.js', r'(?:^|/)moment(?:[./@-])'),
                          ('D3.js', r'(?:^|/)d3(?:[./@-])'), ('Svelte', r'(?:^|/)svelte(?:[./@-])')]:
        resource(name, pattern)
    rules['Nuxt'] = dict(html=r'<script[^>]{0,2048}\bid=["\x27]__NUXT_DATA__|/_nuxt/', categories=['Web frameworks'])
    rules['Angular'] = dict(html=r'<[^>]{1,2048}\bng-version=["\x27]([\d.]+)\;version:\1', categories=['Web frameworks'])
    rules['Tailwind CSS'] = dict(html=r'<script[^>]{0,2048}\bsrc=["\x27][^"\x27]{0,1024}cdn\.tailwindcss\.com', categories=['UI frameworks'])
    for name in ['WordPress', 'Drupal', 'Joomla', 'Ghost', 'Hugo', 'Gatsby', 'Jekyll', 'Docusaurus', 'MediaWiki']:
        rules[name] = dict(meta={'generator': '^' + regex.escape(name) + r'(?:\s+([\d.]+))?\b\;version:\1'}, categories=['CMS' if name in {'WordPress', 'Drupal', 'Joomla', 'Ghost', 'MediaWiki'} else 'Static site generators'])
    rules['WordPress']['html'] = r'<(?:link|script|img)[^>]{0,2048}/wp-(?:content|includes)/'
    rules['Drupal']['headers'] = {'x-generator': r'^Drupal(?:\s+([\d.]+))?\b\;version:\1'}
    rules['WooCommerce'] = dict(html=r'<(?:link|script)[^>]{0,2048}/plugins/woocommerce/', categories=['Ecommerce'], implies='WordPress')
    for name, pattern in [('Shopify', r'<(?:link|script)[^>]{0,2048}cdn\.shopify\.com/'),
                          ('Magento', r'<script[^>]{0,2048}/mage/'), ('Wix', r'<(?:link|script)[^>]{0,2048}(?:wixstatic\.com|parastorage\.com)/'),
                          ('Squarespace', r'<(?:link|script)[^>]{0,2048}static[\w.-]*\.squarespace\.com/'),
                          ('Webflow', r'<html[^>]{0,2048}\bdata-wf-(?:site|page)='), ('Keycloak', r'<(?:link|script)[^>]{0,2048}/resources/[^/]+/(?:login|account)/')]:
        rules[name] = dict(html=pattern, categories=['Ecommerce' if name in {'Shopify', 'Magento'} else 'CMS' if name != 'Keycloak' else 'Authentication'])
    for name, cookie in [('Django', 'csrftoken'), ('Laravel', 'laravel_session'), ('Ruby on Rails', '_rails_session'), ('Flask', 'session')]:
        if name == 'Flask':
            continue  # A generic session cookie does not identify a framework.
        rules[name] = dict(cookies={cookie: ''}, categories=['Web frameworks'], confidence=70)
    resource('Google Analytics', r'(?:www\.)?googletagmanager\.com/gtag/js|google-analytics\.com/(?:analytics|ga)\.js', 'Analytics')
    resource('Google Tag Manager', r'googletagmanager\.com/gtm\.js', 'Tag managers')
    resource('Matomo', r'(?:^|/)(?:matomo|piwik)\.js', 'Analytics')
    resource('Sentry', r'(?:browser\.sentry-cdn\.com|js\.sentry-cdn\.com)/', 'Monitoring')
    resource('Stripe', r'js\.stripe\.com/', 'Payments')
    resource('PayPal', r'(?:www\.)?paypal\.com/sdk/js', 'Payments')
    return rules


BUILTIN_SIGNATURES = builtin_signatures()


def patterns(value):
    return [value] if isinstance(value, str) else [v for v in value[:100] if isinstance(v, str)] if isinstance(value, list) else []


def detect(ctx, signatures=None):
    signatures = BUILTIN_SIGNATURES if signatures is None else signatures
    response_headers = headers(ctx.response)
    fields = {'headers': {key: [value] for key, value in response_headers.items()}, 'cookies': {}, 'meta': {}, 'scriptSrc': {'': []},
              'html': {'': [ctx.text]}, 'scripts': {'': [ctx.text] if 'javascript' in response_headers.get('content-type', '') else []}, 'url': {'': [ctx.url]}}
    for cookie in response_headers.get('set-cookie', '').split(', '):
        name, _, value = cookie.partition('=')
        if name.strip():
            fields['cookies'][name.strip().lower()] = [value.split(';', 1)[0]]

    class Tags(HTMLParser):
        count = 0
        def handle_starttag(self, tag, attrs):
            self.count += 1
            if self.count > 15000 or not ctx.budget():
                raise ValueError('Technology HTML budget reached')
            attrs = dict(attrs)
            if tag == 'script' and attrs.get('src'):
                fields['scriptSrc'][''].append(attrs['src'][:4096])
            if tag == 'meta' and (attrs.get('name') or attrs.get('property')):
                name = (attrs.get('name') or attrs['property']).lower()
                fields['meta'].setdefault(name, []).append((attrs.get('content') or '')[:4096])
    if 'html' in response_headers.get('content-type', ''):
        try:
            parser = Tags(convert_charrefs=True); parser.feed(ctx.text); parser.close()
        except (ValueError, RecursionError):
            ctx.warnings.append('Technology HTML extraction is partial.')
    found = {}
    deadline = min(ctx.deadline, time.monotonic() + .75)
    for name, definition in list(signatures.items())[:5000]:
        if time.monotonic() > deadline:
            ctx.warnings.append('Technology signature budget reached; detection is partial.'); break
        if not isinstance(definition, dict):
            continue
        matches = []
        for field, options in fields.items():
            wanted = definition.get(field)
            wanted = wanted if isinstance(wanted, dict) else {'': wanted}
            for key, values in wanted.items():
                for pattern in patterns(values):
                    expression, *parameters = pattern.split('\\;')
                    tags = dict(p.partition(':')[::2] for p in parameters if ':' in p)
                    for source in options.get(str(key).lower(), []):
                        if time.monotonic() > deadline:
                            break
                        try:
                            match = regex.search(expression, source, regex.I, timeout=.01)
                            if not match:
                                continue
                            version = regex.sub(r'\\([0-9]+)', lambda m: (match.group(int(m[1])) or '') if int(m[1]) <= match.re.groups else '', tags.get('version', ''))[:128]
                            score = max(0, min(100, int(tags.get('confidence', definition.get('confidence', 100)))))
                        except (ValueError, IndexError, regex.error, TimeoutError):
                            ctx.warnings.append('A technology signature failed or timed out; detection is partial.'); continue
                        matches.append(dict(field=field, key=str(key), version=version, confidence=score, sample=match[0][:200]))
                        break
        if matches:
            found[name] = dict(name=name, version=next((m['version'] for m in matches if m['version']), ''),
                               categories=definition.get('categories', [str(c) for c in definition.get('cats', [])])[:20],
                               confidence=max(m['confidence'] for m in matches) / 100, evidence=matches[:10], implied=False)
    for _ in range(5):
        changed = False
        for name, item in list(found.items()):
            definition = signatures.get(name, {})
            required = patterns(definition.get('requires'))
            if required and not all(value in found for value in required):
                found.pop(name, None); continue
            for excluded in patterns(definition.get('excludes')):
                found.pop(excluded, None)
            for implied in patterns(definition.get('implies')):
                implied = implied.split('\\;', 1)[0]
                if implied not in found:
                    found[implied] = dict(name=implied, version='', categories=signatures.get(implied, {}).get('categories', []),
                                         confidence=min(item['confidence'], .5), evidence=[dict(field='implies', source=name)], implied=True)
                    changed = True
        if not changed:
            break
    return list(found.values())[:100]


def technology_rule(ctx):
    for item in detect(ctx):
        fields = {e['field'] for e in item['evidence']}
        section = 'response.headers' if fields & {'headers', 'cookies'} else 'response.body'
        source = '\n'.join(key + ': ' + value for key, value in headers(ctx.response).items()) if section == 'response.headers' else None
        ctx.emit('technology', 'technology', item['name'] + (' ' + item['version'] if item['version'] else ''),
                 'Technology fingerprint from already captured evidence. Versions and implied technologies are observations requiring contextual review.',
                 key=item['name'].casefold(), confidence='high' if item['confidence'] >= .9 else 'medium' if item['confidence'] >= .5 else 'low',
                 details={**item, 'url': ctx.url, 'provider': 'awe-passive', 'signature_pack': PACK_VERSION}, section=section, source=source)
