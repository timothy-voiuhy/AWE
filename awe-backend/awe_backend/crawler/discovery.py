"""Content discovery without executing downloaded scripts or remote references."""
from __future__ import annotations
import json
import re
from urllib.parse import urljoin, urlsplit, urlencode, quote
from xml.sax.saxutils import escape, quoteattr
from bs4 import BeautifulSoup
from defusedxml import ElementTree
import yaml
from .rules import canonical, fingerprint

JS_URL = re.compile(r'''["'`](https?://[^\s"'`<>]+|(?:/|\.\.?/)[^\s"'`<>\\]{1,2000})["'`]''')
JS_CALL = re.compile(r'''(?i)(fetch|axios\.(get|post|put|patch|delete|head|options))\s*\(\s*["'`]([^"'`]+)["'`]''')


def html_document(content, url):
    soup = BeautifulSoup(content, 'html.parser')
    base = urljoin(url, soup.base.get('href', '')) if soup.base else url
    links, forms = [], []
    for tag in soup.find_all(True, limit=20000):
        for attribute in ('href', 'src', 'action', 'data-url', 'data-href'):
            value = tag.get(attribute)
            if not isinstance(value, str) or not value or (value.startswith('#') and not value.startswith(('#/', '#!'))): continue
            if value.startswith(('javascript:', 'data:', 'mailto:', 'tel:', 'blob:')): continue
            links.append({'url': urljoin(base, value), 'source': url, 'kind': 'script' if tag.name == 'script' else 'link'})
        if tag.name == 'meta' and str(tag.get('http-equiv', '')).lower() == 'refresh':
            match = re.search(r'(?i)url\s*=\s*[\'"]?([^\'"]+)', tag.get('content', ''))
            if match: links.append({'url': urljoin(base, match[1]), 'source': url, 'kind': 'refresh'})
    for index, form in enumerate(soup.find_all('form', limit=100)):
        fields = []
        for node in form.find_all(['input', 'textarea', 'select'], limit=200):
            if not node.get('name') or node.has_attr('disabled'): continue
            kind = str(node.get('type', 'text')).lower()
            if kind in {'submit', 'button', 'reset'}: continue
            if kind in {'checkbox', 'radio'} and not node.has_attr('checked'): continue
            value = node.get('value', '')
            if node.name == 'textarea': value = node.text
            if node.name == 'select':
                choice = node.find('option', selected=True) or node.find('option')
                value = choice.get('value', choice.text) if choice else ''
            fields.append({'name': node['name'], 'type': kind, 'value': value, 'required': node.has_attr('required')})
        forms.append({'url': urljoin(base, form.get('action') or url), 'method': form.get('method', 'GET').upper(),
                      'enctype': form.get('enctype', 'application/x-www-form-urlencoded'), 'fields': fields, 'index': index, 'source': url})
    return {'links': links[:5000], 'forms': forms, 'title': soup.title.get_text(' ', strip=True)[:500] if soup.title else '', 'soup': soup}


def javascript_links(content, url):
    found = [{'url': urljoin(url, match[1]), 'source': url, 'kind': 'javascript'} for match in list(JS_URL.finditer(content))[:5000]]
    for match in list(JS_CALL.finditer(content))[:1000]:
        found.append({'url': urljoin(url, match[3]), 'source': url, 'kind': 'api', 'method': (match[2] or 'GET').upper()})
    return found


def xml_links(content, url):
    root = ElementTree.fromstring(content)
    return [{'url': urljoin(url, node.text.strip()), 'source': url, 'kind': 'sitemap'} for node in root.iter()
            if node.tag.rsplit('}', 1)[-1] == 'loc' and node.text][:10000]


def robots_links(content, url):
    found = []
    for line in content.splitlines():
        key, _, value = line.partition(':')
        value = value.split('#', 1)[0].strip()
        if key.strip().lower() in {'sitemap', 'allow', 'disallow'} and value and '*' not in value:
            found.append({'url': urljoin(url, value), 'source': url, 'kind': 'robots'})
    return found


def dom_signature(content, volatile=()):
    soup = BeautifulSoup(content[:2_000_000], 'html.parser')
    for node in soup(['script', 'style', 'noscript', 'svg']): node.decompose()
    structure = []
    for node in soup.find_all(True, limit=10000):
        attrs = {key: node.get(key) for key in ('name', 'type', 'role', 'aria-expanded', 'aria-selected', 'checked', 'disabled') if node.has_attr(key)}
        if node.has_attr('href'):
            try: attrs['href'] = canonical(node['href'], 'https://relative.invalid/', volatile)
            except ValueError: pass
        if node.name in {'button', 'a', 'h1', 'h2', 'h3', 'label', 'summary'}:
            attrs['text'] = re.sub(r'\b(?:[a-f0-9]{16,}|\d{6,})\b', '{volatile}', node.get_text(' ', strip=True))[:200]
        structure.append((node.name, attrs))
    return fingerprint(structure)


def sample(schema, document=None, depth=0):
    if not isinstance(schema, dict) or depth > 6: return 'awe'
    if '$ref' in schema:
        value = document or {}
        for part in schema['$ref'].removeprefix('#/').split('/'):
            value = value.get(part.replace('~1', '/').replace('~0', '~'), {}) if isinstance(value, dict) else {}
        return sample(value, document, depth + 1)
    for key in ('example', 'default'):
        if key in schema: return schema[key]
    if schema.get('enum'): return schema['enum'][0]
    if 'oneOf' in schema or 'anyOf' in schema: return sample((schema.get('oneOf') or schema['anyOf'])[0], document, depth + 1)
    kind = schema.get('type', 'object' if 'properties' in schema else 'string')
    if kind == 'object': return {name: sample(value, document, depth + 1) for name, value in list(schema.get('properties', {}).items())[:30]}
    if kind == 'array': return [sample(schema.get('items', {}), document, depth + 1)] * min(3, max(1, schema.get('minItems', 1)))
    if kind in {'integer', 'number'}: return max(1, schema.get('minimum', 1))
    if kind == 'boolean': return True
    return {'email': 'crawler@example.invalid', 'date': '2026-01-01', 'date-time': '2026-01-01T00:00:00Z', 'uuid': '00000000-0000-4000-8000-000000000001'}.get(schema.get('format'), 'awe')


def resolve(value, document, depth=0):
    if not isinstance(value,dict) or '$ref' not in value or depth>8:return value
    if not value['$ref'].startswith('#/'):return {}
    node=document
    for part in value['$ref'][2:].split('/'):
        node=node.get(part.replace('~1','/').replace('~0','~'),{}) if isinstance(node,dict) else {}
    return resolve(node,document,depth+1)


def api_operations(document, base):
    """Yield concrete candidate requests from OpenAPI/Swagger/Postman or WSDL."""
    if isinstance(document, str):
        if document.lstrip().startswith('<'): return wsdl_operations(document, base)
        try: document = json.loads(document)
        except ValueError:
            try:document = yaml.safe_load(document)
            except yaml.YAMLError:raise ValueError('Invalid JSON/YAML API definition') from None
    if not isinstance(document, dict): return []
    found = []
    if 'openapi' in document or 'swagger' in document:
        root = urljoin(base, '/')
        if document.get('servers'):
            server = document['servers'][0]
            root = server.get('url', base)
            for key, value in server.get('variables', {}).items(): root = root.replace('{' + key + '}', str(value.get('default', '')))
            root = urljoin(base, root)
        elif document.get('host'):
            root = (document.get('schemes') or [urlsplit(base).scheme])[0] + '://' + document['host'] + document.get('basePath', '')
        for path, entry in list(document.get('paths', {}).items())[:5000]:
            entry=resolve(entry,document)
            if not isinstance(entry, dict): continue
            for method, operation in entry.items():
                if method.lower() not in {'get', 'head', 'options', 'post', 'put', 'patch', 'delete', 'trace'} or not isinstance(operation, dict): continue
                target, query, headers, body = path, [], {}, ''
                for parameter in entry.get('parameters', []) + operation.get('parameters', []):
                    parameter=resolve(parameter,document)
                    value = parameter.get('example',sample(parameter.get('schema', parameter), document))
                    name = parameter.get('name', '')
                    if parameter.get('in') == 'path': target = target.replace('{' + name + '}', quote(str(value), safe=''))
                    elif parameter.get('in') == 'query': query.append((name, str(value)))
                    elif parameter.get('in') == 'body': body = json.dumps(value); headers['content-type'] = 'application/json'
                    elif parameter.get('in') == 'header' and name.lower() not in {'authorization', 'cookie', 'host'}: headers[name] = str(value)
                content = resolve(operation.get('requestBody', {}),document).get('content', {})
                if content:
                    mime = 'application/json' if 'application/json' in content else next(iter(content))
                    value = content[mime].get('example',sample(content[mime].get('schema', {}), document))
                    body = json.dumps(value) if 'json' in mime else urlencode(value) if isinstance(value, dict) else str(value)
                    headers['content-type'] = mime
                url = root.rstrip('/') + '/' + target.lstrip('/')
                if query: url += ('&' if '?' in url else '?') + urlencode(query)
                found.append({'url': url, 'method': method.upper(), 'headers': headers, 'body': body, 'kind': 'openapi', 'source': base})
    elif document.get('item'):
        variables = {item['key']: str(item.get('value', '')) for item in document.get('variable', []) if 'key' in item}
        def replace(value):
            for key, replacement in variables.items(): value = value.replace('{{' + key + '}}', replacement)
            return value
        def visit(items):
            for item in items[:5000]:
                if 'item' in item: visit(item['item']); continue
                request = item.get('request', {})
                if isinstance(request, str): request = {'url': request}
                url = request.get('url', '')
                if isinstance(url, dict): url = url.get('raw', '')
                request_body=request.get('body',{})
                payload=replace(request_body.get('raw',''))
                headers={h['key']: replace(h.get('value', '')) for h in request.get('header', []) if not h.get('disabled')}
                if request_body.get('mode')=='urlencoded':
                    payload=urlencode([(p['key'],replace(p.get('value',''))) for p in request_body.get('urlencoded',[]) if not p.get('disabled')]);headers.setdefault('content-type','application/x-www-form-urlencoded')
                elif request_body.get('mode')=='graphql':
                    payload=json.dumps(request_body.get('graphql',{}));headers.setdefault('content-type','application/json')
                found.append({'url': urljoin(base, replace(url)), 'method': request.get('method', 'GET').upper(),
                    'headers': headers,'body': payload, 'kind': 'postman', 'source': base})
        visit(document['item'])
    elif '__schema' in document or '__schema' in document.get('data', {}):
        found = graphql_operations(document if 'data' in document else {'data':document}, base)
    return found[:10000]


def wsdl_operations(content, base):
    root = ElementTree.fromstring(content)
    namespace = root.attrib.get('targetNamespace', '')
    endpoints = [node.attrib['location'] for node in root.iter() if node.tag.rsplit('}', 1)[-1] == 'address' and 'location' in node.attrib]
    operations = {}
    local=lambda tag:tag.rsplit('}',1)[-1].rsplit(':',1)[-1]
    elements={node.attrib['name']:node for node in root.iter() if local(node.tag)=='element' and 'name' in node.attrib}
    complex_types={node.attrib['name']:node for node in root.iter() if local(node.tag)=='complexType' and 'name' in node.attrib}
    messages={node.attrib['name']:node for node in root.iter() if local(node.tag)=='message' and 'name' in node.attrib}
    inputs={}
    def element_xml(node,depth=0):
        if depth>5:return ''
        if 'ref' in node.attrib:
            node=elements.get(local(node.attrib['ref']),node)
        name=node.attrib.get('name','value')
        if not re.fullmatch(r'[A-Za-z_][\w.-]*',name):return ''
        typed=complex_types.get(local(node.attrib.get('type','')),node)
        children=[]
        for child in typed:
            if local(child.tag)=='element':children.append(element_xml(child,depth+1))
            else:
                for member in child:
                    if local(member.tag)=='element':children.append(element_xml(member,depth+1))
                    elif local(member.tag) in {'sequence','all','choice'}:children.extend(element_xml(field,depth+1) for field in member if local(field.tag)=='element')
        text=''.join(children) or ('1' if local(node.attrib.get('type','')) in {'int','integer','long','decimal','float','double'} else 'true' if local(node.attrib.get('type',''))=='boolean' else 'awe')
        return f'<{name}>{text}</{name}>'
    for node in root.iter():
        if node.tag.rsplit('}', 1)[-1] == 'operation' and node.attrib.get('name'):
            name = node.attrib['name']
            action = next((child.attrib.get('soapAction', '') for child in node.iter() if 'soapAction' in child.attrib), '')
            operations[name] = action or operations.get(name, '')
            input_node=next((child for child in node if local(child.tag)=='input'),None)
            if input_node is not None and 'message' in input_node.attrib:inputs[name]=local(input_node.attrib['message'])
    result = []
    for endpoint in endpoints[:20]:
        for name, action in list(operations.items())[:500]:
            if not re.fullmatch(r'[A-Za-z_][\w.-]*',name):continue
            body=''
            document_style=False
            message=messages.get(inputs.get(name,''))
            if message is not None:
                for part in message:
                    element=elements.get(local(part.attrib.get('element','')))
                    if element is not None:body+=element_xml(element);document_style=True
                    elif part.attrib.get('name'):body+=element_xml(part)
            if not body:body=element_xml(elements[name]) if name in elements else f'<{name}/>'
            elif not document_style:body=f'<{name}>{body}</{name}>'
            envelope = f'<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body xmlns={quoteattr(namespace)}>{body}</soap:Body></soap:Envelope>'
            result.append({'url': urljoin(base, endpoint), 'method': 'POST', 'body': envelope,
                           'headers': {'content-type': 'text/xml; charset=utf-8', 'SOAPAction': action}, 'kind': 'soap', 'source': base})
    return result


GRAPHQL_INTROSPECTION = '{__schema{queryType{name} mutationType{name} types{kind name fields(includeDeprecated:true){name args{name defaultValue type{...TypeRef}} type{...TypeRef}} inputFields{name type{...TypeRef}} enumValues{name}}}} fragment TypeRef on __Type {kind name ofType{kind name ofType{kind name ofType{kind name ofType{kind name ofType{kind name ofType{kind name}}}}}}}'


def graphql_operations(value, url):
    schema = value.get('data', {}).get('__schema', {})
    types = {item['name']:item for item in schema.get('types', []) if item.get('name')}
    def unwrap(value):
        while value.get('ofType'): value = value['ofType']
        return value
    def literal(value, depth=0):
        if depth > 4: return 'null'
        if value.get('kind') == 'NON_NULL': return literal(value.get('ofType') or {}, depth + 1)
        if value.get('kind') == 'LIST': return '[' + literal(value.get('ofType') or {}, depth + 1) + ']'
        name = value.get('name', '')
        if name in {'Int','Float'}: return '1'
        if name == 'Boolean': return 'true'
        info = types.get(name, {})
        if info.get('kind') == 'ENUM': return next((item['name'] for item in info.get('enumValues',[])), 'null')
        if info.get('kind') == 'INPUT_OBJECT': return '{' + ','.join(item['name']+':'+literal(item['type'],depth+1) for item in info.get('inputFields',[])[:20]) + '}'
        return '"1"' if name == 'ID' else '"awe"'
    def selection(value, depth=0):
        info = types.get(unwrap(value).get('name', ''), {})
        if info.get('kind') not in {'OBJECT','INTERFACE','UNION'}: return ''
        if depth >= 2 or info.get('kind') == 'UNION': return '{__typename}'
        fields = []
        for field in info.get('fields', [])[:20]:
            if field.get('args'): continue
            fields.append(field['name'] + selection(field.get('type',{}), depth + 1))
        return '{' + ' '.join(fields or ['__typename']) + '}'
    result = []
    for kind, field in (('query', 'queryType'), ('mutation', 'mutationType')):
        root = schema.get(field) or {}
        for operation in root.get('fields') or types.get(root.get('name',''),{}).get('fields', []):
            args = ','.join(arg['name'] + ':' + literal(arg['type']) for arg in operation.get('args',[]))
            query = kind + ' {' + operation['name'] + ('(' + args + ')' if args else '') + selection(operation.get('type',{})) + '}'
            result.append({'url': url, 'method': 'POST', 'kind': 'graphql_' + kind, 'source': url,
                           'name': operation['name'], 'label':operation['name'], 'schema': operation, 'body':json.dumps({'query':query}),
                           'headers':{'content-type':'application/json'}, 'safety':'graphql_' + kind})
    return result
