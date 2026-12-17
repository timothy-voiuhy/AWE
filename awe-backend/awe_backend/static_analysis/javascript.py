"""Local, bounded syntax-tree inspection. Never evaluates application code."""
import json
import re
import time
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urljoin, urlsplit

from tree_sitter import Language, Parser
import tree_sitter_javascript

from .context import Context, display_url, identity_url

LANGUAGE = Language(tree_sitter_javascript.language())
ASSET = re.compile(r'\.(?:png|jpe?g|gif|webp|ico|woff2?|ttf|css|svg|mp[34])(?:[?#]|$)', re.I)
SOURCES = {'location.search', 'location.hash', 'location.href', 'document.URL', 'document.documentURI', 'document.referrer', 'document.cookie', 'window.name'}


@dataclass
class Value:
    literal: str | None = None
    sources: tuple = ()
    kind: str = ''
    properties: dict = field(default_factory=dict)


class JavaScript:
    def __init__(self, context: Context, code: str, base_offset: int = 0):
        self.ctx, self.code, self.base = context, code, base_offset
        self.raw = code.encode('utf-8')
        self.deadline = min(context.deadline, time.monotonic() + 1.5)
        self.visited = 0
        self.network_literals = set()

    def text(self, node):
        return self.raw[node.start_byte:node.end_byte].decode('utf-8', errors='replace') if node else ''

    def offset(self, node):
        return self.base + len(self.raw[:node.start_byte].decode('utf-8', errors='replace'))

    def member(self, node):
        if node is None:
            return ''
        if node.type in ('identifier', 'property_identifier'):
            return self.text(node)
        if node.type == 'member_expression':
            return self.member(node.child_by_field_name('object')) + '.' + self.member(node.child_by_field_name('property'))
        if node.type == 'subscript_expression':
            index = node.child_by_field_name('index')
            key = self.literal(index)
            return self.member(node.child_by_field_name('object')) + '.' + (key or '')
        return ''

    def literal(self, node):
        if not node:
            return None
        raw = self.text(node)
        if node.type == 'string':
            try:
                if raw.startswith('"'):
                    return json.loads(raw)
                # Decode common JS escapes without executing the string.
                return re.sub(r'\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|([\\\'"/nrt]))', lambda m: chr(int(m[1] or m[2], 16)) if m[1] or m[2] else {'n': '\n', 'r': '\r', 't': '\t'}.get(m[3], m[3]), raw[1:-1])
            except (ValueError, TypeError):
                return None
        if node.type == 'template_string':
            return re.sub(r'\$\{[^}]*\}', '{expression}', raw[1:-1])
        return None

    def value(self, node, env, depth=0):
        if node is None:
            return Value()
        if depth > 30 or time.monotonic() > self.deadline:
            warning = 'JavaScript expression budget reached; flow coverage is partial.'
            if warning not in self.ctx.warnings:
                self.ctx.warnings.append(warning)
            return Value()
        literal = self.literal(node)
        if literal is not None:
            children = [self.value(c, env, depth + 1) for c in node.named_children if c.type == 'template_substitution']
            return Value(literal, tuple(s for v in children for s in v.sources))
        if node.type == 'identifier':
            return env.get(self.text(node), Value())
        member = self.member(node)
        root = member.split('.')[0]
        normalized = member.removeprefix('window.') if member.startswith('window.location.') else member
        if normalized in SOURCES and root not in env:
            return Value(sources=((normalized, self.offset(node)),))
        if node.type == 'object':
            props = {}
            for pair in node.named_children[:100]:
                key = pair.child_by_field_name('key')
                if key:
                    props[self.literal(key) or self.text(key)] = self.value(pair.child_by_field_name('value'), env, depth + 1)
            return Value(properties=props)
        if node.type == 'member_expression':
            obj = self.value(node.child_by_field_name('object'), env, depth + 1)
            prop = self.text(node.child_by_field_name('property'))
            if prop in obj.properties:
                return obj.properties[prop]
        if node.type in ('call_expression', 'new_expression'):
            function = node.child_by_field_name('function') or node.child_by_field_name('constructor')
            name = self.member(function)
            args_node = node.child_by_field_name('arguments')
            args = [self.value(c, env, depth + 1) for c in (args_node.named_children[:20] if args_node else [])]
            sources = tuple(s for arg in args for s in arg.sources)
            if name in ('URLSearchParams', 'window.URLSearchParams'):
                return Value(sources=sources, kind='search-params')
            if name == 'JSON.stringify' and args:
                return Value(sources=sources, properties=args[0].properties)
            if name == 'DOMPurify.sanitize' and 'DOMPurify' not in env:
                return Value()  # Recognized HTML sanitizer only; no broad sanitizer guessing.
            if name.endswith(('.get', '.getItem')):
                obj = self.value(function.child_by_field_name('object'), env, depth + 1) if function and function.type == 'member_expression' else Value()
                if obj.kind == 'search-params':
                    return Value(sources=obj.sources)
                if name in ('localStorage.getItem', 'sessionStorage.getItem') and root not in env:
                    return Value(sources=((name, self.offset(node)),))
            return Value(sources=sources)
        children = [self.value(c, env, depth + 1) for c in node.named_children[:30]]
        sources = tuple(dict.fromkeys(s for v in children for s in v.sources))[:10]
        if node.type == 'binary_expression' and len(children) == 2 and all(v.literal is not None for v in children) and '+' in self.text(node):
            return Value(''.join(v.literal for v in children)[:4096], sources)
        return Value(sources=sources)

    def endpoint(self, value: str, node, method='UNKNOWN'):
        if not value or len(value) > 4096 or ASSET.search(value) or not re.match(r'^(?:https?://|wss?://|/[^/]|\./|\.\./)', value):
            return
        try:
            absolute = urljoin(self.ctx.url, value)
            parts = urlsplit(absolute)
            if parts.scheme not in ('http', 'https', 'ws', 'wss'):
                return
            parameters = list(dict.fromkeys(k for k, _ in parse_qsl(parts.query, keep_blank_values=True, max_num_fields=100)))
            url = display_url(absolute)
            if method != 'UNKNOWN':
                self.network_literals.add(node.start_byte)
            self.ctx.emit('javascript', 'endpoint', 'JavaScript endpoint reference', 'A URL literal or template is present in captured JavaScript. It has not been requested or verified.',
                          key=identity_url(absolute) + ':' + method, confidence='high' if '{expression}' not in value else 'medium', offset=self.offset(node), length=len(self.text(node)),
                          details=dict(endpoint=url, method=method, parameters=parameters, dynamic='{expression}' in value, in_scope=bool(self.ctx.matches(absolute))))
            for parameter in parameters:
                self.parameter(parameter, node, 'URL query', endpoint=url)
        except ValueError:
            pass

    def parameter(self, name, node, api, endpoint=''):
        if not name or len(name) > 200:
            return
        self.ctx.emit('javascript', 'parameter', 'JavaScript parameter: ' + name, 'A named request field or URL parameter is present in captured code. Runtime use is not verified.',
                      key=api + ':' + (identity_url(endpoint) if endpoint else '') + ':' + name, confidence='high', offset=self.offset(node), length=len(self.text(node)), details=dict(parameter=name, api=api, endpoint=endpoint))

    def flow(self, node, value, sink, kind='dom-flow'):
        if value.sources:
            self.ctx.emit('javascript', kind, 'DOM source-to-sink candidate' if kind == 'dom-flow' else 'Client-side request URL control',
                          'Bounded local static flow from a browser-controlled source. Reachability, sanitization and runtime behavior require review; this is not a confirmed vulnerability.',
                          key=sink + ':' + ','.join(s[0] for s in value.sources), severity='low', confidence='low', offset=self.offset(node), length=len(self.text(node)),
                          details=dict(sink=sink, sources=[dict(expression=s[0], offset=s[1], line=self.ctx.text.count('\n', 0, s[1]) + 1) for s in value.sources], analysis='local static flow'))

    def walk(self, node, env, depth=0):
        self.visited += 1
        if self.visited > 30000 or depth > 70 or time.monotonic() > self.deadline:
            raise TimeoutError('JavaScript traversal budget reached.')
        if node.type in ('function_declaration', 'function_expression', 'arrow_function', 'method_definition'):
            local = dict(env)
            parameters = node.child_by_field_name('parameters') or node.child_by_field_name('parameter')
            if parameters:
                stack = [parameters]
                while stack:
                    child = stack.pop()
                    if child.type == 'identifier':
                        local[self.text(child)] = Value()
                    stack.extend(child.named_children)
            body = node.child_by_field_name('body')
            if body:
                self.walk(body, local, depth + 1)
            return
        if node.type in ('program', 'statement_block'):
            env = dict(env)
            # Hoist local names so shadowed browser globals are not treated as sources.
            for child in node.named_children:
                if child.type in ('lexical_declaration', 'variable_declaration'):
                    for declaration in child.named_children:
                        name = declaration.child_by_field_name('name')
                        if name and name.type == 'identifier':
                            env[self.text(name)] = Value()
                elif child.type == 'function_declaration':
                    name = child.child_by_field_name('name')
                    if name:
                        env[self.text(name)] = Value()
        if node.type == 'variable_declarator':
            name, value = node.child_by_field_name('name'), node.child_by_field_name('value')
            if name and name.type == 'identifier':
                env[self.text(name)] = self.value(value, env)
        if node.type == 'assignment_expression':
            left, right = node.child_by_field_name('left'), node.child_by_field_name('right')
            value = self.value(right, env)
            if left and left.type == 'identifier':
                env[self.text(left)] = value
            elif left:
                name = self.member(left)
                if name.endswith(('.innerHTML', '.outerHTML', '.srcdoc')):
                    self.flow(node, value, name)
        if node.type == 'call_expression':
            function = node.child_by_field_name('function')
            name = self.member(function)
            args_node = node.child_by_field_name('arguments')
            args = args_node.named_children[:20] if args_node else []
            values = [self.value(c, env) for c in args]
            if name in ('eval', 'Function', 'document.write', 'document.writeln', 'setTimeout', 'setInterval') or name.endswith('.insertAdjacentHTML'):
                index = 1 if name.endswith('.insertAdjacentHTML') else 0
                if len(values) > index:
                    self.flow(node, values[index], name)
            request_call = name in ('fetch', 'window.fetch', 'axios', 'WebSocket', 'EventSource') or name.startswith('axios.') or name.endswith('.open')
            if request_call and values:
                index = 1 if name.endswith('.open') else 0
                method = values[0].literal if index else name.rsplit('.', 1)[-1].upper() if name.startswith('axios.') else 'GET'
                config = values[0] if name == 'axios' else values[1] if len(values) > 1 and not index else Value()
                method = config.properties.get('method', Value(method)).literal or method
                destination = config.properties.get('url', values[index] if len(values) > index else Value())
                if len(values) > index:
                    if destination.literal:
                        self.endpoint(destination.literal, args[index], method or 'UNKNOWN')
                    self.flow(node, destination, name, 'request-url-control')
                for field in ('body', 'data', 'params'):
                    for parameter in config.properties.get(field, Value()).properties:
                        self.parameter(parameter, node, name + '.' + field, display_url(urljoin(self.ctx.url, destination.literal)) if destination.literal else '')
                if name in ('axios.post', 'axios.put', 'axios.patch') and len(values) > 1:
                    for parameter in values[1].properties:
                        self.parameter(parameter, node, name + '.data')
            if name.endswith(('.get', '.set', '.append')) and values and values[0].literal:
                obj = self.value(function.child_by_field_name('object'), env) if function and function.type == 'member_expression' else Value()
                if obj.kind == 'search-params':
                    self.parameter(values[0].literal, args[0], name)
        if node.type in ('string', 'template_string'):
            literal = self.literal(node)
            if literal and node.start_byte not in self.network_literals:
                self.endpoint(literal, node)
        for child in node.named_children:
            self.walk(child, env, depth + 1)

    def run(self):
        parser = Parser(LANGUAGE)
        # Native parser timeout bounds malformed/minified input as well as Python traversal.
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', DeprecationWarning)
            parser.timeout_micros = 250000
        try:
            tree = parser.parse(self.raw)
            if tree.root_node.has_error:
                self.ctx.warnings.append('JavaScript contains unsupported or malformed syntax; extraction is partial.')
            self.walk(tree.root_node, {})
        except (ValueError, TimeoutError, RecursionError):
            self.ctx.warnings.append('JavaScript parse or traversal budget reached; extraction is partial.')
