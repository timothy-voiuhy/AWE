"""HTTP/1 wire transport preserving dot segments and percent-encoded targets."""
import hashlib
import http.client
import json
import re
import ssl
import socket
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit


class ConfigError(ValueError):
    pass


class BudgetExhausted(RuntimeError):
    pass


def origin(url):
    try:
        parts = urlsplit(url)
        port = parts.port or (443 if parts.scheme == 'https' else 80)
        if parts.scheme not in {'http', 'https'} or not parts.hostname or parts.username or parts.password or any(ord(c) < 33 for c in url):
            raise ValueError()
        return parts.scheme, parts.hostname.encode('idna').decode('ascii'), port
    except (ValueError, TypeError, UnicodeError):
        raise ConfigError('Provide an HTTP(S) URL without credentials, whitespace, or control characters') from None


def redact_url(url):
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode([(key, '[redacted]') for key, _ in parse_qsl(parts.query, keep_blank_values=True)]), ''))


def redact_request_line(line):
    method, target, version = line.split(' ', 2)
    path, separator, _ = target.partition('?')
    return f'{method} {path}{"?[redacted]" if separator else ""} {version}'


def validate_headers(headers):
    if not isinstance(headers, dict) or len(headers) > 100:
        raise ConfigError('Provide at most 100 request headers')
    for key, val in headers.items():
        if not isinstance(key, str) or not isinstance(val, str) or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", key) or any(ord(c) < 32 or ord(c) == 127 for c in val):
            raise ConfigError('Invalid request header')
        try:
            val.encode('latin-1')
        except UnicodeError:
            raise ConfigError('Header values must be HTTP-compatible text') from None


def context(value, url):
    if isinstance(value, str):
        if len(value.encode()) > 65536:
            raise ConfigError('Request context exceeds 64 KiB')
        value = json.loads(value or '{}')
    if not isinstance(value, dict):
        raise ConfigError('Request context must be a JSON object')
    value = dict(value)
    if 'raw_request' in value:
        raw = value['raw_request']
        if not isinstance(raw, str):
            raise ConfigError('Captured request must be text')
        head, _, body = raw.replace('\r\n', '\n').partition('\n\n')
        lines = head.splitlines()
        method, target, version = lines[0].split(' ', 2)
        if not version.startswith('HTTP/') or (target.startswith(('http:', 'https:')) and origin(target) != origin(url)):
            raise ConfigError('Captured request must use the selected origin')
        headers = {}
        for line in lines[1:]:
            name, separator, content = line.partition(':')
            if not separator:
                raise ConfigError('Invalid captured header')
            headers[name.strip()] = content.strip()
        value.update(method=method, headers=headers, body=body)
    if value.get('url') and origin(urljoin(url, value['url'])) != origin(url):
        raise ConfigError('Request context must use the selected origin')
    headers = value.get('headers', {})
    validate_headers(headers)
    value['headers'] = {key: val for key, val in headers.items() if key.lower() not in {'host', 'content-length', 'transfer-encoding', 'connection', 'accept-encoding', 'proxy-authorization'}}
    value['method'] = str(value.get('method', 'GET')).upper()
    if value['method'] not in {'GET', 'HEAD', 'OPTIONS', 'TRACE', 'POST', 'PUT', 'PATCH', 'DELETE'}:
        raise ConfigError('Unsupported baseline method')
    body = value.get('body', '')
    if isinstance(body, (dict, list)):
        body = json.dumps(body)
        if not any(key.lower() == 'content-type' for key in value['headers']):
            value['headers']['Content-Type'] = 'application/json'
    if not isinstance(body, str) or len(body.encode()) > 65536:
        raise ConfigError('Request body must be text or JSON at most 64 KiB')
    value['body'] = body.encode()
    return value


@dataclass
class Response:
    status: int
    body: bytes
    id: str
    truncated: bool = False


class Transport:
    def __init__(self, config, primary):
        self.config, self.primary = config, primary
        self.scheme, self.host, self.port = origin(config['url'])
        self.base = urlunsplit((self.scheme, urlsplit(config['url']).netloc, '', '', ''))
        self.records = []
        self.started = time.monotonic()
        self.ssl = ssl.create_default_context()
        if config.get('insecure_tls'):
            self.ssl.check_hostname = False
            self.ssl.verify_mode = ssl.CERT_NONE

    def available(self, count=1):
        return len(self.records) + count <= self.config['max_requests'] and time.monotonic() - self.started < self.config['max_duration']

    def request(self, target, *, method=None, headers=None, version='1.1', strip_headers=False, omit_host=False, purpose='probe', probe_id='baseline', empty_body=False):
        if not self.available():
            raise BudgetExhausted('Execution budget exhausted')
        if not target.startswith('/') or any(ord(c) < 33 or ord(c) > 126 for c in target):
            raise ConfigError('Request targets must be escaped paths without control characters')
        method = method or self.primary['method']
        selected = {} if strip_headers else dict(self.primary['headers'])
        for key, value in (headers or {}).items():
            selected = {name: val for name, val in selected.items() if name.lower() != key.lower()}
            selected[key] = value
        # Correct framing only; this scanner does not send ambiguous CL/TE requests.
        body = b'' if empty_body or method != self.primary['method'] else self.primary['body']
        if self.records:
            time.sleep(min(self.config['delay'], max(0, self.config['max_duration'] - (time.monotonic() - self.started))))
        if not self.available():
            raise BudgetExhausted('Execution budget exhausted')
        remaining = self.config['max_duration'] - (time.monotonic() - self.started)
        timeout = max(.01, min(self.config['timeout'], remaining))
        connection = (http.client.HTTPSConnection(self.host, self.port, timeout=timeout, context=self.ssl)
                      if self.scheme == 'https' else http.client.HTTPConnection(self.host, self.port, timeout=timeout))
        # http.client preserves the request target, unlike URL-normalizing clients.
        connection._http_vsn = 10 if version == '1.0' else 11
        connection._http_vsn_str = 'HTTP/' + version
        header_names = set(selected)
        if not omit_host and not any(key.lower() == 'host' for key in selected):
            header_names.add('Host')
        if body or method in {'POST', 'PUT', 'PATCH'}:
            header_names.add('Content-Length')
        if not strip_headers:
            header_names.add('Connection')
        record = {'id': f'request-{len(self.records) + 1}', 'probe_id': probe_id, 'purpose': purpose,
                  'method': method, 'http_version': version, 'url': redact_url(self.base + target),
                  'host_omitted': omit_host, 'request_header_names': sorted(header_names),
                  'request_body_sha256': hashlib.sha256(body).hexdigest()}
        # Keep an audit of headers accepted by http.client, including generated
        # framing headers. Private context and probe header values stay secret.
        trace = {'request_line': redact_request_line(f'{method} {target} HTTP/{version}'),
                 'headers': [], 'body_bytes': len(body), 'state': 'not_sent',
                 'started_at': datetime.now(timezone.utc).isoformat(), 'redacted': True}
        record['request_trace'] = trace

        def putheader(name, value, *, public=False):
            connection.putheader(name, value)
            trace['headers'].append([name, value if public else '[redacted]'])

        self.records.append(record)
        start = time.monotonic()
        watchdog = None
        expired = threading.Event()
        try:
            connection.connect()
            wire_socket = connection.sock
            def interrupt():
                expired.set()
                try:
                    wire_socket.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            # A slow-drip response must not extend the whole-request deadline.
            watchdog = threading.Timer(max(.01, timeout - (time.monotonic() - start)), interrupt)
            watchdog.daemon = True
            watchdog.start()
            connection.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
            # Audit the line serialized by http.client, which can normalize the
            # supplied target. Leave the library's outgoing bytes unchanged.
            trace['request_line'] = redact_request_line(connection._buffer[0].decode('ascii'))
            if not omit_host and not any(key.lower() == 'host' for key in selected):
                putheader('Host', urlsplit(self.base).netloc, public=True)
            for key, value in selected.items():
                putheader(key, value)
            if body or method in {'POST', 'PUT', 'PATCH'}:
                putheader('Content-Length', str(len(body)), public=True)
            if not strip_headers:
                putheader('Connection', 'close', public=True)
            # A failed send can have written some bytes; do not label it unsent.
            trace['state'] = 'send_failed_or_partial'
            connection.endheaders(body or None)
            trace['state'] = 'sent'
            response = connection.getresponse()
            expected = response.length
            raw = response.read(self.config['max_response_bytes'] + 1)
            if expired.is_set() or (expected is not None and expected <= self.config['max_response_bytes'] and len(raw) < expected):
                record.update(status=response.status, error='HTTP response incomplete or request deadline exceeded', response_bytes=len(raw))
                return Response(0, b'', record['id'])
            truncated = len(raw) > self.config['max_response_bytes']
            raw = raw[:self.config['max_response_bytes']]
            record.update(status=response.status, response_bytes=len(raw), response_sha256=hashlib.sha256(raw).hexdigest(),
                          response_header_names=sorted(set(response.headers.keys())), truncated=truncated)
            return Response(response.status, raw, record['id'], truncated)
        except (OSError, http.client.HTTPException, ValueError) as error:
            record['error'] = 'TLS certificate verification failed' if isinstance(error, ssl.SSLCertVerificationError) else 'HTTP transport failed'
            return Response(0, b'', record['id'])
        finally:
            if watchdog:
                watchdog.cancel()
            record['elapsed_ms'] = round((time.monotonic() - start) * 1000)
            connection.close()
