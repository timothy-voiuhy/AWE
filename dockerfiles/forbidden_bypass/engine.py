"""Differential access-denial checks with repeat and negative controls."""
import hashlib
import json
import math
import os
import re
import secrets
from datetime import datetime, timezone
from difflib import SequenceMatcher
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit
from .payloads import FAMILIES, generate
from .transport import BudgetExhausted, ConfigError, Transport, context, origin, redact_url, validate_headers

TOOL_ID = 'awe_403_bypass'
LIMITATIONS = ('Candidates show repeatable response differences, not proven authorization impact. '
               'Verified behavior requires an optional private marker absent from blocked and negative controls. '
               'HTTP/1.0 and HTTP/1.1 only; redirects are recorded, never followed. '
               'HEAD/OPTIONS/TRACE success alone is not evidence of access. No credential guessing or request smuggling.')


def configuration(raw):
    if not isinstance(raw, dict):
        raise ConfigError('Configuration must be a JSON object')
    config = dict(raw)
    if not isinstance(config.get('url'), str) or len(config['url']) > 4096:
        raise ConfigError('Provide a target URL at most 4096 characters')
    origin(config['url'])
    for name, default, low, high, integer in [
        ('max_requests', 128, 4, 1000, True), ('timeout', 5, .1, 30, False),
        ('max_duration', 180, 1, 600, False), ('delay', .1, 0, 5, False),
        ('max_response_bytes', 1048576, 1024, 2097152, True), ('max_findings', 20, 1, 100, True),
    ]:
        try:
            number = float(config.get(name, default))
            if isinstance(config.get(name), bool) or not math.isfinite(number) or not low <= number <= high or (integer and not number.is_integer()):
                raise ValueError()
        except (ValueError, TypeError, OverflowError):
            raise ConfigError('Invalid request, duration, delay, timeout, response-size, or finding limit') from None
        config[name] = int(number) if integer else number
    for name in ('allow_state_change', 'insecure_tls'):
        config.setdefault(name, False)
        if not isinstance(config[name], bool):
            raise ConfigError('State-change and TLS options must be booleans')
    families = config.get('families', 'all')
    if isinstance(families, str):
        families = list(FAMILIES) if families == 'all' else [value.strip() for value in families.split(',')]
    if not isinstance(families, list) or not families or any(value not in FAMILIES for value in families):
        raise ConfigError('Select valid probe families')
    config['families'] = list(dict.fromkeys(families))
    statuses = str(config.get('blocked_statuses', '401,403')).split(',')
    if not statuses or any(value.strip() not in {'401', '403', '404', '405'} for value in statuses):
        raise ConfigError('Blocked statuses may contain only 401,403,404,405')
    config['blocked_statuses'] = [int(value.strip()) for value in statuses]
    marker = config.get('marker', '')
    if not isinstance(marker, str) or (marker and not 8 <= len(marker) <= 256):
        raise ConfigError('A private response marker must contain 8–256 characters')
    config['marker'] = marker
    tokens = config.get('path_tokens', '')
    if isinstance(tokens, str):
        tokens = [line.strip() for line in tokens.splitlines() if line.strip()]
    if not isinstance(tokens, list) or len(tokens) > 32 or any(not isinstance(token, str) or not 1 <= len(token) <= 64 or any(ord(c) < 33 or ord(c) > 126 for c in token) or any(c in token for c in '/?#') for token in tokens):
        raise ConfigError('Provide up to 32 escaped path tokens, one per line, without slash/query/fragment delimiters')
    config['path_tokens'] = tokens
    header_payloads = config.get('header_payloads', '')
    if isinstance(header_payloads, str):
        if len(header_payloads.encode()) > 65536:
            raise ConfigError('Header payloads exceed 64 KiB')
        header_payloads = json.loads(header_payloads or '[]')
    if isinstance(header_payloads, dict):
        header_payloads = [header_payloads]
    if not isinstance(header_payloads, list) or len(header_payloads) > 32:
        raise ConfigError('Provide at most 32 header payload objects')
    for headers in header_payloads:
        validate_headers(headers)
        if not headers or len(headers) > 16:
            raise ConfigError('Header probes must contain 1–16 headers')
        for key, value in headers.items():
            if key.lower() in {'content-length', 'transfer-encoding', 'connection', 'proxy-authorization'}:
                raise ConfigError('Custom probes cannot change framing or proxy credentials')
            if key.lower() in {'x-http-method-override', 'x-method-override', 'x-http-method'} and value.upper() not in {'GET', 'HEAD', 'OPTIONS', 'TRACE'} and not config['allow_state_change']:
                raise ConfigError('State-changing method overrides must be explicitly enabled')
    config['header_payloads'] = header_payloads
    return config


def fingerprint(response, targets):
    text = response.body[:16384].decode('utf-8', errors='replace')
    # Ignore simple request-path reflection and per-request nonces in error pages.
    for target in sorted(set(targets), key=len, reverse=True):
        if target and target != '/':
            text = text.replace(target, '<request-path>').replace(unquote(target), '<request-path>')
    text = re.sub(r'\b[0-9a-fA-F]{16,}\b|\b\d{10,}\b', '<nonce>', text)
    return re.sub(r'\s+', ' ', text).strip()


def equivalent(one, two, targets):
    if one.body == two.body:
        return True
    a, b = fingerprint(one, targets), fingerprint(two, targets)
    return a == b or (bool(a and b) and SequenceMatcher(None, a[:4096], b[:4096]).ratio() >= .96)


def save(report, directory):
    destination = Path(directory)
    destination.mkdir(parents=True, exist_ok=True)
    for name, text in [
        ('403-bypass-report.json', json.dumps(report, indent=2)),
        ('403-bypass-evidence.jsonl', ''.join(json.dumps(record) + '\n' for record in report['requests'])),
    ]:
        path = destination / name
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, 'w') as stream:
            if hasattr(os, 'geteuid') and os.geteuid() == 0:
                owner = destination.stat()
                os.fchown(stream.fileno(), owner.st_uid, owner.st_gid)
            stream.write(text)
    return report


def empty_report(url=''):
    return {'schema_version': 1, 'tool': TOOL_ID, 'created_at': datetime.now(timezone.utc).isoformat(),
            'target_url': redact_url(url) if url else '', 'outcome': 'inconclusive', 'complete': False,
            'limitations': LIMITATIONS, 'findings': [], 'observations': [], 'errors': [], 'requests': [],
            'coverage': {'planned': 0, 'tested': 0, 'families': {}, 'stop_reason': ''}}


def execute(raw, output_dir):
    report = empty_report()
    transport = None
    try:
        config = configuration(raw)
        primary = context(config.get('request_context', ''), config['url'])
        if primary['method'] not in {'GET', 'HEAD', 'OPTIONS', 'TRACE'} and not config['allow_state_change']:
            raise ConfigError('State-changing baseline requests must be explicitly enabled')
        report = empty_report(config['url'])
        transport = Transport(config, primary)
        report['requests'] = transport.records
        parts = urlsplit(config['url'])
        path = quote(parts.path or '/', safe='/%:@!$&\'()*+,;=-._~')
        query = quote(parts.query, safe='%=&;/?+:,@!$\'()*-._~')
        target = path + ('?' + query if query else '')
        prefix = path.rsplit('/', 1)[0]
        control_path = prefix + '/awe-not-found-' + secrets.token_hex(10)
        control_target = control_path + ('?' + query if query else '')
        probes = list(generate(path, control_path, query, families=config['families'],
                               allow_writes=config['allow_state_change'], tokens=config['path_tokens'], header_payloads=config['header_payloads']))
        report['coverage'].update(planned=len(probes), families={family: {'planned': sum(probe.family == family for probe in probes), 'tested': 0} for family in config['families']})
        report['limits'] = {key: config[key] for key in ('max_requests', 'max_duration', 'timeout', 'delay', 'max_response_bytes', 'max_findings')}
        report['selected_families'] = config['families']
        baseline = transport.request(target, purpose='baseline')
        baseline_repeat = transport.request(target, purpose='baseline-repeat')
        if baseline.status == 0 or baseline_repeat.status == 0 or baseline.truncated or baseline_repeat.truncated:
            raise ConfigError('Cannot establish complete baseline responses')
        if baseline.status != baseline_repeat.status:
            raise ConfigError('Blocked baseline status is unstable')
        report['baseline_status'] = baseline.status
        if baseline.status not in config['blocked_statuses']:
            report.update(outcome='not_applicable', complete=True)
            report['coverage']['stop_reason'] = 'baseline_not_blocked'
            report['observations'].append({'reason': 'baseline_not_blocked', 'evidence_ids': [baseline.id, baseline_repeat.id]})
            return save(report, output_dir)
        missing = transport.request(control_target, purpose='not-found-control')
        if missing.status == 0 or missing.truncated:
            raise ConfigError('Cannot establish a complete not-found control')
        marker = config['marker'].encode()
        if marker and any(marker in response.body for response in (baseline, baseline_repeat, missing)):
            raise ConfigError('The private marker is already present in a negative or blocked control')
        for probe in probes:
            if not transport.available():
                report['coverage']['stop_reason'] = 'request_or_time_limit'
                break
            options = dict(method=probe.method if probe.family == 'methods' else primary['method'],
                           version=probe.version, strip_headers=probe.strip_headers, omit_host=probe.omit_host,
                           probe_id=probe.id, empty_body=probe.family == 'methods')
            response = transport.request(probe.target, headers=probe.headers, **options)
            report['coverage']['tested'] += 1
            report['coverage']['families'][probe.family]['tested'] += 1
            ids = [baseline.id, baseline_repeat.id, missing.id, response.id]
            if response.status in {429, 503}:
                report['coverage']['stop_reason'] = 'rate_limit_or_service_unavailable'
                report['observations'].append({'probe_id': probe.id, 'reason': 'backoff_required', 'evidence_ids': ids})
                break
            if not response.status or response.truncated:
                report['errors'].append({'type': 'IncompleteResponse', 'probe_id': probe.id, 'message': 'A probe failed or exceeded the response-size limit.'})
                continue
            if not 200 <= response.status < 300 or not response.body or probe.method in {'HEAD', 'OPTIONS', 'TRACE'}:
                if 200 <= response.status < 400:
                    report['observations'].append({'probe_id': probe.id, 'reason': 'status_change_without_content_evidence', 'evidence_ids': ids})
                continue
            if equivalent(response, baseline, [target, probe.target]) or equivalent(response, missing, [control_target, probe.target]):
                continue
            if re.search(rb'<input\b[^>]*\btype\s*=\s*[\'\"]?password|<title[^>]*>\s*(?:log[ -]?in|sign[ -]?in)|^\s*(?:forbidden|access denied|unauthorized)\s*$', response.body, re.I) and not (marker and marker in response.body):
                report['observations'].append({'probe_id': probe.id, 'reason': 'login_or_denial_content', 'evidence_ids': ids})
                continue
            if not transport.available(3):
                report['coverage']['stop_reason'] = 'insufficient_confirmation_budget'
                report['observations'].append({'probe_id': probe.id, 'reason': 'unconfirmed_response_difference', 'evidence_ids': ids})
                break
            negative = transport.request(probe.control, headers=probe.control_headers, purpose='mutation-control', **options)
            repeat = transport.request(probe.target, headers=probe.headers, purpose='confirmation', **options)
            after = transport.request(target, purpose='baseline-after', probe_id=probe.id)
            ids.extend([negative.id, repeat.id, after.id])
            if any(r.status in {429, 503} for r in (negative, repeat, after)):
                report['coverage']['stop_reason'] = 'rate_limit_or_service_unavailable'
                report['observations'].append({'probe_id': probe.id, 'reason': 'backoff_required', 'evidence_ids': ids})
                break
            if any(not r.status or r.truncated for r in (negative, repeat, after)):
                report['errors'].append({'type': 'IncompleteConfirmation', 'probe_id': probe.id, 'message': 'Confirmation responses were incomplete.'})
                continue
            if after.status != baseline.status:
                report['coverage']['stop_reason'] = 'baseline_changed'
                report['observations'].append({'probe_id': probe.id, 'reason': 'baseline_changed', 'evidence_ids': ids})
                break
            if repeat.status != response.status or not equivalent(response, repeat, [probe.target]):
                report['observations'].append({'probe_id': probe.id, 'reason': 'unstable_response', 'evidence_ids': ids})
                continue
            if equivalent(response, negative, [probe.target, probe.control]) or (marker and marker in negative.body):
                report['observations'].append({'probe_id': probe.id, 'reason': 'wildcard_or_reflection_control', 'evidence_ids': ids})
                continue
            verified = bool(marker and marker in response.body and marker in repeat.body and marker not in after.body)
            facts = {'family': probe.family, 'probe_id': probe.id, 'baseline_status': baseline.status,
                     'response_status': response.status, 'control_status': negative.status,
                     'repeatable': True, 'negative_control_passed': True,
                     'replay': {'tool': TOOL_ID, 'family': probe.family, 'probe_id': probe.id,
                                'note': 'Reapply this deterministic probe to the original target and private request context.'}}
            if marker:
                facts['marker_sha256'] = hashlib.sha256(marker).hexdigest()
                facts['marker_observed'] = verified
            report['findings'].append({'id': probe.id, 'title': ('403 access-control bypass behavior' if verified else 'Possible 403 access-control bypass'),
                                       'severity': 'high' if verified else 'medium',
                                       'verification': 'verified_behavior' if verified else 'candidate',
                                       'detail': ('Private marker returned repeatedly while blocked and mutated not-found controls lacked it.' if verified else 'Repeated successful content differs from denial and not-found controls. Review the response and resource identity before declaring a vulnerability.'),
                                       'evidence_ids': ids, 'facts': facts})
            if len(report['findings']) >= config['max_findings']:
                report['coverage']['stop_reason'] = 'finding_limit'
                break
        else:
            report['complete'] = not report['errors']
            report['coverage']['stop_reason'] = 'exhausted_payloads'
        if report['findings']:
            report['outcome'] = 'findings'
        elif report['errors'] or not report['complete']:
            report['outcome'] = 'inconclusive'
        else:
            report['outcome'] = 'no_findings'
    except Exception as error:
        # Configuration and network exceptions can embed credentials; messages are static.
        report['errors'].append({'type': type(error).__name__ if isinstance(error, (ConfigError, BudgetExhausted)) else 'ExecutionError',
                                 'message': str(error) if isinstance(error, (ConfigError, BudgetExhausted)) else 'Check the target, context, limits, connectivity, and baseline/control responses.'})
        report['coverage']['stop_reason'] = 'configuration_or_execution_error'
        if report['findings']:
            report['outcome'] = 'findings'
    return save(report, output_dir)
