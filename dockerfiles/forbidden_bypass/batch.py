"""Bounded multi-target handoff for plaintext and discovery-tool JSONL outputs."""
import copy
import hashlib
import json
import os
import re
import time
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit
from .engine import TOOL_ID, configuration, empty_report, execute, save
from .transport import ConfigError, context, origin


def limit(config, key, default, low, high):
    try:
        value = config.get(key, default)
        parsed = int(value)
        if isinstance(value, bool) or str(parsed) != str(value) or not low <= parsed <= high:
            raise ValueError()
        return parsed
    except (ValueError, TypeError, OverflowError):
        raise ConfigError('Invalid batch target, request, duration, or finding limit') from None


def normalize(value, default_scheme='https'):
    if not isinstance(value, str) or not 1 <= len(value) <= 4096:
        raise ConfigError('Invalid batch target')
    text = value.strip()
    bare = '://' not in text
    if bare:
        if not re.fullmatch(r'(?:\[[0-9a-fA-F:.]+\]|[\w.-]+)(?::[0-9]+)?(?:/[^\s]*)?', text):
            raise ConfigError('Expected a hostname or HTTP(S) URL')
        text = default_scheme + '://' + text
    scheme, host, port = origin(text)
    if bare and '.' not in host and ':' not in host and host != 'localhost':
        raise ConfigError('Bare targets must be qualified hostnames or literal addresses')
    host = '[' + host + ']' if ':' in host else host
    authority = host if port == (443 if scheme == 'https' else 80) else f'{host}:{port}'
    parts = urlsplit(text)
    return urlunsplit((scheme, authority, parts.path or '/', parts.query, ''))


def source_rows(config):
    """Read bounded inputs without ever interpolating their contents in errors."""
    if config.get('input_file'):
        path = Path(config['input_file'])
        with path.open('r', encoding='utf-8') as stream:
            text = stream.read(2097153)
        if len(text.encode()) > 2097152:
            raise ConfigError('Target list exceeds 2 MiB')
    else:
        text = config.get('targets', '')
    if isinstance(text, list):
        if len(text) > 10000:
            raise ConfigError('Target list has too many rows')
        return text
    if not isinstance(text, str) or len(text.encode()) > 2097152:
        raise ConfigError('Target list must be bounded text or a JSON array')
    if text.lstrip().startswith('['):
        try:
            values = json.loads(text)
        except ValueError:
            values = None  # A plaintext list may begin with an IPv6 literal.
        if values is not None:
            if not isinstance(values, list) or len(values) > 10000:
                raise ConfigError('Target list must contain at most 10000 rows')
            return values
    lines = text.splitlines()
    if len(lines) > 10000:
        raise ConfigError('Target list has too many rows')
    return [line.strip() for line in lines if line.strip() and not line.lstrip().startswith('#')]


def row_values(row):
    if isinstance(row, str) and row.lstrip().startswith('{'):
        row = json.loads(row)
    if isinstance(row, dict):
        value = row.get('value')
        if row.get('kind') in {'url', 'endpoint'} and isinstance(value, str) and value.lower().startswith(('http://', 'https://')):
            return [value]
        nested = row.get('data')
        if isinstance(nested, dict):
            row = {**row, **nested}
        request = row.get('request', {})
        if not isinstance(request, dict):
            request = {}
        urls = row.get('urls', [])
        urls = urls if isinstance(urls, list) else []
        candidates = [row.get('url'), *urls, request.get('endpoint'), row.get('endpoint')]
        known = list(dict.fromkeys(value.strip() for value in candidates if isinstance(value, str) and value.strip().lower().startswith(('http://', 'https://'))))
        if known:
            return known
        return [row.get('domain') or row.get('host') or row.get('input') or row.get('value')]
    return [row]


def run(config, output_dir, progress=None):
    if not isinstance(config, dict) or not (config.get('input_file') or config.get('targets')):
        return execute(config, output_dir)
    report = {**empty_report(), 'schema_version': 2, 'batch': True, 'targets': [],
              'input': {'rows': 0, 'unique_targets': 0, 'duplicates': 0, 'rejected': 0},
              'coverage': {'planned': 0, 'tested': 0, 'families': {}, 'stop_reason': ''}}
    started = time.monotonic()
    try:
        maximum = limit(config, 'max_targets', 200, 1, 1000)
        request_budget = limit(config, 'max_batch_requests', 4096, 4, 20000)
        duration = limit(config, 'max_batch_duration', 600, 1, 600)
        finding_budget = limit(config, 'max_batch_findings', 500, 1, 1000)
        scheme = config.get('default_scheme', 'https')
        if scheme not in {'http', 'https'}:
            raise ConfigError('Default scheme must be http or https')
        targets = {}
        rows = source_rows(config)
        report['input']['rows'] = len(rows)
        for index, row in enumerate(rows):
            try:
                for value in row_values(row):
                    url = normalize(value, scheme)
                    digest = hashlib.sha256(value.strip().encode()).hexdigest()
                    if url in targets:
                        report['input']['duplicates'] += 1
                        if digest not in targets[url]['input_sha256s'] and len(targets[url]['input_sha256s']) < 32:
                            targets[url]['input_sha256s'].append(digest)
                    else:
                        targets[url] = {'input_sha256s': [digest], 'row': index + 1}
            except (ValueError, TypeError, AttributeError):
                report['input']['rejected'] += 1
        report['input']['unique_targets'] = len(targets)
        report['coverage']['planned'] = len(targets)
        if not targets:
            raise ConfigError('No valid HTTP(S) targets were found in the list')
        # Validate shared settings before sending any target traffic.
        first = next(iter(targets))
        normalized = configuration({**config, 'url': first})
        shared_context = config.get('request_context', '')
        parsed_context = json.loads(shared_context or '{}') if isinstance(shared_context, str) else shared_context
        anchor = config.get('context_origin') or config.get('url')
        has_private_probes = bool(normalized['header_payloads'])
        if (parsed_context or has_private_probes) and not anchor:
            raise ConfigError('Set context_origin when using a shared private context or custom headers with a target list')
        anchor_origin = origin(normalize(anchor, scheme)) if anchor else None
        if parsed_context:
            context(parsed_context, normalize(anchor, scheme))
        contexts = config.get('target_contexts', '')
        contexts = json.loads(contexts or '{}') if isinstance(contexts, str) else contexts
        if not isinstance(contexts, dict) or len(contexts) > 1000:
            raise ConfigError('Target contexts must be an origin-to-request-context JSON object')
        scoped = {}
        for address, value in contexts.items():
            parts = urlsplit(address)
            if parts.path not in {'', '/'} or parts.query or parts.fragment:
                raise ConfigError('Target context keys must be origins without paths or queries')
            identity = origin(address)
            if identity in scoped:
                raise ConfigError('Duplicate normalized credential origins')
            context(value, address)
            scoped[identity] = value
        report['limits'] = {'max_targets': maximum, 'max_batch_requests': request_budget,
                            'max_batch_duration': duration, 'max_batch_findings': finding_budget}
        report['selected_families'] = normalized['families']
        for index, (url, source) in enumerate(targets.items()):
            remaining = request_budget - len(report['requests'])
            seconds = duration - (time.monotonic() - started)
            if index >= maximum or remaining < 4 or seconds < 1 or len(report['findings']) >= finding_budget:
                report['coverage']['stop_reason'] = 'batch_limit'
                break
            identity = hashlib.sha256(url.encode()).hexdigest()[:20]
            relative = Path('targets') / identity
            selected_origin = origin(url)
            private_allowed = selected_origin == anchor_origin
            selected_context = scoped.get(selected_origin, parsed_context if private_allowed else {})
            options = {**config, 'url': url, 'request_context': selected_context,
                       'header_payloads': config.get('header_payloads', '') if private_allowed else '',
                       'max_requests': min(normalized['max_requests'], remaining),
                       'max_duration': min(normalized['max_duration'], seconds),
                       'max_findings': min(normalized['max_findings'], finding_budget - len(report['findings']))}
            base_directory = Path(output_dir)
            base_directory.mkdir(parents=True, exist_ok=True)
            target_directory = base_directory / relative
            for directory in (base_directory / 'targets', target_directory):
                directory.mkdir(exist_ok=True)
                if hasattr(os, 'geteuid') and os.geteuid() == 0:
                    owner = base_directory.stat()
                    os.chown(directory, owner.st_uid, owner.st_gid)
            result = execute(options, target_directory)
            ids = {record['id']: identity + '/' + record['id'] for record in result['requests']}
            for record in result['requests']:
                report['requests'].append({**record, 'id': ids[record['id']], 'target_id': identity})
            for finding in result['findings']:
                finding = copy.deepcopy(finding)
                finding.update(id=identity + ':' + finding['id'], target_id=identity, target_url=result['target_url'])
                finding['evidence_ids'] = [ids[value] for value in finding['evidence_ids']]
                finding['facts'].update(target_id=identity, input_sha256s=source['input_sha256s'])
                report['findings'].append(finding)
            summary = {'id': identity, 'url': result['target_url'], 'outcome': result['outcome'],
                       'complete': result['complete'], 'request_count': len(result['requests']),
                       'finding_count': len(result['findings']), 'report': (relative / '403-bypass-report.json').as_posix(),
                       'context_applied': bool(selected_context), 'input_sha256s': source['input_sha256s']}
            report['targets'].append(summary)
            report['coverage']['tested'] += 1
            report['complete'] = False
            # Persist progress after each target; a later failure cannot erase prior results.
            report['outcome'] = 'findings' if report['findings'] else 'inconclusive'
            save(report, output_dir)
            if progress:
                progress(index + 1, min(len(targets), maximum), summary)
        else:
            report['coverage']['stop_reason'] = 'exhausted_targets'
            report['complete'] = not report['input']['rejected'] and all(target['complete'] for target in report['targets'])
        report['outcome'] = 'findings' if report['findings'] else ('no_findings' if report['complete'] else 'inconclusive')
    except Exception as error:
        report['errors'].append({'type': 'BatchError', 'message': str(error) if isinstance(error, ConfigError) else 'Check the batch input file and private configuration.'})
        report['coverage']['stop_reason'] = 'batch_configuration_or_execution_error'
        report['complete'] = False
    return save(report, output_dir)
