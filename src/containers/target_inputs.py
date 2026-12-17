"""Resolve usable target values without losing upstream HTTP discovery data."""
from urllib.parse import urlsplit


def target_values(data):
    if isinstance(data, str):
        return [data.strip()] if data.strip() else []
    if not isinstance(data, dict):
        return []
    nested = data.get('data')
    record = {**data, **nested} if isinstance(nested, dict) else data
    value = data.get('value')
    if data.get('kind') in {'url', 'endpoint'} and isinstance(value, str) and value.startswith(('http://', 'https://')):
        return [value]
    request = record.get('request', {})
    request = request if isinstance(request, dict) else {}
    urls = record.get('urls', [])
    urls = urls if isinstance(urls, list) else []
    candidates = [record.get('url'), *urls, request.get('endpoint'), record.get('endpoint')]
    known = list(dict.fromkeys(value.strip() for value in candidates if isinstance(value, str) and value.strip().lower().startswith(('http://', 'https://'))))
    if known:
        return known
    for key in ('domain', 'host', 'input', 'value'):
        value = record.get(key)
        if isinstance(value, str) and value.strip():
            return [value.strip()]
    return []


def partition_http_inputs(values):
    urls, hosts = [], []
    for value in dict.fromkeys(values):
        (urls if value.lower().startswith(('http://', 'https://')) else hosts).append(value)
    supplied = []
    for value in urls:
        try:
            parsed = urlsplit(value)
            supplied.append((parsed.hostname, parsed.port or (443 if parsed.scheme == 'https' else 80)))
        except ValueError:
            continue
    unprobed = []
    for value in hosts:
        try:
            parsed = urlsplit('//' + value)
            if any(parsed.hostname == host and (parsed.port is None or parsed.port == port) for host, port in supplied):
                continue
        except ValueError:
            pass
        unprobed.append(value)
    return urls, unprobed
