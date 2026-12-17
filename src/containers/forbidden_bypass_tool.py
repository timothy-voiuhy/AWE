"""First-class Docker and graph adapter for AWE's 403 differential scanner."""
import json
from pathlib import Path
from config.config import RUNDIR
from containers.tool_registry import ToolConfig


class ForbiddenBypassTool(ToolConfig):
    def __init__(self):
        super().__init__(
            key='awe_403_bypass', display_name='403 bypasser', image='awe/403-bypasser:1',
            description='Probe denied resources with path, encoding, trusted-header, rewrite, method, query, and HTTP-version variants. Repeat and negative controls distinguish candidates from marker-verified behavior.',
            category='vuln', dockerfile=str(Path(RUNDIR) / 'dockerfiles/Dockerfile.forbidden_bypass'),
            input_types=('url', 'endpoint', 'domain', 'subdomain'), output_types=('vuln',), relationship_types=('has_finding',),
            execution_mode='active', credential_fields=('url', 'targets', 'request_context', 'target_contexts', 'context_origin', 'marker', 'path_tokens', 'header_payloads'),
            output_channels=('logs', 'structured', 'artifacts'),
            artifact_paths=('403-bypass-report.json', '403-bypass-evidence.jsonl', '**/403-bypass-report.json', '**/403-bypass-evidence.jsonl'), execution_timeout=660,
            source_metadata={'kind': 'builtin-validation', 'version': 1, 'catalog_category': 'Authorization',
                             'selection_actions': [{'id': '403-bypass', 'label': '403 bypasser…', 'transform_id': 'composite:probe_403_bypass', 'kinds': ['url', 'endpoint', 'domain', 'subdomain', 'ip'], 'multiple': True, 'featured': True}],
                             'input_value_fields': ['url', 'urls', 'endpoint', 'domain', 'host'],
                             'cwe': ['CWE-284', 'CWE-863'],
                             'reference': 'https://github.com/PortSwigger/403-bypasser/blob/main/403Bypasser.py'})

    def build_command(self, **kwargs):
        return 'python /opt/forbidden_bypass/cli.py'

    def build_environment(self, **kwargs):
        config = {spec['key']: kwargs.get(spec['key'], spec['default']) for spec in self.param_spec()}
        encoded = json.dumps(config)
        if len(encoded.encode()) > 100000:
            raise ValueError('Combined 403 bypass configuration exceeds 100 KiB')
        for key in ('allow_state_change', 'insecure_tls'):
            if not isinstance(config[key], bool):
                raise ValueError(f'{key} must be a boolean')
        return {'AWE_403_BYPASS_CONFIG': encoded}

    def param_spec(self):
        return [
            {'key': 'url', 'label': 'Denied URL', 'type': 'text', 'default': '', 'sensitive': True},
            {'key': 'input_file', 'label': 'Target list in container (automatic for tool handoff)', 'type': 'text', 'default': ''},
            {'key': 'targets', 'label': 'Target URLs / hostnames, one per line', 'type': 'text', 'sensitive': True, 'multiline': True, 'default': ''},
            {'key': 'default_scheme', 'label': 'Scheme for bare hostnames', 'type': 'combo', 'options': ['https', 'http'], 'default': 'https'},
            {'key': 'request_context', 'label': 'Request context (secret JSON or raw_request)', 'type': 'secret', 'default': ''},
            {'key': 'context_origin', 'label': 'Origin allowed to receive the shared request context (defaults to selected URL)', 'type': 'text', 'default': '', 'sensitive': True},
            {'key': 'target_contexts', 'label': 'Per-origin request contexts (secret JSON object)', 'type': 'secret', 'default': ''},
            {'key': 'marker', 'label': 'Optional private response marker (8–256 characters)', 'type': 'secret', 'default': ''},
            {'key': 'families', 'label': 'Probe families (all or comma-separated)', 'type': 'text', 'default': 'all'},
            {'key': 'blocked_statuses', 'label': 'Blocked baseline statuses', 'type': 'text', 'default': '401,403'},
            {'key': 'path_tokens', 'label': 'Additional escaped path tokens, one per line (up to 32)', 'type': 'secret', 'default': ''},
            {'key': 'header_payloads', 'label': 'Additional header probes (secret JSON array; {path} placeholder)', 'type': 'secret', 'default': ''},
            {'key': 'allow_state_change', 'label': 'Include POST / method overrides and permit a state-changing captured baseline', 'type': 'check', 'default': False},
            {'key': 'max_requests', 'label': 'Per-target request budget, including controls (4–1000)', 'type': 'text', 'default': '128'},
            {'key': 'max_duration', 'label': 'Per-target duration, seconds (1–600)', 'type': 'text', 'default': '180'},
            {'key': 'max_targets', 'label': 'Maximum batch targets (1–1000)', 'type': 'text', 'default': '200'},
            {'key': 'max_batch_requests', 'label': 'Whole-batch request budget (4–20000)', 'type': 'text', 'default': '4096'},
            {'key': 'max_batch_duration', 'label': 'Whole-batch duration, seconds (1–600)', 'type': 'text', 'default': '600'},
            {'key': 'max_batch_findings', 'label': 'Whole-batch finding limit (1–1000)', 'type': 'text', 'default': '500'},
            {'key': 'max_findings', 'label': 'Per-target finding limit (1–100)', 'type': 'text', 'default': '20'},
            {'key': 'timeout', 'label': 'Per-request timeout, seconds (0.1–30)', 'type': 'text', 'default': '5'},
            {'key': 'delay', 'label': 'Delay between requests, seconds (0–5)', 'type': 'text', 'default': '0.1'},
            {'key': 'max_response_bytes', 'label': 'Response-size limit, bytes (1024–2097152)', 'type': 'text', 'default': '1048576'},
            {'key': 'insecure_tls', 'label': 'Allow untrusted TLS certificates in this test environment', 'type': 'check', 'default': False},
        ]
