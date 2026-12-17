"""Map controlled bypass findings to AWE Results and graph evidence."""
import json
from pathlib import Path
from containers.results.models import VulnFinding


def parse_forbidden_bypass(output_dir):
    path = Path(output_dir) / '403-bypass-report.json'
    if not path.is_file():
        return []
    report = json.loads(path.read_text())
    if report.get('schema_version') not in {1, 2} or report.get('tool') != 'awe_403_bypass':
        raise ValueError('Unsupported AWE 403 bypass report')
    records = {record['id']: record for record in report.get('requests', [])}
    results = []
    for finding in report.get('findings', [])[:1000]:
        verification = finding.get('verification')
        if verification not in {'candidate', 'verified_behavior'}:
            raise ValueError('Unknown 403 bypass verification level')
        evidence = [records[key] for key in finding.get('evidence_ids', []) if key in records]
        if not evidence:
            raise ValueError('403 bypass findings require request evidence')
        result = VulnFinding(template_id='awe_403_bypass:' + finding['id'], name=finding['title'],
                             severity=finding['severity'], url=finding.get('target_url') or report['target_url'], description=finding['detail'],
                             tags=['CWE-284', 'CWE-863', '403-bypass', verification], verification=verification,
                             evidence={'report': path.name, 'requests': evidence, 'facts': finding['facts'],
                                       'outcome': report['outcome'], 'complete': report['complete'],
                                       'coverage': report['coverage']})
        result.value = result.key
        result.add_source('awe_403_bypass')
        results.append(result)
    return results
