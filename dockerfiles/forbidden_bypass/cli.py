"""Standalone/container entrypoint. Credentials belong in secret JSON configuration."""
import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forbidden_bypass.engine import TOOL_ID
from forbidden_bypass.batch import run


def main():
    parser = argparse.ArgumentParser(description='AWE 403 bypass differential scanner')
    parser.add_argument('--url', help='Selected HTTP(S) target; use the environment for sensitive URLs')
    parser.add_argument('--input-file', help='Plaintext or discovery JSONL target list')
    parser.add_argument('--targets', help='Newline-separated targets; prefer the environment for sensitive targets')
    parser.add_argument('--families', help='all, or comma-separated paths,encodings,headers,rewrite,methods,protocol,query')
    parser.add_argument('--max-requests', type=int)
    parser.add_argument('--output', default='/output')
    args = parser.parse_args()
    try:
        encoded = os.environ.get('AWE_403_BYPASS_CONFIG', '{}')
        if len(encoded.encode()) > 100000:
            raise ValueError()
        config = json.loads(encoded)
        if not isinstance(config, dict):
            raise ValueError()
    except (ValueError, TypeError):
        config = None
    if config is not None:
        for key in ('url', 'families', 'max_requests', 'input_file', 'targets'):
            if getattr(args, key) is not None:
                config[key] = getattr(args, key)
    report = run(config, args.output, progress=lambda index, count, target: print(
        f"Target {index}/{count}: {target['outcome']}; {target['request_count']} request(s); {target['finding_count']} finding(s).", flush=True))
    print(f"{TOOL_ID}: {report['outcome']}; {len(report['findings'])} finding(s); {len(report['requests'])} request(s); complete={report['complete']}")
    for error in report['errors'][:5]:
        print(f"{error['type']}: {error['message']}")
    print('Redacted report: 403-bypass-report.json; evidence: 403-bypass-evidence.jsonl')
    return 2 if report['outcome'] == 'inconclusive' else 0


if __name__ == '__main__':
    raise SystemExit(main())
