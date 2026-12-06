"""Send a request to an origin through AWE's native HTTP/3 forward listener.

From the checkout:
  PYTHONPATH=src awe-backend/.venv/bin/python examples/http3_proxy.py \
    --ca /path/to/rootCACert.pem --username user --project PROJECT_ID \
    https://example.com/

Set AWE_PROXY_PASSWORD in the environment when authentication is required.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import os
import sys

from aioquic.asyncio import connect
from aioquic.h3.connection import H3_ALPN
from aioquic.quic.configuration import QuicConfiguration
from proxy._http3 import H3ClientProtocol


async def run(args):
    config = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN,
                               server_name=args.proxy_name or args.proxy_host)
    config.load_verify_locations(cafile=args.ca)
    headers = []
    if args.username:
        user = args.username + ('/' + args.project if args.project else '')
        token = base64.b64encode(f'{user}:{os.environ.get("AWE_PROXY_PASSWORD", "")}'.encode()).decode()
        headers.append(('proxy-authorization', 'Basic ' + token))
    elif args.project:
        headers.append(('x-awe-project-id', args.project))
    async with asyncio.timeout(40):
        async with connect(args.proxy_host, args.proxy_port, configuration=config,
                           create_protocol=H3ClientProtocol) as client:
            response = await client.request('GET', args.url, headers, b'', 30)
            print(f'HTTP/3 {response.status_code}', file=sys.stderr)
            sys.stdout.buffer.write(response.body)
            return 0 if response.status_code < 400 else 1


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('url')
    parser.add_argument('--proxy-host', default='localhost')
    parser.add_argument('--proxy-port', type=int, default=8080)
    parser.add_argument('--proxy-name', help='Proxy TLS name when connecting by IP')
    parser.add_argument('--ca', required=True, help='Downloaded AWE CA certificate')
    parser.add_argument('--username', default='')
    parser.add_argument('--project', default='')
    raise SystemExit(asyncio.run(run(parser.parse_args())))
