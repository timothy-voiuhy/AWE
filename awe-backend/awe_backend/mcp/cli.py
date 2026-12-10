"""Local stdio bridge and portable skill/output installation helpers."""
from __future__ import annotations

import argparse
import asyncio
from contextlib import AsyncExitStack, asynccontextmanager
import hashlib
import json
import logging
import os
from pathlib import Path
import shutil
import sys
import tempfile
from urllib.parse import urlsplit
import zipfile

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server


@asynccontextmanager
async def remote(url, token, mode='auto'):
    async with httpx2.AsyncClient(headers={'Authorization':'Bearer '+token},timeout=180,trust_env=False) as http:
        async with streamable_http_client(url,http_client=http) as streams:
            @asynccontextmanager
            async def transport(): yield streams
            async with Client(transport(),mode=mode,cache=None) as client:
                yield client


async def stdio(client):
    async def tools(ctx,params): return await client.list_tools(cursor=params.cursor if params else None)
    async def call(ctx,params): return await client.call_tool(params.name,params.arguments)
    async def resources(ctx,params): return await client.list_resources(cursor=params.cursor if params else None)
    async def templates(ctx,params): return await client.list_resource_templates(cursor=params.cursor if params else None)
    async def read(ctx,params): return await client.read_resource(str(params.uri))
    async def prompts(ctx,params): return await client.list_prompts(cursor=params.cursor if params else None)
    async def prompt(ctx,params): return await client.get_prompt(params.name,params.arguments)
    server = Server('awe',version='1.0.0',instructions='Use awe.catalog.search and awe://catalog for authorized AWE modules and their SKILL.md resources.',
                    on_list_tools=tools,on_call_tool=call,on_list_resources=resources,on_list_resource_templates=templates,
                    on_read_resource=read,on_list_prompts=prompts,on_get_prompt=prompt)
    async with stdio_server() as (incoming,outgoing):
        await server.run(incoming,outgoing,server.create_initialization_options())


async def download(client, identifier, destination):
    import base64
    response = await client.read_resource('awe://results/'+identifier)
    manifest = json.loads(response.contents[0].text)
    digest, count = hashlib.sha256(), 0
    try:
        with destination.open('xb') as target:
            os.chmod(destination,0o600)
            while True:
                response = await client.call_tool('awe.files.read',{'id':identifier,'offset':count})
                if response.is_error: raise RuntimeError('Unable to read private output')
                page = response.structured_content
                raw = base64.b64decode(page['content_base64'],validate=True)
                if not raw and not page['eof']: raise RuntimeError('Output reader did not advance')
                target.write(raw); digest.update(raw); count += len(raw)
                if count>manifest['size']: raise RuntimeError('Output exceeded its declared size')
                if page['eof']: break
        if count != manifest['size'] or digest.hexdigest() != manifest['sha256']:
            raise RuntimeError('Output integrity check failed')
    except FileExistsError: raise
    except BaseException:
        destination.unlink(missing_ok=True)
        raise


def install_archive(archive_path, destination):
    """Validate the whole bundle before installing any entry; never extract arbitrary paths."""
    with zipfile.ZipFile(archive_path) as archive:
        entries = archive.infolist()
        if sum(i.file_size for i in entries) > 32*1024*1024: raise ValueError('Skill archive is too large')
        folders = set()
        for item in entries:
            parts = Path(item.filename).parts
            if item.is_dir() or not 2 <= len(parts) <= 3 or not parts[0].startswith('awe') or any(p in {'.','..'} for p in parts) or '\\' in item.filename or item.filename.startswith('/'):
                raise ValueError('Unexpected skill archive path')
            if parts[1:] not in [('SKILL.md',),('references','capabilities.json')]: raise ValueError('Unexpected skill archive entry')
            folders.add(parts[0])
        if any(destination.joinpath(folder).exists() for folder in folders):
            raise FileExistsError('An AWE skill already exists at the destination; choose another directory or move the existing skill first')
        destination.mkdir(parents=True,exist_ok=True)
        # Temporary siblings allow a complete skill folder to become visible atomically.
        with tempfile.TemporaryDirectory(prefix='.awe-skills-',dir=destination) as temporary:
            root = Path(temporary)
            for item in entries:
                path = root / item.filename
                path.parent.mkdir(parents=True,exist_ok=True)
                path.write_bytes(archive.read(item))
            installed=[]
            try:
                for folder in sorted(folders):
                    (root/folder).rename(destination/folder)
                    installed.append(folder)
            except BaseException:
                for folder in installed: shutil.rmtree(destination/folder)
                raise
    return sorted(folders)


async def run(args):
    if args.command=='catalog':
        from ..main import create_app
        contract=create_app().state.mcp.catalog.contract()
        raw=json.dumps(contract,indent=2)+'\n'
        if args.output:
            output=Path(args.output)
            output.parent.mkdir(parents=True,exist_ok=True)
            output.write_text(raw)
        else: print(raw,end='')
        return
    token = Path(args.token_file).expanduser().read_text().strip() if args.token_file else os.environ.get('AWE_MCP_TOKEN','').strip()
    if not token: raise ValueError('Set AWE_MCP_TOKEN or provide --token-file; credentials are never command-line arguments')
    parsed = urlsplit(args.url)
    if parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.scheme not in {'http','https'} or not parsed.hostname:
        raise ValueError('Use an HTTP(S) MCP endpoint without embedded credentials, query or fragment')
    if parsed.scheme=='http' and parsed.hostname not in {'127.0.0.1','localhost','::1'} and not args.allow_insecure_http:
        raise ValueError('Remote MCP connections require HTTPS; use --allow-insecure-http only for an explicitly trusted private network')
    async with remote(args.url,token) as client:
        if args.command=='stdio': await stdio(client)
        elif args.command=='download':
            identifier = args.resource.removeprefix('awe://results/')
            await download(client,identifier,Path(args.output))
            print(str(Path(args.output).resolve()))
        elif args.command=='skills':
            response = await client.call_tool('awe.skills.export',{'modules':args.modules} if args.modules else {})
            if response.is_error: raise RuntimeError('Skill export failed; check the module grant')
            with tempfile.TemporaryDirectory(prefix='awe-skills-') as temporary:
                archive = Path(temporary)/'skills.zip'
                await download(client,response.structured_content['output']['id'],archive)
                if args.output:
                    with Path(args.output).open('xb') as target: target.write(archive.read_bytes())
                    print(str(Path(args.output).resolve()))
                else:
                    destination = Path(args.destination).expanduser() if args.destination else Path.home()/('.agents' if args.client=='codex' else '.claude')/'skills'
                    installed = install_archive(archive,destination)
                    print(json.dumps({'destination':str(destination),'installed':installed}))


def main():
    parser = argparse.ArgumentParser(description='AWE MCP stdio bridge and agent skill installer')
    parser.add_argument('--url',default=os.environ.get('AWE_MCP_URL','http://127.0.0.1:33153/api/v1/mcp'))
    parser.add_argument('--token-file')
    parser.add_argument('--allow-insecure-http',action='store_true')
    commands = parser.add_subparsers(dest='command',required=True)
    commands.add_parser('stdio',help='Serve MCP over stdin/stdout using the authenticated AWE HTTP endpoint')
    catalog=commands.add_parser('catalog',help='Export the local versioned capability contract for compatibility review')
    catalog.add_argument('--output')
    files = commands.add_parser('download',help='Download and verify a private output resource')
    files.add_argument('resource'); files.add_argument('--output',required=True)
    skills = commands.add_parser('skills',help='Install portable skills or save their ZIP bundle')
    skills.add_argument('--client',choices=['codex','claude'],default='codex')
    skills.add_argument('--destination'); skills.add_argument('--output'); skills.add_argument('--modules',nargs='+')
    logging.basicConfig(stream=sys.stderr,level=logging.WARNING)
    try: asyncio.run(run(parser.parse_args()))
    except KeyboardInterrupt: pass
    except Exception as error:
        # Transport exceptions can embed request headers; emit no raw exception.
        print(f'AWE MCP command failed ({type(error).__name__}). Check endpoint, credential, grants and destination.',file=sys.stderr)
        raise SystemExit(1)


if __name__=='__main__': main()
