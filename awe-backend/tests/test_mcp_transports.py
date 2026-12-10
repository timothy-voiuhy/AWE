import asyncio
import os
from pathlib import Path
import socket
import sys

from mcp import Client
from mcp.client.stdio import StdioServerParameters
import pytest
import uvicorn

from awe_backend.config import Settings
from awe_backend.main import create_app
from awe_backend.mcp.access import GrantInput
from awe_backend.mcp.cli import remote
from awe_backend.projects import ProjectStore
from awe_backend.schemas import ProjectCreate


@pytest.mark.asyncio
async def test_official_sdk_modern_legacy_http_and_subprocess_stdio(tmp_path):
    settings=Settings(auth_enabled=False,workspace_dir=tmp_path/'projects',mcp_store_path=tmp_path/'mcp'/'access.sqlite3')
    app=create_app(settings)
    app.router.on_startup.clear(); app.router.on_shutdown.clear()
    project=ProjectStore(settings.workspace_dir).create(ProjectCreate(name='SDK transport',target='https://example.test'))
    integration=app.state.mcp
    integration.access.configure(integration.defaults.model_copy(update={'enabled':True}))
    issued=integration.access.create('local',GrantInput(name='SDK fixture',modules=['notebook','models'],projects=[project.id],permissions=['read','write']))
    listener=socket.socket(); listener.bind(('127.0.0.1',0)); listener.listen()
    endpoint=f'http://127.0.0.1:{listener.getsockname()[1]}/api/v1/mcp'
    server=uvicorn.Server(uvicorn.Config(app,log_level='error',lifespan='on'))
    worker=asyncio.create_task(server.serve(sockets=[listener]))
    try:
        for _ in range(300):
            if server.started: break
            if worker.done(): await worker
            await asyncio.sleep(.01)
        assert server.started
        async with remote(endpoint,issued['token'],mode='2026-07-28') as client:
            tools=await client.list_tools()
            assert any(tool.name=='awe.notebook.create_note' for tool in tools.tools)
            created=await client.call_tool('awe.notebook.create_note',{'path':{'project_id':project.id},'body':{'title':'SDK-created note','content':'Real Streamable HTTP'}})
            assert not created.is_error
            identifier=created.structured_content['data']['id']
        async with remote(endpoint,issued['token'],mode='legacy') as client:
            note=await client.call_tool('awe.notebook.get_note',{'path':{'project_id':project.id,'note_id':identifier}})
            assert note.structured_content['data']['content']=='Real Streamable HTTP'
        root=Path(__file__).resolve().parents[2]
        env={**os.environ,'AWE_MCP_TOKEN':issued['token'],'PYTHONPATH':str(root/'awe-backend')+os.pathsep+str(root/'src')}
        parameters=StdioServerParameters(command=sys.executable,args=['-m','awe_backend.mcp.cli','--url',endpoint,'stdio'],env=env)
        async with Client(parameters,mode='legacy',cache=None) as client:
            resources=await client.list_resources()
            assert any(resource.uri=='awe://skills/notebook/SKILL.md' for resource in resources.resources)
            created=await client.call_tool('awe.models.create',{'path':{'project_id':project.id},'body':{'title':'Stdio model'}})
            assert not created.is_error
            assert created.structured_content['data']['title']=='Stdio model'
            skill=await client.read_resource('awe://skills/notebook/SKILL.md')
            assert 'expected_revision' in skill.contents[0].text
    finally:
        server.should_exit=True
        await asyncio.wait_for(worker,10)
        listener.close()
