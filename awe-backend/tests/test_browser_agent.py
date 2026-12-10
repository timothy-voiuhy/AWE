import asyncio
from pathlib import Path
import shutil
from types import SimpleNamespace

import pytest

from awe_backend.browser import BrowserState
from awe_backend.browser_agent import BrowserAgent
from awe_backend.config import Settings


@pytest.mark.asyncio
async def test_server_provider_automates_the_existing_browser_process(tmp_path,monkeypatch):
    monkeypatch.delenv('AWE_RUNTIME_DIR',raising=False)
    executable=shutil.which('google-chrome') or shutil.which('chromium')
    if not executable: pytest.skip('Chromium is required for the real CDP attachment test')
    async def target(reader,writer):
        await reader.readuntil(b'\r\n\r\n')
        body=b'<!doctype html><title>Existing AWE browser</title><label>Name<input id="name"></label><button onclick="document.querySelector(\'h1\').textContent=\'Saved \'+document.querySelector(\'input\').value">Save</button><h1>Ready</h1>'
        writer.write(b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sameBrowser=yes; Path=/; HttpOnly\r\nContent-Length: '+str(len(body)).encode()+b'\r\nConnection: close\r\n\r\n'+body)
        await writer.drain(); writer.close(); await writer.wait_closed()
    server=await asyncio.start_server(target,'127.0.0.1',0)
    url=f'http://127.0.0.1:{server.sockets[0].getsockname()[1]}/'
    profile=tmp_path/'profile'
    process=await asyncio.create_subprocess_exec(executable,'--headless=new','--no-sandbox','--disable-gpu','--disable-dev-shm-usage','--remote-debugging-address=127.0.0.1','--remote-debugging-port=0',f'--user-data-dir={profile}','about:blank',stdout=asyncio.subprocess.DEVNULL,stderr=asyncio.subprocess.DEVNULL)
    state=SimpleNamespace(id='existing-tab',project_id='aaaaaaaaaaaaaaaa',url='about:blank',title='New tab')
    item=SimpleNamespace(state=state,runtime_dir=tmp_path,operation_lock=asyncio.Lock())
    manager=SimpleNamespace(get=lambda identifier:item)
    agent=BrowserAgent(manager,Settings(auth_enabled=False,workspace_dir=tmp_path/'workspace'))
    try:
        await agent.command(None,state.project_id,'navigate',{'session_id':state.id,'url':url})
        snapshot=await agent.command(None,state.project_id,'snapshot',{'session_id':state.id,'max_text':10000})
        assert snapshot['title']=='Existing AWE browser'
        name=next(node['ref'] for node in snapshot['nodes'] if node['name']=='Name')
        save=next(node['ref'] for node in snapshot['nodes'] if node['name']=='Save')
        await agent.command(None,state.project_id,'action',{'session_id':state.id,'action':'fill','ref':name,'value':'MCP','expected_url':url})
        await agent.command(None,state.project_id,'action',{'session_id':state.id,'action':'click','ref':save})
        snapshot=await agent.command(None,state.project_id,'snapshot',{'session_id':state.id})
        assert 'Saved MCP' in snapshot['text']
        assert any(cookie['name']=='sameBrowser' and cookie['httpOnly'] for cookie in await agent.command(None,state.project_id,'cookies',{'session_id':state.id}))
        image=await agent.command(None,state.project_id,'screenshot',{'session_id':state.id})
        assert image['content_base64'].startswith('iVBOR')
        with pytest.raises(KeyError): await agent.command(None,'bbbbbbbbbbbbbbbb','snapshot',{'session_id':state.id})
        assert process.returncode is None
    finally:
        await agent.shutdown()
        process.terminate()
        try: await asyncio.wait_for(process.wait(),5)
        except TimeoutError: process.kill(); await process.wait()
        server.close(); await server.wait_closed()
