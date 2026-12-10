"""Automation of the same visible AWE browser, through native or private CDP providers."""
from __future__ import annotations

import asyncio
import base64
import json
import os
from pathlib import Path
import secrets
from urllib.parse import urlsplit

import httpx

from .browser import BrowserUnavailable

DOM = Path(__file__).with_name('browser_agent_dom.js').read_text()


class BrowserAgent:
    def __init__(self, manager, settings):
        self.manager,self.settings = manager,settings
        self.playwright,self.connections = None,{}

    def native_endpoint(self):
        runtime = os.environ.get('AWE_RUNTIME_DIR')
        if not runtime or not os.environ.get('AWE_DESKTOP_TOKEN'): return None
        try:
            record = json.loads((Path(runtime)/'agent-browser.json').read_text())
            parsed = urlsplit(record['url'])
            if parsed.scheme!='http' or parsed.hostname!='127.0.0.1' or not parsed.port or parsed.path or parsed.username:
                raise BrowserUnavailable('Invalid native browser bridge configuration')
            return record['url']
        except (OSError,ValueError,KeyError):
            raise BrowserUnavailable('Native AWE browser bridge is not ready')

    async def native(self, request, command, project_id, args):
        endpoint = self.native_endpoint()
        if endpoint is None: raise BrowserUnavailable('Native browser provider is unavailable')
        headers={'Authorization':'Bearer '+os.environ['AWE_DESKTOP_TOKEN'],
                 'X-AWE-Agent-Cookie':request.headers.get('cookie',''),'X-AWE-Agent-CSRF':request.headers.get('x-awe-csrf','')}
        async with httpx.AsyncClient(trust_env=False,timeout=35,follow_redirects=False) as client:
            response=await client.post(endpoint+'/command',json={'command':command,'project_id':project_id,'arguments':args},headers=headers)
        if response.status_code>=400:
            if response.status_code==404: raise KeyError('Browser tab not found')
            detail=response.json().get('error','Native browser operation failed')
            raise BrowserUnavailable(str(detail)[:500])
        return response.json()

    def managed(self, project_id, identifier):
        item=self.manager.get(identifier)
        if item.state.project_id!=project_id: raise KeyError(identifier)
        return item

    async def page(self, item):
        if self.playwright is None:
            from playwright.async_api import async_playwright
            self.playwright=await async_playwright().start()
        identifier=item.state.id
        connection=self.connections.get(identifier)
        if connection is None or not connection.is_connected():
            path=item.runtime_dir/'profile'/'DevToolsActivePort'
            for _ in range(40):
                if path.is_file(): break
                await asyncio.sleep(.05)
            try: port=int(path.read_text().splitlines()[0])
            except (OSError,ValueError,IndexError) as error: raise BrowserUnavailable('This browser session needs restarting to enable agent automation') from error
            if not 1<=port<=65535: raise BrowserUnavailable('Invalid private browser debugging port')
            connection=await self.playwright.chromium.connect_over_cdp(f'http://127.0.0.1:{port}',timeout=10000)
            self.connections[identifier]=connection
        pages=[page for context in connection.contexts for page in context.pages if not page.url.startswith('chrome-extension:')]
        if not pages: raise BrowserUnavailable('Browser session has no open page')
        return pages[-1]

    async def command(self, request, project_id, command, args):
        if self.native_endpoint(): return await self.native(request,command,project_id,args)
        if command=='list': return [dict(state.__dict__,provider='server',context=state.id) for state in self.manager.list(project_id)]
        if command=='create':
            state=await self.manager.create(project_id,self.settings.browser_proxy_host,self.settings.browser_proxy_port,args['width'],args['height'],self.settings.proxy_username,self.settings.proxy_password,self.settings.browser_proxy_enabled,self.settings.proxy_certificate_path)
            return dict(state.__dict__,provider='server',context=state.id)
        item=self.managed(project_id,args['session_id'])
        if command=='close':
            self.connections.pop(item.state.id,None)
            await self.manager.close(item.state.id)
            return {'closed':True}
        async with item.operation_lock:
            page=await self.page(item)
            if command=='navigate':
                await page.goto(args['url'],wait_until='domcontentloaded',timeout=30000)
            elif command=='snapshot':
                snapshot=await page.evaluate(DOM,{'action':'snapshot','prefix':'awe-'+secrets.token_hex(8),'max_text':args.get('max_text',30000)})
                return snapshot
            elif command=='screenshot':
                if args.get('full_page'):
                    pixels=await page.evaluate('Math.max(document.documentElement.scrollWidth,innerWidth)*Math.max(document.documentElement.scrollHeight,innerHeight)')
                    if pixels>16000000: raise BrowserUnavailable('Full-page screenshot is too large; capture the viewport or scroll first')
                return {'content_base64':base64.b64encode(await page.screenshot(type='png',full_page=args.get('full_page',False),timeout=10000)).decode()}
            elif command=='cookies': return await page.context.cookies([page.url])
            elif command=='action':
                action=args['action']
                if args.get('expected_url') and args['expected_url']!=page.url: raise BrowserUnavailable('Page URL changed; refresh the snapshot before acting')
                if action in {'back','forward','reload'}:
                    if action=='back': await page.go_back(wait_until='domcontentloaded',timeout=15000)
                    elif action=='forward': await page.go_forward(wait_until='domcontentloaded',timeout=15000)
                    else: await page.reload(wait_until='domcontentloaded',timeout=15000)
                elif action=='scroll': await page.evaluate(DOM,args)
                else:
                    if args.get('ref'): locator=page.locator('[data-awe-agent-ref='+json.dumps(args['ref'])+']')
                    elif args.get('selector'): locator=page.locator(args['selector'])
                    else: locator=page.get_by_label(args.get('name',''),exact=True).or_(page.get_by_role('button',name=args.get('name',''),exact=True)).or_(page.get_by_role('link',name=args.get('name',''),exact=True))
                    if action=='click': await locator.click(timeout=10000)
                    elif action=='fill': await locator.fill(args.get('value',''),timeout=10000)
                    elif action=='type': await locator.press_sequentially(args.get('value',''),timeout=10000)
                    elif action=='press': await locator.press(args['key'],timeout=10000)
                    elif action=='select': await locator.select_option(args.get('value',''),timeout=10000)
                    elif action=='check': await locator.check(timeout=10000)
                    elif action=='uncheck': await locator.uncheck(timeout=10000)
                    elif action=='hover': await locator.hover(timeout=10000)
            else: raise ValueError('Unknown browser command')
            item.state.url=page.url
            item.state.title=await page.title()
            return {'url':page.url,'title':item.state.title,'session_id':item.state.id}

    async def shutdown(self):
        # Stopping the driver disconnects CDP; session lifecycle remains with its manager.
        if self.playwright: await self.playwright.stop()
        self.connections.clear(); self.playwright=None
