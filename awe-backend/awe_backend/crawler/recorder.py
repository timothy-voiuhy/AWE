"""User-operated Chromium login recorder using the same guarded proxy runtime."""
import asyncio
import base64
import time

from egress import policy
from .subprocess import CrawlProcess

PICK = '''({x,y}) => {
 let e=document.elementFromPoint(x,y); if(!e) return null;
 while(e.shadowRoot?.elementFromPoint(x,y))e=e.shadowRoot.elementFromPoint(x,y);
 function selector(e){
   if(e.id)return '#'+CSS.escape(e.id);
   const parts=[];
   for(let n=e;n&&n.nodeType===1;n=n.parentElement){
     if(n.id){parts.unshift('#'+CSS.escape(n.id));break;}
     const siblings=n.parentElement?[...n.parentElement.children].filter(x=>x.tagName===n.tagName):[];
     parts.unshift(n.tagName.toLowerCase()+(siblings.length>1?':nth-of-type('+(siblings.indexOf(n)+1)+')':''));
     if(n.parentNode instanceof ShadowRoot)return selector(n.parentNode.host)+' >> '+parts.join(' > ');
   }return parts.join(' > ');
 }
 return {selector:selector(e),tag:e.tagName.toLowerCase(),type:e.type||'',label:(e.getAttribute('aria-label')||e.textContent||'').slice(0,150)};
}'''


class LoginRecorder:
    """Backend proxy for the recorder running in a supervised worker."""
    def __init__(self, service, project_id, store, identifier, options, snapshot):
        self.service, self.project_id, self.store, self.identifier = service, project_id, store, identifier
        self.ready = asyncio.get_running_loop().create_future()
        self.worker = CrawlProcess(service.settings, project_id, identifier, role='recorder')
        self.task = asyncio.create_task(self.run())

    async def command(self, action):
        if self.task.done(): raise ValueError('Login recorder is closed or expired')
        return await self.worker.command(action)

    async def close(self):
        self.task.cancel()
        await asyncio.gather(self.task, return_exceptions=True)

    async def run(self):
        self.service.workers[self.identifier] = self.worker
        try:
            with policy.project(self.store.project), policy.scope(f'crawler:{self.identifier}'), policy.activity():
                try:
                    await self.worker.start()
                    self.ready.set_result(await self.worker.ready)
                    await self.worker.wait()
                finally:
                    await self.worker.close()
        except asyncio.CancelledError:
            pass
        except Exception as error:
            if not self.ready.done(): self.ready.set_exception(ValueError('Login recorder could not start: ' + type(error).__name__))
        finally:
            if not self.ready.done(): self.ready.cancel()
            self.service.workers.pop(self.identifier, None)
            self.service.requested.pop(self.identifier, None)
            try: await asyncio.to_thread(self.store.delete, self.identifier)
            except KeyError: pass


class LoginRecorderRuntime:
    def __init__(self, service, project_id, store, identifier, options, snapshot):
        self.service,self.project_id,self.store,self.identifier=service,project_id,store,identifier
        self.options,self.snapshot=options,snapshot
        self.queue=asyncio.Queue(maxsize=5)
        self.ready=asyncio.get_running_loop().create_future()
        self.steps=[]
        self.task=asyncio.create_task(self.run())

    async def command(self, action):
        if self.task.done(): raise ValueError('Login recorder is closed or expired')
        future=asyncio.get_running_loop().create_future()
        await self.queue.put((action,future))
        return await asyncio.wait_for(asyncio.shield(future),40)

    async def close(self):
        self.task.cancel()
        await asyncio.gather(self.task,return_exceptions=True)

    async def view(self, page):
        await page.wait_for_timeout(200)
        image=await page.screenshot(type='jpeg',quality=70)
        return {'url':page.url,'image':'data:image/jpeg;base64,'+base64.b64encode(image).decode(),
                'width':1100,'height':700,'steps_count':len(self.steps)}

    async def run(self):
        from ..browser_proxy import BrowserProxy
        from .engine import CrawlEngine
        connector,engine=None,None
        try:
            settings=self.service.settings
            with policy.project(self.store.project),policy.scope(f'crawler:{self.identifier}'),policy.activity():
                connector=BrowserProxy(self.project_id,settings.browser_proxy_host,settings.browser_proxy_port,
                    settings.proxy_username,settings.proxy_password,f'crawler:{self.identifier}')
                port=await connector.start()
                engine=CrawlEngine(self.store,self.identifier,self.options,self.snapshot,
                    proxy=f'http://127.0.0.1:{port}',browser_executable=settings.crawler_browser_executable)
                await engine.start()
                browser=engine.browser
                browser.login_phase.add(0)
                page=await browser.contexts[0].new_page()
                await page.set_viewport_size({'width':1100,'height':700})
                browser.pages[page]={'url':self.options.seeds[0],'persona':0,'depth':0}
                page.on('dialog',lambda dialog:dialog.dismiss())
                first={'action':'navigate','value':self.options.seeds[0]}
                await browser.action(page,first,0,login=True);self.steps.append(first)
                self.ready.set_result(await self.view(page))
                deadline=time.monotonic()+600
                while time.monotonic()<deadline:
                    action,future=await asyncio.wait_for(self.queue.get(),min(60,deadline-time.monotonic()))
                    try:
                        kind=action.pop('operation','action')
                        if kind=='pick':result=await page.evaluate(PICK,{'x':action['x'],'y':action['y']})
                        elif kind=='save':
                            await browser.save(0)
                            result={'name':'Recorded login','steps':self.steps,'storage_state':await engine.db('session',self.identifier,0)}
                        else:
                            if len(self.steps)>=100:raise ValueError('Login recording is limited to 100 actions')
                            await browser.action(page,action,0,login=True)
                            self.steps.append(action)
                            result=await self.view(page)
                        if not future.done():future.set_result(result)
                    except Exception as error:
                        if not future.done():future.set_exception(ValueError(engine.diagnostic_message(error)))
        except asyncio.CancelledError:pass
        except Exception as error:
            if not self.ready.done():self.ready.set_exception(ValueError('Login recorder could not start: '+type(error).__name__))
        finally:
            if not self.ready.done():self.ready.cancel()
            if engine:await engine.close()
            if connector:await connector.close()
            while not self.queue.empty():
                _,future=self.queue.get_nowait()
                if not future.done():future.set_exception(ValueError('Login recorder closed'))
            await asyncio.to_thread(self.store.delete,self.identifier)
