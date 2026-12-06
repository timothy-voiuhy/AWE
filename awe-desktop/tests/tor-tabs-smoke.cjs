// Isolated real Electron check: two named-session tabs use different proxies.
const { app, BrowserWindow } = require('electron')
const fs = require('node:fs'), os = require('node:os'), path = require('node:path'), http = require('node:http'), assert = require('node:assert/strict')
const { Tabs } = require('../src/tabs.cjs')
const root = fs.mkdtempSync(path.join(os.tmpdir(),'awe-tor-tabs-'))
app.setPath('userData',path.join(root,'electron'))
const proxies=[], modes=new Map(), seen=[]
let tabs, window
async function proxy(mode) {
  const server=http.createServer((request,response)=>{seen.push({mode,url:request.url});response.setHeader('content-type','text/html');response.end(`<title>${mode}</title><p>${mode}</p>`)})
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));proxies.push(server)
  return server.address().port
}
app.whenReady().then(async()=>{
  const ports={direct:await proxy('direct'),tor:await proxy('tor')}
  const ca=path.join(root,'ca.pem');fs.writeFileSync(ca,'Unused for this HTTP fixture')
  window=new BrowserWindow({show:false,width:1000,height:700})
  const project='aaaaaaaaaaaaaaaa'
  const api=async(route,method='GET',body)=>{
    const url=new URL(route,'http://fixture'),scope=url.searchParams.get('scope')
    if(url.pathname.endsWith('/routing')) {
      if(method==='PUT')modes.set(scope,body.mode)
      return {mode:modes.get(scope)||'direct',state:'ready'}
    }
    if(url.pathname.startsWith('/desktop/contexts/'))return {port:ports[url.searchParams.get('mode')||'direct'],ca}
    return {in_scope:true}
  }
  tabs=new Tabs(window,{data:root},api)
  tabs.extensions={initialize:async()=>{},attach(){},detach(){},urlFor:(_session,url)=>url,select(){}}
  const one=await tabs.create(project,'shared'),two=await tabs.create(project,'shared')
  modes.set('browser:'+one.id,'tor')
  await tabs.navigate(project,one.id,'http://target.invalid/one')
  await tabs.navigate(project,two.id,'http://target.invalid/two')
  const oneView=tabs.views.get(one.id),twoView=tabs.views.get(two.id)
  assert.equal(oneView.webContents.getTitle(),'tor')
  assert.equal(twoView.webContents.getTitle(),'direct')
  assert.notEqual(oneView.webContents.session,twoView.webContents.session)
  modes.set('browser:'+two.id,'tor')
  await tabs.refreshRouting(project,two.id)
  await tabs.navigate(project,two.id,'http://target.invalid/two-again')
  assert.equal(tabs.views.get(two.id).webContents.getTitle(),'tor')
  assert.equal(oneView.webContents.getTitle(),'tor')
  modes.set('browser:'+one.id,'direct')
  await tabs.refreshRouting(project,one.id)
  await tabs.navigate(project,one.id,'http://target.invalid/one-again')
  assert.equal(tabs.views.get(one.id).webContents.getTitle(),'direct')
  await tabs.navigate(project,two.id,'http://target.invalid/two-still-tor')
  assert.equal(tabs.views.get(two.id).webContents.getTitle(),'tor')
  assert.ok(seen.some(value=>value.mode==='direct'&&value.url.endsWith('/one-again')))
  console.log('PASS: real Electron tabs keep independent proxy routes in one named context')
}).then(async()=>{await cleanup();app.exit(0)}).catch(async error=>{console.error(error);await cleanup();app.exit(1)})
async function cleanup(){
  if(tabs)await tabs.shutdown()
  if(window&&!window.isDestroyed())window.destroy()
  for(const server of proxies){server.closeAllConnections();await new Promise(resolve=>server.close(resolve))}
  fs.rmSync(root,{recursive:true,force:true})
}
