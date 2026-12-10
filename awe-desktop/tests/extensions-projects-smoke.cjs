// Real Electron regression for installs shared across isolated project profiles.
const {app,BrowserWindow,session} = require('electron')
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),http=require('node:http'),assert=require('node:assert/strict')
const {Tabs}=require('../src/tabs.cjs')
const {ExtensionLibrary}=require('../src/extension-library.cjs')
const root=fs.mkdtempSync(path.join(os.tmpdir(),'awe-extension-projects-'))
app.setPath('userData',path.join(root,'application'))
app.on('window-all-closed',()=>{})
let tabs,window,server
const modes=new Map()
const wait=async(read,expected)=>{
  const deadline=Date.now()+15000
  while(Date.now()<deadline){if(await read()===expected)return;await new Promise(resolve=>setTimeout(resolve,100))}
  assert.equal(await read(),expected)
}
const extensionStorage=async(ses,id,script)=>{
  const view=new BrowserWindow({show:false,webPreferences:{session:ses,sandbox:true,contextIsolation:true,nodeIntegration:false}})
  try{await view.loadURL(`chrome-extension://${id}/options.html`);return await view.webContents.executeJavaScript(script)}finally{view.destroy()}
}
app.whenReady().then(async()=>{
  server=http.createServer((_request,response)=>{response.setHeader('content-type','text/html');response.end('<!doctype html><title>Extension project fixture</title><h1>Target</h1>')})
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve))
  const port=server.address().port,target='http://extension-project.test/target',ca=path.join(root,'ca.pem')
  fs.writeFileSync(ca,'Unused for HTTP fixture')
  window=new BrowserWindow({show:false,webPreferences:{sandbox:true,contextIsolation:true,nodeIntegration:false}})
  const legacyProfile=path.join(root,'browser','aaaaaaaaaaaaaaaa','default')
  const legacyRoot=path.join(legacyProfile,'extensions'),legacyPackage=path.join(legacyRoot,'packages','existing')
  fs.cpSync(path.join(__dirname,'fixtures/extension'),legacyPackage,{recursive:true})
  const legacySession=session.fromPath(legacyProfile)
  const legacyExtension=await legacySession.extensions.loadExtension(legacyPackage)
  await extensionStorage(legacySession,legacyExtension.id,"chrome.storage.local.set({installed:true,legacyMarker:'preserved'})")
  legacySession.extensions.removeExtension(legacyExtension.id)
  fs.writeFileSync(path.join(legacyRoot,'catalog.json'),JSON.stringify([{id:legacyExtension.id,name:legacyExtension.name,version:legacyExtension.version,source:'unpacked',enabled:true,pinned:true,path:path.join('packages','existing')}]))
  const api=async(route,method='GET',body)=>{
    const url=new URL(route,'http://fixture'),scope=url.searchParams.get('scope')
    if(url.pathname.endsWith('/routing')){
      if(method==='PUT')modes.set(scope,body.mode)
      return {mode:modes.get(scope)||'direct',state:'ready'}
    }
    if(url.pathname.startsWith('/desktop/contexts/'))return {port,ca}
    return {in_scope:true}
  }
  tabs=new Tabs(window,{data:root},api)
  tabs.extensions.confirm=async()=>true
  const create=async(project,context='default',mode='direct')=>{
    const row=await tabs.create(project,context)
    modes.set('browser:'+row.id,mode)
    await tabs.navigate(project,row.id,target)
    return row
  }
  const contents=row=>tabs.views.get(row.id).webContents
  const ready=row=>wait(()=>contents(row).executeJavaScript('document.documentElement.dataset.aweExtensionBackground'),'ready')
  // Open the new project first: migration must not depend on revisiting the
  // project where the extension was originally installed.
  const alreadyOpen=await create('bbbbbbbbbbbbbbbb'),one=await create('aaaaaaaaaaaaaaaa')
  await ready(alreadyOpen);await ready(one)
  assert.equal(contents(alreadyOpen).session.extensions.getExtension(legacyExtension.id).path,legacyPackage)
  assert.equal(await extensionStorage(contents(one).session,legacyExtension.id,"chrome.storage.local.get('legacyMarker').then(value=>value.legacyMarker)"),'preserved')
  assert.equal(await extensionStorage(contents(alreadyOpen).session,legacyExtension.id,"chrome.storage.local.get('legacyMarker').then(value=>value.legacyMarker)"),undefined)
  console.log('PASS: a new project opened first inherits a legacy install without changing its ID/path or copying existing extension data.')
  await tabs.extensions.request(one.project_id,one.id,'remove',{extensionId:legacyExtension.id})
  const state=tabs.extensions.states.get(contents(one).session)
  await tabs.extensions.installLocal(state,path.join(__dirname,'fixtures/extension'))
  const id=state.entries[0].id
  assert.ok(contents(alreadyOpen).session.extensions.getExtension(id),'An already-open project must load the newly installed extension')
  await contents(one).loadURL(target);await contents(alreadyOpen).loadURL(target)
  await ready(one);await ready(alreadyOpen)
  const newProject=await create('cccccccccccccccc'),named=await create('aaaaaaaaaaaaaaaa','isolated'),tor=await create('aaaaaaaaaaaaaaaa','default','tor')
  for(const row of [newProject,named,tor]){
    assert.ok(contents(row).session.extensions.getExtension(id))
    await ready(row)
  }
  await tabs.extensions.request(tor.project_id,tor.id,'options',{extensionId:id})
  const options=[...tabs.rows.values()].find(row=>row.url===`chrome-extension://${id}/options.html`)
  assert.ok(options)
  assert.equal(contents(options).session,contents(tor).session)
  assert.equal(options.routing_mode,'tor')
  tabs.close(options.project_id,options.id)
  console.log('PASS: one install loads in an open project, a new project, a named session and a Tor profile, including MV3 initialization.')
  const storage=(row,script)=>extensionStorage(contents(row).session,id,script)
  await storage(one,"chrome.storage.local.set({projectMarker:'only-project-a'})")
  await contents(one).session.cookies.set({url:target,name:'project-cookie',value:'only-project-a'})
  for(const row of [alreadyOpen,newProject,named,tor]){
    assert.equal(await storage(row,"chrome.storage.local.get('projectMarker').then(value=>value.projectMarker)"),undefined)
    assert.equal((await contents(row).session.cookies.get({name:'project-cookie'})).length,0)
  }
  assert.equal(await storage(one,"chrome.storage.local.get('projectMarker').then(value=>value.projectMarker)"),'only-project-a')
  console.log('PASS: cookies and chrome.storage stay isolated between projects, named sessions and direct/Tor profiles.')
  await tabs.extensions.request(one.project_id,one.id,'set-enabled',{extensionId:id,enabled:false})
  for(const row of [one,alreadyOpen,newProject,named,tor])assert.ok(!contents(row).session.extensions.getExtension(id))
  await tabs.extensions.request(newProject.project_id,newProject.id,'set-enabled',{extensionId:id,enabled:true})
  for(const row of [one,alreadyOpen,newProject,named,tor])assert.ok(contents(row).session.extensions.getExtension(id))
  assert.equal(await storage(one,"chrome.storage.local.get('projectMarker').then(value=>value.projectMarker)"),'only-project-a')
  assert.equal(new ExtensionLibrary(root).entries[0].id,id)
  await tabs.extensions.request(named.project_id,named.id,'remove',{extensionId:id})
  for(const row of [one,alreadyOpen,newProject,named,tor])assert.ok(!contents(row).session.extensions.getExtension(id))
  assert.deepEqual(new ExtensionLibrary(root).entries,[])
  console.log('PASS: enable/disable and removal synchronize across all profiles without losing another project’s extension data.')
}).then(async()=>{await cleanup();app.exit(0)}).catch(async error=>{console.error(error);await cleanup();app.exit(1)})
async function cleanup(){
  if(tabs)await tabs.shutdown()
  if(window&&!window.isDestroyed())window.destroy()
  if(server){server.closeAllConnections();await new Promise(resolve=>server.close(resolve))}
  fs.rmSync(root,{recursive:true,force:true})
}
