// Real Electron regression check; uses only an isolated temporary profile.
const {app,BrowserWindow,safeStorage,session} = require('electron')
const fs = require('node:fs'), os = require('node:os'), path = require('node:path'), http = require('node:http'), assert = require('node:assert/strict')
const {Tabs} = require('../src/tabs.cjs')
const root = fs.mkdtempSync(path.join(os.tmpdir(),'awe-cookie-restore-'))
app.setPath('userData',path.join(root,'electron'))
app.commandLine.appendSwitch('password-store','basic')
app.disableHardwareAcceleration()
let tabs, window, proxy

app.whenReady().then(async () => {
  // Deterministic test encryption without opening the user's keyring.
  safeStorage.setUsePlainTextEncryption(true)
  const project = 'aaaaaaaaaaaaaaaa', profile = path.join(root,'browser',project,'default')
  fs.mkdirSync(profile,{recursive:true})
  const cookie = {name:'awe-session-fixture',value:'restored',domain:'cookie-fixture.test',path:'/',secure:false,httpOnly:true,sameSite:'lax',hostOnly:true,session:true}
  const native = session.fromPath(profile)
  const secure = {...cookie,name:'awe-secure-fixture',value:'newer-native',secure:true}
  await native.cookies.set({url:'https://cookie-fixture.test/',name:secure.name,value:secure.value,secure:true,httpOnly:true,path:'/',expirationDate:Date.now()/1000+3600})
  // This stale cookie overlaps the secure profile cookie at a different path.
  const stale = {...secure,value:'stale-http',secure:false,path:'/nested'}
  await assert.rejects(native.cookies.set({url:'http://cookie-fixture.test/nested',name:stale.name,value:stale.value,path:stale.path,secure:false}),/EXCLUDE_OVERWRITE_SECURE/)
  const plaintext = JSON.stringify([stale,{...secure,value:'stale-exact',secure:false},cookie])
  // Deliberately use the legacy API to create a pre-migration snapshot.
  const legacy = safeStorage.encryptString(plaintext)
  fs.writeFileSync(path.join(profile,'session-cookies.json'),JSON.stringify({encrypted:true,data:legacy.toString('base64')}),{mode:0o600})
  const decrypted = await safeStorage.decryptStringAsync(legacy)
  assert.equal(typeof decrypted,'object')
  assert.equal(decrypted.result,plaintext)
  const ca = path.join(root,'ca.pem'); fs.writeFileSync(ca,'Unused by this cookie fixture')
  let requestedCookie = ''
  proxy = http.createServer((request,response)=>{requestedCookie=request.headers.cookie||'';response.setHeader('Content-Type','text/html');response.end('<title>Restored browser page</title>')})
  await new Promise(resolve=>proxy.listen(0,'127.0.0.1',resolve))
  const previous = {id:'restored-tab',project_id:project,context:'default',url:'http://cookie-fixture.test/previous',active:true}
  fs.writeFileSync(path.join(root,'tabs.json'),JSON.stringify([previous]))
  window = new BrowserWindow({show:false,width:1000,height:700})
  tabs = new Tabs(window,{data:root},async route => route.startsWith('/desktop/contexts/') ? {port:proxy.address().port,ca} : {})
  tabs.extensions = {initialize:async () => {},attach() {},detach() {},select() {},urlFor:(_session,url)=>url}
  await tabs.show(project,previous.id,{x:0,y:0,width:900,height:600})
  const view = tabs.views.get(previous.id)
  if(view.webContents.isLoading())await new Promise((resolve,reject)=>{view.webContents.once('did-finish-load',resolve);view.webContents.once('did-fail-load',(_event,code,message)=>reject(Error(`${code}: ${message}`)))})
  assert.equal(view.webContents.getURL(),previous.url)
  assert.equal(view.webContents.getTitle(),'Restored browser page')
  assert.equal(tabs.active,previous.id)
  assert.ok(window.contentView.children.includes(view))
  assert.match(requestedCookie,/awe-session-fixture=restored/)
  assert.doesNotMatch(requestedCookie,/awe-secure-fixture/)
  const cookies = await view.webContents.session.cookies.get({name:cookie.name})
  assert.equal(cookies.length,1)
  assert.equal(cookies[0].value,cookie.value)
  assert.equal(cookies[0].session,true)
  const preserved = await native.cookies.get({name:secure.name})
  assert.equal(preserved.length,1)
  assert.equal(preserved[0].value,'newer-native')
  assert.equal(preserved[0].secure,true)
  assert.equal(preserved[0].session,false)
  console.log('PASS: real Electron reopened the saved page with its restored session cookie despite EXCLUDE_OVERWRITE_SECURE; the existing secure cookie was preserved')
}).then(async () => { await cleanup(); app.exit(0) }).catch(async error => { console.error(error); await cleanup(); app.exit(1) })

async function cleanup() {
  if (tabs) await tabs.shutdown()
  if (window && !window.isDestroyed()) window.destroy()
  if(proxy){proxy.closeAllConnections();await new Promise(resolve=>proxy.close(resolve))}
  fs.rmSync(root,{recursive:true,force:true})
}
