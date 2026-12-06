// Real Electron regression check; uses only an isolated temporary profile.
const {app,BrowserWindow,safeStorage} = require('electron')
const fs = require('node:fs'), os = require('node:os'), path = require('node:path'), assert = require('node:assert/strict')
const {Tabs} = require('../src/tabs.cjs')
const root = fs.mkdtempSync(path.join(os.tmpdir(),'awe-cookie-restore-'))
app.setPath('userData',path.join(root,'electron'))
app.commandLine.appendSwitch('password-store','basic')
app.disableHardwareAcceleration()
let tabs, window

app.whenReady().then(async () => {
  // Deterministic test encryption without opening the user's keyring.
  safeStorage.setUsePlainTextEncryption(true)
  const project = 'aaaaaaaaaaaaaaaa', profile = path.join(root,'browser',project,'default')
  fs.mkdirSync(profile,{recursive:true})
  const cookie = {name:'awe-session-fixture',value:'restored',domain:'cookie-fixture.test',path:'/',secure:false,httpOnly:true,sameSite:'lax',hostOnly:true,session:true}
  const plaintext = JSON.stringify([cookie])
  // Deliberately use the legacy API to create a pre-migration snapshot.
  const legacy = safeStorage.encryptString(plaintext)
  fs.writeFileSync(path.join(profile,'session-cookies.json'),JSON.stringify({encrypted:true,data:legacy.toString('base64')}),{mode:0o600})
  const decrypted = await safeStorage.decryptStringAsync(legacy)
  assert.equal(typeof decrypted,'object')
  assert.equal(decrypted.result,plaintext)
  const ca = path.join(root,'ca.pem'); fs.writeFileSync(ca,'Unused by this cookie fixture')
  window = new BrowserWindow({show:false})
  tabs = new Tabs(window,{data:root},async route => route.startsWith('/desktop/contexts/') ? {port:1234,ca} : {})
  tabs.extensions = {initialize:async () => {},attach() {},detach() {}}
  const row = await tabs.create(project,'default'), view = await tabs.view(row)
  const cookies = await view.webContents.session.cookies.get({name:cookie.name})
  assert.equal(cookies.length,1)
  assert.equal(cookies[0].value,cookie.value)
  assert.equal(cookies[0].session,true)
  console.log('PASS: real Electron restored a legacy encrypted session-cookie snapshot through the async decrypt result object')
}).then(async () => { await cleanup(); app.exit(0) }).catch(async error => { console.error(error); await cleanup(); app.exit(1) })

async function cleanup() {
  if (tabs) await tabs.shutdown()
  if (window && !window.isDestroyed()) window.destroy()
  fs.rmSync(root,{recursive:true,force:true})
}
