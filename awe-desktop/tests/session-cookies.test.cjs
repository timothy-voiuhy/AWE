const {test} = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs'), os = require('node:os'), path = require('node:path'), vm = require('node:vm')
const {createRequire} = require('node:module')
const {EventEmitter} = require('node:events')

function fixture(t) {
  const data = fs.mkdtempSync(path.join(os.tmpdir(),'awe-cookie-snapshots-'))
  t.after(() => fs.rmSync(data,{recursive:true,force:true}))
  const profile = path.join(data,'browser','project','default'), file = path.join(profile,'session-cookies.json')
  fs.mkdirSync(profile,{recursive:true})
  const ca = path.join(data,'ca.pem'); fs.writeFileSync(ca,'Unused by this cookie fixture')
  const sessions = [], decrypted = [], initialCookies = [], rejected = new Set()
  const safeStorage = {
    async decryptStringAsync(buffer) { decrypted.push(buffer); return {result:buffer.toString('utf8'),shouldReEncrypt:true} },
    async encryptStringAsync(value) { return Buffer.from(value) },
    async isAsyncEncryptionAvailable() { return true },
    getSelectedStorageBackend:() => 'gnome_libsecret',
  }
  const electron = {safeStorage,session:{fromPath() {
    const ses = new EventEmitter(), cookies = new EventEmitter()
    cookies.restored = []; cookies.current = [...initialCookies]
    cookies.set = async cookie => {
      if (rejected.has(cookie.name)) throw Error('Failed to set cookie - EXCLUDE_OVERWRITE_SECURE')
      cookies.restored.push(cookie)
    }
    cookies.get = async () => cookies.current
    cookies.flushStore = async () => {}
    Object.assign(ses,{cookies,setProxy:async () => {},setCertificateVerifyProc() {},setPermissionRequestHandler() {},setPermissionCheckHandler() {},setSpellCheckerEnabled() {}})
    sessions.push(ses); return ses
  }}}
  const source = require.resolve('../src/tabs.cjs'), sourceRequire = createRequire(source), mod = {exports:{}}
  vm.runInThisContext(`(function(require,module){${fs.readFileSync(source,'utf8')}\n})`,{filename:source})(name => name === 'electron' ? electron : sourceRequire(name),mod)
  function tabs() {
    const instance = new mod.exports.Tabs({isDestroyed:() => false,webContents:{send() {}}},{data},async route => route.startsWith('/desktop/contexts/') ? {port:1234,ca} : {})
    instance.extensions.initialize = async () => {}
    instance.attach = (_row,ses) => ({webContents:{session:ses}})
    return instance
  }
  const row = {id:'tab',project_id:'project',context:'default'}
  const cookies = [{name:'fixture-session',value:'fixture-value',domain:'example.test',path:'/',secure:true,httpOnly:true,sameSite:'lax',hostOnly:true,session:true}]
  return {tabs,row,cookies,file,sessions,safeStorage,decrypted,initialCookies,rejected}
}

test('existing encrypted snapshots restore from the async decrypt result object', async t => {
  const f = fixture(t), data = Buffer.from(JSON.stringify(f.cookies)).toString('base64')
  fs.writeFileSync(f.file,JSON.stringify({encrypted:true,data}))
  await f.tabs().buildView(f.row)
  assert.equal(f.decrypted.length,1)
  assert.ok(Buffer.isBuffer(f.decrypted[0]))
  assert.deepEqual(f.sessions[0].cookies.restored,[{
    url:'https://example.test/',name:'fixture-session',value:'fixture-value',path:'/',secure:true,httpOnly:true,sameSite:'lax',
  }])
})

test('encrypted session-cookie writes restore in a fresh Tabs instance without persistent cookies', async t => {
  const f = fixture(t), tabs = f.tabs()
  await tabs.buildView(f.row)
  f.sessions[0].cookies.current = [...f.cookies,{...f.cookies[0],name:'persistent',session:false}]
  f.sessions[0].cookies.emit('changed')
  await tabs.cookieWrites.get('project:default')
  const saved = JSON.parse(fs.readFileSync(f.file,'utf8'))
  assert.equal(saved.encrypted,true)
  assert.deepEqual(JSON.parse(Buffer.from(saved.data,'base64').toString('utf8')),f.cookies)
  await f.tabs().buildView(f.row)
  assert.equal(f.sessions[1].cookies.restored.length,1)
  assert.equal(f.sessions[1].cookies.restored[0].value,'fixture-value')
})

test('unencrypted snapshots remain compatible and encryption failures preserve the existing snapshot', async t => {
  const f = fixture(t)
  fs.writeFileSync(f.file,JSON.stringify({encrypted:false,cookies:f.cookies}))
  await f.tabs().buildView(f.row)
  assert.equal(f.decrypted.length,0)
  assert.equal(f.sessions[0].cookies.restored[0].value,'fixture-value')
  const saved = JSON.stringify({encrypted:true,data:Buffer.from('unavailable').toString('base64')})
  fs.writeFileSync(f.file,saved)
  f.safeStorage.decryptStringAsync = async () => { throw Error('Keyring unavailable') }
  await assert.rejects(f.tabs().buildView(f.row),/Keyring unavailable/)
  assert.equal(fs.readFileSync(f.file,'utf8'),saved)
})

test('snapshot restoration preserves cookies already in the native profile', async t => {
  const f = fixture(t)
  f.initialCookies.push({...f.cookies[0],value:'newer-native-value',session:false})
  fs.writeFileSync(f.file,JSON.stringify({encrypted:false,cookies:f.cookies}))
  await f.tabs().buildView(f.row)
  assert.deepEqual(f.sessions[0].cookies.restored,[])
  assert.equal(f.sessions[0].cookies.current[0].value,'newer-native-value')
})

test('a rejected stale cookie does not block later cookies, browser startup, or another tab', async t => {
  const f = fixture(t), tabs = f.tabs()
  f.rejected.add('stale-http')
  const cookies = [{...f.cookies[0],name:'stale-http',secure:false},null,...f.cookies]
  fs.writeFileSync(f.file,JSON.stringify({encrypted:false,cookies}))
  const view = await tabs.buildView(f.row)
  assert.equal(view.webContents.session,f.sessions[0])
  assert.deepEqual(f.sessions[0].cookies.restored.map(cookie=>cookie.name),['fixture-session'])
  assert.equal(tabs.sessions.get('project:default'),f.sessions[0])
  await tabs.buildView({...f.row,id:'another-tab'})
  assert.equal(f.sessions.length,1)
})
