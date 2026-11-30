const {test} = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs'), path = require('node:path'), vm = require('node:vm')
function fixture(invoke,protocol = 'chrome-extension:') {
  const original = () => 'stub'
  const context = vm.createContext({location:{protocol},chrome:{downloads:{download:original},runtime:{}},queueMicrotask})
  vm.runInContext('Object.freeze(chrome)',context)
  const contextBridge = {executeInMainWorld:({func}) => vm.runInContext(`(${func.toString()})()`,context),exposeInMainWorld:(key,value) => { context[key] = value }}
  context.require = () => ({contextBridge,ipcRenderer:{invoke}})
  vm.runInContext(fs.readFileSync(path.join(__dirname,'../src/extension-download-preload.cjs'),'utf8'),context)
  return {context,original}
}

test('the download bridge replaces the SDK stub and supports promises and callbacks', async () => {
  const {context} = fixture(async(channel,options) => { assert.equal(channel,'awe:extension-download');assert.equal(options.url,'https://example.test');return 42 })
  const api = context.chrome.downloads
  assert.equal(await api.download({url:'https://example.test'}),42)
  assert.equal(await new Promise(resolve => api.download({url:'https://example.test'},resolve)),42)
  assert.equal(context.__aweExtensionDownload,undefined)
})

test('failed callback downloads expose lastError only while invoking the callback', async () => {
  const {context} = fixture(async() => { throw Error('Permission denied') })
  await new Promise(resolve => context.chrome.downloads.download({},id => { assert.equal(id,undefined);assert.equal(context.chrome.runtime.lastError.message,'Permission denied');resolve() }))
  assert.equal(context.chrome.runtime.lastError,undefined)
})

test('ordinary website workers get no download bridge', () => {
  const {context,original} = fixture(() => assert.fail('Website invoked download bridge'),'https:')
  assert.equal(context.chrome.downloads.download,original)
  assert.equal(context.__aweExtensionDownload,undefined)
})
