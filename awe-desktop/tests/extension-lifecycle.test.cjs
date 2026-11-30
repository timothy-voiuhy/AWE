const {test} = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs'), path = require('node:path'), vm = require('node:vm')
const {EventEmitter} = require('node:events')

function fixture(protocol = 'chrome-extension:') {
  const ipc = new EventEmitter(), native = new Set()
  const event = {addListener:callback => native.add(callback),removeListener:callback => native.delete(callback)}
  const context = vm.createContext({location:{protocol},chrome:{runtime:{onInstalled:event,onStartup:{...event}}},queueMicrotask})
  const contextBridge = {executeInMainWorld:({func}) => vm.runInContext(`(${func.toString()})()`,context),exposeInMainWorld:(key,value) => { context[key] = value }}
  context.require = name => { assert.equal(name,'electron');return {contextBridge,ipcRenderer:ipc} }
  vm.runInContext(fs.readFileSync(path.join(__dirname,'../src/extension-lifecycle-preload.cjs'),'utf8'),context)
  return {ipc,native,context}
}

test('extension install events reach listeners and are not duplicated by native delivery', () => {
  const {ipc,native,context} = fixture(), received = []
  context.chrome.runtime.onInstalled.addListener(detail => received.push(detail.reason))
  ipc.emit('awe:extension-lifecycle',{}, {installed:{reason:'install'}})
  for (const callback of native) callback({reason:'install'})
  assert.deepEqual(received,['install'])
  assert.equal(context.__aweExtensionLifecycle,undefined)
})

test('early install events are buffered until the background script registers a listener', async () => {
  const {ipc,context} = fixture(), received = []
  ipc.emit('awe:extension-lifecycle',{}, {installed:{reason:'update',previousVersion:'1.0'}})
  const callback = detail => received.push(detail.previousVersion)
  context.chrome.runtime.onInstalled.addListener(callback)
  await new Promise(resolve => setImmediate(resolve))
  assert.deepEqual(received,['1.0'])
  assert.equal(context.chrome.runtime.onInstalled.hasListener(callback),true)
  context.chrome.runtime.onInstalled.removeListener(callback)
  assert.equal(context.chrome.runtime.onInstalled.hasListeners(),false)
})

test('the lifecycle preload exposes no bridge to ordinary website workers', () => {
  const {ipc,context} = fixture('https:')
  assert.equal(ipc.listenerCount('awe:extension-lifecycle'),0)
  assert.equal(context.__aweExtensionLifecycle,undefined)
})
