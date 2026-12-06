const {test} = require('node:test')
const assert = require('node:assert/strict')
const {BrowserExtensions} = require('../src/extensions.cjs')
const {EventEmitter} = require('node:events')

test('extension polling after a tab closes returns an empty toolbar without creating a view', async () => {
  const extensions = new BrowserExtensions({rows:new Map(),view:() => assert.fail('Closed tabs must not create views')})
  assert.deepEqual(await extensions.request('project','closed','list'),{context:'default',error:'',extensions:[]})
  await assert.rejects(extensions.request('project','closed','install-store'),/Browser tab not found/)
})

test('extension polling tolerates a tab closing during asynchronous view creation', async () => {
  for (const reject of [false,true]) {
    const rows = new Map([['tab',{id:'tab',project_id:'project'}]])
    let complete
    const pending = new Promise(resolve => { complete = resolve })
    const extensions = new BrowserExtensions({rows,view:async () => {
      await pending
      if (reject) throw Error('The browser tab was closed before it finished opening.')
      return {webContents:{session:{}}}
    }})
    const request = extensions.request('project','tab','list')
    rows.delete('tab'); complete()
    assert.deepEqual(await request,{context:'default',error:'',extensions:[]})
  }
})

test('extension polling preserves project ownership checks and real view failures', async () => {
  const rows = new Map([['tab',{id:'tab',project_id:'project'}]])
  const extensions = new BrowserExtensions({rows,view:async () => { throw Error('Proxy unavailable') }})
  await assert.rejects(extensions.request('other-project','tab','list'),/Browser tab not found/)
  await assert.rejects(extensions.request('project','tab','list'),/Proxy unavailable/)
})

function popupFixture() {
  const parent = new EventEmitter(), window = new EventEmitter(), page = new EventEmitter()
  const state = {focused:false,devtools:false,destroyed:false,closes:0}
  const popupContents = new EventEmitter()
  Object.defineProperty(window,'webContents',{get() { if (state.destroyed) throw Error('Object has been destroyed'); return popupContents }})
  window.isDestroyed = () => state.destroyed
  window.isFocused = () => state.focused
  window.webContents.isDevToolsOpened = () => state.devtools
  const popup = {browserWindow:window,hidden:false,isDestroyed:() => state.destroyed,
    maybeClose:() => assert.fail('The SDK focus-gap handler must be replaced'),
    destroy() { state.destroyed = true; state.closes++; window.emit('closed') }}
  window.on('blur',popup.maybeClose)
  window.webContents.on('devtools-closed',popup.maybeClose)
  const tabs = {window:parent,views:new Map([['tab',{webContents:page}]]),modal:false}
  const extensions = new BrowserExtensions(tabs)
  extensions.watchPopup(popup)
  return {parent,window,page,state,popup,tabs,extensions}
}
const focusSettled = () => new Promise(resolve => setImmediate(resolve))

test('extension popups close when blur precedes the next window gaining focus', async () => {
  const f = popupFixture()
  f.window.emit('blur')
  await focusSettled()
  assert.equal(f.state.closes,1)
  assert.equal(f.parent.listenerCount('focus'),0)
  assert.equal(f.page.listenerCount('before-mouse-event'),0)
  assert.equal(f.window.listenerCount('blur'),0)
})

test('returning focus to the popup cancels a pending dismissal', async () => {
  const f = popupFixture()
  f.window.emit('blur')
  f.state.focused = true
  await focusSettled()
  assert.equal(f.state.closes,0)
  f.popup.destroy()
})

test('clicking the native page dismisses a popup while moving the pointer and clicking inside do not', async () => {
  const f = popupFixture()
  f.page.emit('before-mouse-event',{}, {type:'mouseMove'})
  f.window.webContents.emit('before-mouse-event',{}, {type:'mouseDown'})
  assert.equal(f.state.closes,0)
  f.page.emit('before-mouse-event',{}, {type:'mouseDown'})
  await focusSettled()
  assert.equal(f.state.closes,1)
})

test('permission dialogs and popup DevTools prevent dismissal until the popup can close safely', async () => {
  const f = popupFixture()
  f.tabs.modal = true
  f.parent.emit('focus')
  f.page.emit('before-mouse-event',{}, {type:'mouseDown'})
  await focusSettled()
  assert.equal(f.state.closes,0)
  f.tabs.modal = false
  f.extensions.popupDialogs.add(f.popup)
  f.parent.emit('focus')
  await focusSettled()
  assert.equal(f.state.closes,0)
  f.extensions.popupDialogs.delete(f.popup)
  f.state.devtools = true
  f.window.emit('blur')
  await focusSettled()
  assert.equal(f.state.closes,0)
  f.state.devtools = false
  f.window.webContents.emit('devtools-closed')
  await focusSettled()
  assert.equal(f.state.closes,1)
})

test('Escape dismisses a popup and a queued blur after destruction is harmless', async () => {
  const f = popupFixture()
  let prevented = false
  f.window.emit('blur')
  f.window.webContents.emit('before-input-event',{preventDefault() { prevented = true }},{type:'keyDown',key:'Escape'})
  await focusSettled()
  assert.equal(prevented,true)
  assert.equal(f.state.closes,1)
})
