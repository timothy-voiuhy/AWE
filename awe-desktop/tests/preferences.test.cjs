const { test } = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const { Preferences, installPreferences } = require('../src/preferences.cjs')
function workspace(t) { const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'awe-preferences-')); t.after(() => fs.rmSync(dir, { recursive: true, force: true })); return path.join(dir, 'ui-preferences.json') }
test('desktop tree preferences survive a fresh instance and remain project-scoped', t => {
  const file = workspace(t), first = new Preferences(file)
  first.set('awe-sitemap:alpha:expanded', ['host', 'path'])
  first.set('awe-sitemap:beta:expanded', [])
  first.set('awe-sitemap:alpha:request', 'capture-one')
  const restored = new Preferences(file).snapshot()
  assert.deepEqual(restored['awe-sitemap:alpha:expanded'], ['host', 'path'])
  assert.deepEqual(restored['awe-sitemap:beta:expanded'], [])
  assert.equal(restored['awe-sitemap:alpha:request'], 'capture-one')
  if (process.platform !== 'win32') assert.equal(fs.statSync(file).mode & 0o777, 0o600)
})
test('invalid preferences and failed replacement cannot corrupt saved choices', t => {
  const file = workspace(t), store = new Preferences(file)
  store.set('awe-sitemap:alpha:expanded', ['saved'])
  assert.throws(() => store.set('../outside', 'wrong'))
  assert.throws(() => store.set('awe-sitemap:alpha:expanded', ['valid', 2]))
  assert.throws(() => store.set('awe-sitemap:alpha:query', 'x'.repeat(2001)))
  const rename = fs.renameSync
  try {
    fs.renameSync = () => { throw Error('Disk unavailable') }
    assert.throws(() => store.set('awe-sitemap:alpha:expanded', ['unsaved']))
  } finally { fs.renameSync = rename }
  assert.deepEqual(new Preferences(file).snapshot()['awe-sitemap:alpha:expanded'], ['saved'])
  assert.deepEqual(store.snapshot()['awe-sitemap:alpha:expanded'], ['saved'])
  assert.deepEqual(fs.readdirSync(path.dirname(file)), ['ui-preferences.json'])
})
test('preference IPC rejects other web contents and frames through its sender guard', t => {
  const handlers = new Map(), file = workspace(t)
  installPreferences({ on: (channel, listener) => handlers.set(channel, listener) }, file, event => event.trusted)
  const update = handlers.get('awe:preferences:set'), read = handlers.get('awe:preferences:get')
  update({ trusted: true }, { key: 'awe-sitemap:alpha:expanded', value: ['saved'] })
  update({ trusted: false }, { key: 'awe-sitemap:alpha:expanded', value: ['changed'] })
  const denied = { trusted: false }; read(denied); assert.deepEqual(denied.returnValue, {})
  const allowed = { trusted: true }; read(allowed)
  assert.deepEqual(allowed.returnValue['awe-sitemap:alpha:expanded'], ['saved'])
})

test('the sandboxed preload loads and caches only sitemap preferences', () => {
  const vm = require('node:vm'), exposed = {}, sent = []
  const source = fs.readFileSync(path.join(__dirname, '../src/preload.cjs'), 'utf8')
  const ipcRenderer = {
    sendSync: channel => { assert.equal(channel, 'awe:preferences:get'); return { 'awe-sitemap:alpha:expanded': ['saved'] } },
    send: (channel, value) => sent.push({ channel, value }),
  }
  vm.runInNewContext(source, { require: () => ({ contextBridge: { exposeInMainWorld: (key, value) => { exposed[key] = value } }, ipcRenderer }), process: { argv: ['--awe-persisted-preferences'] } })
  assert.equal(JSON.stringify(exposed.aweDesktop.getPreference('awe-sitemap:alpha:expanded')), '["saved"]')
  exposed.aweDesktop.setPreference('awe-sitemap:alpha:expanded', ['changed'])
  assert.equal(JSON.stringify(exposed.aweDesktop.getPreference('awe-sitemap:alpha:expanded')), '["changed"]')
  assert.equal(sent[0].channel, 'awe:preferences:set')
  exposed.aweDesktop.setPreference('outside-namespace', 'ignored')
  assert.equal(sent.length, 1)
  assert.equal(exposed.aweDesktop.getPreference('outside-namespace'), undefined)
})
test('the preload never makes synchronous preference calls on older development hosts', () => {
  const vm = require('node:vm')
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../src/preload.cjs'), 'utf8'), {
    require: () => ({ contextBridge: { exposeInMainWorld: () => {} }, ipcRenderer: { sendSync: () => assert.fail('No preference handler exists on an older host') } }),
    process: { argv: [] },
  })
})
test('active Models selection persists across Desktop restarts with validated identifiers', t => {
  const file = workspace(t), store = new Preferences(file)
  store.set('awe-models:abcdefghijklmnop:active', 'a'.repeat(32))
  assert.equal(new Preferences(file).snapshot()['awe-models:abcdefghijklmnop:active'], 'a'.repeat(32))
  assert.throws(() => store.set('awe-models:abcdefghijklmnop:active', '../model'))
  store.set('awe-models:abcdefghijklmnop:active', '')
  assert.equal(new Preferences(file).snapshot()['awe-models:abcdefghijklmnop:active'], '')
})
