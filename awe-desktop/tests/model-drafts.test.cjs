const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const { ModelDrafts } = require('../src/model-drafts.cjs')
const project = 'abcdefghijklmnop', id = 'a'.repeat(32)
const draft = { project, id, baseRevision: 'b'.repeat(64), updatedAt: new Date().toISOString(), values: { title: 'Recovered', scene: { elements: [] } } }
function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'awe-model-drafts-'))
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  return { root, store: new ModelDrafts(path.join(root, 'drafts')) }
}
test('model recovery survives a new store instance, is project isolated, and deletes', t => {
  const { root, store } = fixture(t)
  assert.equal(store.request(project, id, 'get'), undefined)
  store.request(project, id, 'set', draft)
  assert.deepEqual(new ModelDrafts(path.join(root, 'drafts')).request(project, id, 'get'), draft)
  assert.equal(store.request('ponmlkjihgfedcba', id, 'get'), undefined)
  store.request(project, id, 'delete')
  assert.equal(store.request(project, id, 'get'), undefined)
})
test('invalid and oversized drafts cannot replace saved recovery data', t => {
  const { store } = fixture(t)
  store.request(project, id, 'set', draft)
  assert.throws(() => store.request('../escape', id, 'set', draft))
  assert.throws(() => store.request(project, id, 'set', { ...draft, id: 'c'.repeat(32) }))
  assert.throws(() => store.request(project, id, 'set', { ...draft, baseRevision: 'invalid' }))
  assert.throws(() => store.request(project, id, 'set', { ...draft, values: { ...draft.values, title: 'x'.repeat(12 * 1024 * 1024) } }), /12 MiB/)
  assert.deepEqual(store.request(project, id, 'get'), draft)
})
test('recovery rejects symbolic links and a failed atomic replacement preserves old edits', t => {
  const { root, store } = fixture(t)
  store.request(project, id, 'set', draft)
  const rename = fs.renameSync
  try {
    fs.renameSync = () => { throw Error('Injected write failure') }
    assert.throws(() => store.request(project, id, 'set', { ...draft, values: { ...draft.values, title: 'Lost' } }), /Injected/)
  } finally { fs.renameSync = rename }
  assert.deepEqual(store.request(project, id, 'get'), draft)
  assert.equal(fs.readdirSync(store.root).length, 1)
  const file = path.join(store.root, project + '-' + id + '.json')
  fs.unlinkSync(file); fs.symlinkSync(path.join(root, 'outside.json'), file)
  assert.throws(() => store.request(project, id, 'set', draft), /symbolic/)
  assert.throws(() => store.request(project, id, 'get'), /symbolic/)
})
test('Desktop advertises model recovery only when its host supports it', () => {
  const vm = require('node:vm'), source = fs.readFileSync(path.join(__dirname, '../src/preload.cjs'), 'utf8')
  for (const supported of [true, false]) {
    let bridge
    vm.runInNewContext(source, { process: { argv: supported ? ['--awe-model-drafts'] : [] }, require: () => ({ contextBridge: { exposeInMainWorld: (key, value) => { if (key === 'aweDesktop') bridge = value } }, ipcRenderer: {} }) })
    assert.equal(bridge.supportsModelDrafts, supported)
  }
})
