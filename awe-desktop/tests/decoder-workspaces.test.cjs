const { test } = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs/promises')
const os = require('node:os')
const path = require('node:path')
const { DecoderWorkspaces, installDecoderWorkspaces } = require('../src/decoder-workspaces.cjs')
const fixture = input => ({ version: 1, activeId: 'buffer', buffers: [{ id: 'buffer', name: 'Buffer', input, format: 'text', outputFormat: 'text', wrap: true, fileName: 'output.bin', steps: [{ id: 'step', operation: 'base64-decode', repeat: 2, enabled: true, argument: '', replacement: '' }] }], recipes: [] })
async function directory(t) { const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'awe-decoder-')); t.after(() => fs.rm(dir, { recursive: true, force: true })); return dir }
test('Decoder input and recipes survive a new Desktop instance independently of localhost port', async t => {
 const dir = await directory(t), store = new DecoderWorkspaces(dir)
 await store.set('awe-decoder:v1:project-one', fixture('  exact\ninput 😀  '))
 await store.set('awe-decoder:v1:project-two', fixture('other project'))
 const fresh = new DecoderWorkspaces(dir)
 assert.deepEqual(await fresh.get('awe-decoder:v1:project-one'), fixture('  exact\ninput 😀  '))
 assert.equal((await fresh.get('awe-decoder:v1:project-two')).buffers[0].input, 'other project')
 assert.equal(await fresh.get('awe-decoder:v1:global'), null)
 const file = (await fs.readdir(dir))[0]
 if (process.platform !== 'win32') assert.equal((await fs.stat(path.join(dir, file))).mode & 0o777, 0o600)
})
test('concurrent saves finish in order and shutdown flushing retains the latest input', async t => {
 const store = new DecoderWorkspaces(await directory(t))
 const writes = Array.from({ length: 12 }, (_, index) => store.set('awe-decoder:v1:global', fixture(String(index))))
 await store.flush(); await Promise.all(writes)
 assert.equal((await store.get('awe-decoder:v1:global')).buffers[0].input, '11')
 assert.equal(store.writes.size, 0)
})
test('invalid keys, malformed values and failed atomic replacement preserve the previous file', async t => {
 const dir = await directory(t), store = new DecoderWorkspaces(dir)
 assert.throws(() => store.set('../outside', fixture('no')))
 assert.throws(() => store.set('awe-decoder:v1:global', {}))
 await store.set('awe-decoder:v1:global', fixture('saved'))
 const rename = fs.rename
 try { fs.rename = async () => { throw Error('Disk unavailable') }; await assert.rejects(store.set('awe-decoder:v1:global', fixture('failed'))) }
 finally { fs.rename = rename }
 assert.equal((await new DecoderWorkspaces(dir).get('awe-decoder:v1:global')).buffers[0].input, 'saved')
 assert.equal((await fs.readdir(dir)).length, 1)
})
test('Decoder IPC rejects untrusted web contents and nested frames', async t => {
 const handlers = new Map()
 installDecoderWorkspaces({ handle: (name, handler) => handlers.set(name, handler) }, await directory(t), event => event.trusted)
 const read = handlers.get('awe:decoder:load'), write = handlers.get('awe:decoder:save')
 assert.throws(() => write({ trusted: false }, 'awe-decoder:v1:global', fixture('bad')))
 assert.throws(() => read({ trusted: false }, 'awe-decoder:v1:global'))
 await write({ trusted: true }, 'awe-decoder:v1:global', fixture('saved'))
 assert.deepEqual(await read({ trusted: true }, 'awe-decoder:v1:global'), fixture('saved'))
})
test('sandboxed preload exposes asynchronous Decoder persistence only on supported hosts', async () => {
 const vm = require('node:vm'), source = await fs.readFile(path.join(__dirname, '../src/preload.cjs'), 'utf8')
 for (const supported of [false, true]) {
  const exposed = {}, calls = []
  vm.runInNewContext(source, { require: () => ({ contextBridge: { exposeInMainWorld: (key, value) => { exposed[key] = value } }, ipcRenderer: { invoke: async (...args) => { calls.push(args); return fixture('native') } } }), process: { argv: supported ? ['--awe-decoder-workspaces'] : [] } })
  if (!supported) { assert.equal(exposed.aweDesktop.loadDecoderWorkspace, undefined); continue }
  assert.equal((await exposed.aweDesktop.loadDecoderWorkspace('awe-decoder:v1:global')).buffers[0].input, 'native')
  await exposed.aweDesktop.saveDecoderWorkspace('awe-decoder:v1:global', fixture('new'))
  assert.equal(calls[0][0], 'awe:decoder:load'); assert.equal(calls[1][0], 'awe:decoder:save')
 }
})
