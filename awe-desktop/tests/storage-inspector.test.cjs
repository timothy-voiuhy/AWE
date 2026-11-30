const {test} = require('node:test')
const assert = require('node:assert/strict')
const {EventEmitter} = require('node:events')
const {openStorageInspector} = require('../src/storage-inspector.cjs')

test('closing the tab while its inspector opens cancels the request and removes listeners', async () => {
  const contents = new EventEmitter()
  contents.isDevToolsOpened = () => false
  contents.openDevTools = () => queueMicrotask(() => contents.emit('destroyed'))
  await assert.rejects(openStorageInspector(contents), /closed/)
  for (const name of ['devtools-opened','devtools-closed','destroyed']) assert.equal(contents.listenerCount(name), 0)
})

test('an inspector startup failure is reported without leaving pending listeners', async () => {
  const contents = new EventEmitter()
  contents.isDevToolsOpened = () => false
  contents.openDevTools = () => { throw Error('Inspector unavailable') }
  await assert.rejects(openStorageInspector(contents), /Inspector unavailable/)
  for (const name of ['devtools-opened','devtools-closed','destroyed']) assert.equal(contents.listenerCount(name), 0)
})
