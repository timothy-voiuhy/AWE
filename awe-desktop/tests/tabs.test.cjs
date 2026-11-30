const {test} = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs'), os = require('node:os'), path = require('node:path')
const {EventEmitter} = require('node:events')
const {Tabs} = require('../src/tabs.cjs')

function fixture(t, rows = [{id:'tab',project_id:'project',url:'https://example.test',context:'default'}]) {
  const data = fs.mkdtempSync(path.join(os.tmpdir(), 'awe-tabs-'))
  t.after(() => fs.rmSync(data, {recursive:true,force:true}))
  fs.writeFileSync(path.join(data, 'tabs.json'), JSON.stringify(rows))
  const contentView = {
    children: [],
    addChildView(view) { this.children.push(view) },
    removeChildView(view) { this.children = this.children.filter(child => child !== view) },
  }
  const window = {contentView, isDestroyed:() => false, webContents:{send() {}}, getContentSize:() => [1400,900]}
  return new Tabs(window, {data}, async () => ({in_scope:true}))
}

test('restored tabs discard stale errors and loading flags and use the default session when missing', t => {
  const tabs = fixture(t, [
    {id:'tab',project_id:'project',url:'https://example.test',error:'ERR_ABORTED (-3)',loading:true},
    {id:'named',project_id:'project',url:'https://example.test',context:'signed-in'},
  ])
  assert.equal(tabs.rows.get('tab').error, '')
  assert.equal(tabs.rows.get('tab').loading, false)
  assert.equal(tabs.rows.get('tab').context, 'default')
  assert.equal(tabs.rows.get('named').context, 'signed-in')
})

test('cancelled navigations do not replace the state of the current load with an error', t => {
  const tabs = fixture(t), row = tabs.rows.get('tab')
  row.loading = true
  for (const error of [
    Object.assign(new Error('Cancelled'), {code:'ERR_ABORTED'}),
    Object.assign(new Error('Cancelled'), {errno:-3}),
    new Error("ERR_ABORTED (-3) loading 'https://example.test'"),
  ]) tabs.error(row, error)
  assert.equal(row.error, '')
  assert.equal(row.loading, true)
  tabs.error(row, new Error('ERR_NAME_NOT_RESOLVED'))
  assert.equal(row.error, 'ERR_NAME_NOT_RESOLVED')
  assert.equal(row.loading, false)
})

test('repositioning a restored tab does not restart its pending navigation', async t => {
  const tabs = fixture(t), row = tabs.rows.get('tab')
  let loading = false, loads = 0, finish
  const pending = new Promise(resolve => { finish = resolve })
  tabs.views.set(row.id, {
    setBounds() {},
    webContents:{
      getURL:() => '', isLoading:() => loading,
      loadURL() { loads++; loading = true; return pending },
    },
  })
  const bounds = {x:208,y:60,width:1192,height:840}
  await tabs.show('project', row.id, bounds)
  await tabs.show('project', row.id, {...bounds,height:800})
  await tabs.show('project', row.id, bounds)
  assert.equal(loads, 1)
  finish()
})

test('an interrupted explicit navigation succeeds quietly while real failures are reported', async t => {
  const tabs = fixture(t), row = tabs.rows.get('tab')
  let failure = Object.assign(new Error('Cancelled'), {code:'ERR_ABORTED'})
  tabs.views.set(row.id, {webContents:{loadURL:async () => { throw failure }}})
  assert.equal(await tabs.navigate('project', row.id, 'https://example.test/next'), row)
  assert.equal(row.error, '')
  failure = new Error('ERR_CONNECTION_REFUSED')
  await assert.rejects(tabs.navigate('project', row.id, 'https://example.test/next'), /ERR_CONNECTION_REFUSED/)
})

test('bare addresses are normalized before scope checks and native navigation', async t => {
  const tabs = fixture(t), navigations = [], scoped = []
  tabs.views.set('tab',{webContents:{loadURL:async url => navigations.push(url)}})
  tabs.api = async (_route,_method,body) => { scoped.push(body.url); return {in_scope:true} }
  await tabs.navigate('project','tab','example.com/path')
  await tabs.navigate('project','tab','localhost:8000/path')
  assert.deepEqual(navigations,['https://example.com/path','http://localhost:8000/path'])
  assert.deepEqual(scoped,navigations)
  assert.equal(tabs.rows.get('tab').url,'http://localhost:8000/path')
  await assert.rejects(tabs.navigate('project','tab','javascript:alert(1)'))
  assert.equal(navigations.length,2)
})

test('a stale positioning request after closing a tab does not resurrect it or report an error', async t => {
  const tabs = fixture(t)
  tabs.close('project','tab')
  await tabs.show('project','tab',{x:0,y:0,width:100,height:100})
  assert.equal(tabs.views.size,0)
  const row = {id:'other',project_id:'other-project'};tabs.rows.set(row.id,row)
  await assert.rejects(tabs.show('project','other',{x:0,y:0,width:100,height:100}),/Browser tab not found/)
})

test('extension removal callbacks see a closed tab only after it leaves the tab maps', t => {
  const tabs = fixture(t)
  let closed = 0
  const contents = {isDestroyed:() => false,close:() => { closed++ }}
  tabs.views.set('tab',{webContents:contents})
  tabs.extensions.detach = value => { assert.equal(value,contents);assert.equal(tabs.rows.has('tab'),false);assert.equal(tabs.views.has('tab'),false) }
  tabs.close('project','tab')
  assert.equal(closed,1)
})

test('downloads configure the native save prompt before returning and report the selected filename', t => {
  const tabs = fixture(t), item = new EventEmitter(), events = []
  let options
  Object.assign(item, {
    getFilename:() => 'report.csv',
    setSaveDialogOptions:value => { options = value },
    getSavePath:() => '/chosen/renamed.csv',
    getReceivedBytes:() => 128,
    getTotalBytes:() => 256,
  })
  tabs.window.webContents.send = (_channel,value) => events.push(value)
  tabs.download(item)
  assert.equal(options.defaultPath,path.join(tabs.runtime.data,'downloads','report.csv'))
  item.emit('updated')
  item.emit('done',{},'completed')
  assert.deepEqual(events.filter(value => value.download),[
    {download:{name:'renamed.csv',received:128,total:256}},
    {download:{name:'renamed.csv',state:'completed'}},
  ])
})
