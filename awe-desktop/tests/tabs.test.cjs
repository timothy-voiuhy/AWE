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

test('changing one tab routing closes and rebuilds only that tab', async t => {
  const tabs=fixture(t,[{id:'one',project_id:'project',context:'default',url:'https://example.test'},{id:'two',project_id:'project',context:'default',url:'https://other.test'}])
  const closed=[], rebuilt=[]
  tabs.extensions.detach=()=>{}
  for(const id of ['one','two']) tabs.views.set(id,{webContents:{getURL:()=>`https://${id}.test`,isDestroyed:()=>false,close:()=>closed.push(id)}})
  tabs.view=async row=>{row.routing_mode='tor';rebuilt.push(row.id);return {webContents:{}}}
  await tabs.refreshRouting('project','one')
  assert.deepEqual(closed,['one'])
  assert.deepEqual(rebuilt,['one'])
  assert.equal(tabs.rows.get('one').routing_mode,'tor')
  assert.ok(tabs.views.has('two'))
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

test('out-of-scope sites load on every visit while retaining their scope classification', async t => {
  const tabs = fixture(t), navigations = [], scopeChecks = []
  tabs.views.set('tab', {webContents:{loadURL:async url => navigations.push(url)}})
  tabs.api = async (route, method, body) => {
    assert.equal(route, '/desktop/scope/project')
    assert.equal(method, 'POST')
    scopeChecks.push(body.url)
    return {in_scope:new URL(body.url).hostname === 'example.test'}
  }
  for (const [address, expected] of [
    ['google.com', false],
    ['https://google.com/search?q=awe', false],
    ['https://example.test/', true],
    ['google.com', false],
  ]) {
    const row = await tabs.navigate('project', 'tab', address)
    assert.equal(row.in_scope, expected)
    assert.equal(row.error, '')
    assert.equal(JSON.parse(fs.readFileSync(tabs.file))[0].in_scope, expected)
  }
  assert.deepEqual(navigations, scopeChecks)
  assert.equal(navigations.length, 4)
  await assert.rejects(tabs.navigate('other-project', 'tab', 'google.com'), /Browser tab not found/)
  for (const address of ['file:///etc/passwd', 'javascript:alert(1)', 'https://user:pass@google.com/']) {
    await assert.rejects(tabs.navigate('project', 'tab', address))
  }
  assert.equal(navigations.length, 4)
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

test('duplicate close requests are harmless while another project cannot close a live tab', t => {
  const tabs = fixture(t)
  let closes = 0, cleanups = 0
  tabs.api = async () => { cleanups++ }
  tabs.views.set('tab',{webContents:{isDestroyed:() => false,close:() => { closes++ }}})
  tabs.extensions.detach = () => tabs.close('project','tab')
  assert.throws(() => tabs.close('other-project','tab'),/Browser tab not found/)
  assert.equal(tabs.rows.has('tab'),true)
  tabs.close('project','tab')
  tabs.close('project','tab')
  assert.equal(closes,1)
  assert.equal(cleanups,1)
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
