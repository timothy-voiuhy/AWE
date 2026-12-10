const {test} = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs'), os = require('node:os'), path = require('node:path')
const {ExtensionLibrary} = require('../src/extension-library.cjs')
const {BrowserExtensions} = require('../src/extensions.cjs')

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(),'awe-extension-library-'))
  t.after(() => fs.rmSync(root,{recursive:true,force:true}))
  return root
}
function legacy(root,project,context,id,enabled=true) {
  const folder = path.join(root,'browser',project,context,'extensions')
  const directory = path.join(folder,'packages',id)
  fs.mkdirSync(directory,{recursive:true})
  fs.writeFileSync(path.join(directory,'manifest.json'),JSON.stringify({manifest_version:3,name:'Fixture',version:'1.0.0'}))
  fs.writeFileSync(path.join(folder,'catalog.json'),JSON.stringify([{id,name:'Fixture',version:'1.0.0',enabled,pinned:false,source:'unpacked',path:path.join('packages',id)}]))
  return directory
}

test('the shared library discovers legacy installs before their project is opened and preserves package identity',t => {
  const root=fixture(t)
  const one=legacy(root,'aaaaaaaaaaaaaaaa','default','a'.repeat(32))
  const two=legacy(root,'bbbbbbbbbbbbbbbb','named','b'.repeat(32),false)
  const library=new ExtensionLibrary(root)
  assert.equal(library.error,undefined)
  assert.equal(library.entries.length,2)
  assert.equal(library.directory(library.entries.find(entry=>entry.id==='a'.repeat(32))),one)
  assert.equal(library.directory(library.entries.find(entry=>entry.id==='b'.repeat(32))),two)
  assert.equal(library.entries[1].enabled,false)
  assert.equal(library.entries[0].pinned,false)
  assert.ok(fs.existsSync(path.join(one,'manifest.json')))
  assert.deepEqual(new ExtensionLibrary(root).entries,library.entries)
})

test('removed extensions are not resurrected from legacy catalogs on restart',t => {
  const root=fixture(t)
  legacy(root,'aaaaaaaaaaaaaaaa','default','a'.repeat(32))
  const library=new ExtensionLibrary(root)
  library.entries=[];library.save()
  assert.deepEqual(new ExtensionLibrary(root).entries,[])
})

test('catalog errors preserve the original data and prevent replacement with an empty library',t => {
  const root=fixture(t)
  const file=path.join(root,'browser','aaaaaaaaaaaaaaaa','default','extensions','catalog.json')
  fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(file,'broken catalog')
  const library=new ExtensionLibrary(root)
  assert.match(library.error,/could not be read/)
  assert.throws(()=>library.save(),/could not be read/)
  assert.equal(fs.readFileSync(file,'utf8'),'broken catalog')
  assert.equal(fs.existsSync(library.file),false)
})

test('managed extension directories reject path traversal and retain archive package roots',t => {
  const root=fixture(t),library=new ExtensionLibrary(root)
  const entry={path:path.join('packages','package','nested')}
  assert.equal(library.removalRoot(entry),path.join(library.root,'packages','package'))
  for(const value of ['../../outside','../application','store','../browser/aaaaaaaaaaaaaaaa/default/Cookies'])assert.throws(()=>library.directory({path:value}),/Invalid managed/)
  const legacyPath=legacy(root,'aaaaaaaaaaaaaaaa','default','a'.repeat(32))
  assert.equal(library.directory({path:path.relative(library.root,legacyPath)}),legacyPath)
})

test('new browser profiles receive onInstalled while restored profiles keep extension data and receive startup',async t => {
  const root=fixture(t),manager=new BrowserExtensions({})
  const extension={id:'a'.repeat(32),version:'1.0.0'}
  const events=[]
  manager.background=async(_state,_extension,lifecycle)=>events.push(lifecycle)
  const state={history:{},historyFile:path.join(root,'profile','extensions','library-state.json'),errors:new Map()}
  await manager.loaded(state,extension,{startup:true})
  assert.deepEqual(events.pop(),{installed:{reason:'install'}})
  await manager.loaded(state,extension,{startup:true})
  assert.deepEqual(events.pop(),{startup:true})
  await manager.loaded(state,{...extension,version:'2.0.0'},{startup:true})
  assert.deepEqual(events.pop(),{installed:{reason:'update',previousVersion:'1.0.0'}})
  assert.equal(JSON.parse(fs.readFileSync(state.historyFile,'utf8'))[extension.id],'2.0.0')
})

test('install, disable, enable and remove propagate to all initialized profiles without combining their runtimes',async t => {
  const root=fixture(t),manager=new BrowserExtensions({window:{isDestroyed:()=>true}})
  manager.library=new ExtensionLibrary(root)
  const id='a'.repeat(32),entry={id,name:'Fixture',version:'1.0.0',enabled:true,source:'unpacked',path:path.join('packages','fixture')}
  manager.library.entries.push(entry)
  const states=Array.from({length:3},(_,index)=>{
    const installed=new Map()
    const state={context:String(index),errors:new Map(),ses:{extensions:{getExtension:key=>installed.get(key),removeExtension:key=>installed.delete(key)}},installed}
    manager.states.set(state.ses,state)
    return state
  })
  manager.load=async(state,directory)=>{state.installed.set(id,{id,path:directory,version:entry.version})}
  await manager.synchronize(id)
  assert.ok(states.every(state=>state.installed.has(id)))
  entry.enabled=false;await manager.synchronize(id)
  assert.ok(states.every(state=>state.installed.size===0))
  entry.enabled=true;await manager.synchronize(id)
  assert.ok(states.every(state=>state.installed.has(id)))
  manager.library.entries=[];await manager.synchronize(id)
  assert.ok(states.every(state=>state.installed.size===0))
})

test('concurrent initialization waits for a complete profile and initializes a native session once',async()=>{
  const manager=new BrowserExtensions({}),ses={}
  let release,started=0
  const pending=new Promise(resolve=>{release=resolve})
  manager.initializeSession=async()=>{started++;await pending;return {ready:true}}
  const one=manager.initialize(ses,'aaaaaaaaaaaaaaaa','default')
  const two=manager.initialize(ses,'aaaaaaaaaaaaaaaa','default')
  assert.equal(one,two)
  await new Promise(resolve=>setImmediate(resolve))
  assert.equal(started,1)
  release()
  assert.deepEqual(await one,{ready:true})
  assert.deepEqual(await two,{ready:true})
})

test('a profile load failure is reported locally while other projects still load the shared extension',async t=>{
  const root=fixture(t),manager=new BrowserExtensions({window:{isDestroyed:()=>true}})
  manager.library=new ExtensionLibrary(root)
  const id='a'.repeat(32),entry={id,enabled:true,source:'unpacked',path:path.join('packages','fixture')}
  manager.library.entries.push(entry)
  const states=Array.from({length:2},()=>({errors:new Map(),loaded:new Map()}))
  for(const state of states){state.ses={extensions:{getExtension:key=>state.loaded.get(key)}};manager.states.set(state.ses,state)}
  manager.load=async(state,directory)=>{if(state===states[0])throw Error('Profile background failed');state.loaded.set(id,{id,path:directory})}
  await manager.synchronize(id)
  assert.match(states[0].errors.get(id),/background failed/)
  assert.equal(states[1].errors.size,0)
  assert.ok(states[1].loaded.has(id))
  assert.equal(entry.enabled,true)
})
