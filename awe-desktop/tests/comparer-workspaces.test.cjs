const { test } = require('node:test'), assert = require('node:assert/strict')
const fs = require('node:fs/promises'), path = require('node:path'), os = require('node:os'), vm = require('node:vm')
const { ComparerWorkspaces, installComparerWorkspaces } = require('../src/comparer-workspaces.cjs')
const fixture = value => ({ version:1, activeId:'one', comparisons:[{ id:'one', name:'Comparison', left:{value,format:'text',name:'original.txt'},right:{value:'modified',format:'text',name:'modified.txt'},options:{mode:'auto'},view:'split',wrap:true,changesOnly:true }] })
async function directory(t) { const dir=await fs.mkdtemp(path.join(os.tmpdir(),'awe-comparer-'));t.after(()=>fs.rm(dir,{recursive:true,force:true}));return dir }
test('Comparer inputs survive new instances, stay isolated from Decoder and flush the last save',async t=>{
 const dir=await directory(t),store=new ComparerWorkspaces(dir)
 await Promise.all([store.set('awe-comparer:v1:global',fixture('first')),store.set('awe-comparer:v1:global',fixture('last\nexact 😀'))]);await store.flush()
 assert.deepEqual(await new ComparerWorkspaces(dir).get('awe-comparer:v1:global'),fixture('last\nexact 😀'))
 assert.throws(()=>store.set('awe-decoder:v1:global',fixture('bad')))
 assert.throws(()=>store.set('awe-comparer:v1:../../outside',fixture('bad')))
 const file=(await fs.readdir(dir))[0];if(process.platform!=='win32')assert.equal((await fs.stat(path.join(dir,file))).mode&0o777,0o600)
})
test('Comparer IPC rejects other frames and malformed workspaces',async t=>{
 const handlers=new Map();installComparerWorkspaces({handle:(name,handler)=>handlers.set(name,handler)},await directory(t),event=>event.trusted)
 const read=handlers.get('awe:comparer:load'),write=handlers.get('awe:comparer:save')
 assert.throws(()=>read({trusted:false},'awe-comparer:v1:global'));assert.throws(()=>write({trusted:false},'awe-comparer:v1:global',fixture('bad')))
 assert.throws(()=>write({trusted:true},'awe-comparer:v1:global',{}))
 await write({trusted:true},'awe-comparer:v1:global',fixture('saved'));assert.deepEqual(await read({trusted:true},'awe-comparer:v1:global'),fixture('saved'))
})
test('Comparer preload methods are available only on supported Desktop hosts',async()=>{
 const source=await fs.readFile(path.join(__dirname,'../src/preload.cjs'),'utf8')
 for(const supported of [false,true]){
  const exposed={},calls=[]
  vm.runInNewContext(source,{require:()=>({contextBridge:{exposeInMainWorld:(key,value)=>{exposed[key]=value}},ipcRenderer:{invoke:async(...args)=>{calls.push(args);return fixture('native')}}}),process:{argv:supported?['--awe-comparer-workspaces']:[]}})
  if(!supported){assert.equal(exposed.aweDesktop.loadComparerWorkspace,undefined);continue}
  await exposed.aweDesktop.loadComparerWorkspace('awe-comparer:v1:global');await exposed.aweDesktop.saveComparerWorkspace('awe-comparer:v1:global',fixture('new'))
  assert.equal(calls[0][0],'awe:comparer:load');assert.equal(calls[1][0],'awe:comparer:save')
 }
})
