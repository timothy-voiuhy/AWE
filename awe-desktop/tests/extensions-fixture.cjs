// Isolated Electron fixture for extensions-smoke.cjs; never launched by AWE.
const {app,BrowserWindow,session,ipcMain,dialog} = require('electron')
const fs=require('node:fs'),path=require('node:path'),http=require('node:http')
const {generateKeyPairSync,sign}=require('node:crypto')
const AdmZip=require('adm-zip')
const {Tabs}=require('../src/tabs.cjs')
const data=process.env.AWE_EXTENSION_TEST_ROOT
const resultsTest=process.env.AWE_RESULTS_BROWSER_TEST==='1'
if (!data) throw Error('This fixture requires AWE_EXTENSION_TEST_ROOT.')
app.commandLine.appendSwitch('host-resolver-rules','MAP awe-extension.test 127.0.0.1')
app.setPath('userData',path.join(data,'application'))
let server,tabs
app.whenReady().then(async()=>{
  const archive=path.join(data,'fixture.zip'),crx=path.join(data,'fixture.crx')
  if(!fs.existsSync(archive)) {
    const zip=new AdmZip();zip.addLocalFolder(path.join(__dirname,'fixtures/extension'));const contents=zip.toBuffer();fs.writeFileSync(archive,contents)
    const {publicKey,privateKey}=generateKeyPairSync('rsa',{modulusLength:2048}),key=publicKey.export({format:'der',type:'spki'}),signature=sign('sha1',contents,privateKey),header=Buffer.alloc(16)
    header.write('Cr24');header.writeUInt32LE(2,4);header.writeUInt32LE(key.length,8);header.writeUInt32LE(signature.length,12);fs.writeFileSync(crx,Buffer.concat([header,key,signature,contents]))
  }
  const frontend=path.resolve(__dirname,'../../awe-frontend/dist'),project='aaaaaaaaaaaaaaaa'
  server=http.createServer((request,response)=>{
    const pathname=new URL(request.url,'http://fixture').pathname
    if(pathname.startsWith('/api/')) {
      response.setHeader('Content-Type','application/json')
      if(resultsTest&&pathname==='/api/v1/projects')return response.end(JSON.stringify([{id:project,name:'Results browser fixture'}]))
      if(resultsTest&&pathname===`/api/v1/projects/${project}`)return response.end(JSON.stringify({id:project,name:'Results browser fixture'}))
      if(resultsTest&&pathname.endsWith('/results'))return response.end(JSON.stringify([{id:'result-1',session_id:'fixture',tool_run_id:'fixture',category:'http',result_key:'slow-target',data:{url:`http://127.0.0.1:${server.address().port}/slow-target`},sources:['fixture'],reviewed:false,created_at:new Date().toISOString()}]))
      return response.end(JSON.stringify(pathname.endsWith('setup-status')?{configured:true}:pathname.endsWith('auth/session')?{username:'fixture',csrf_token:'fixture'}:[]))
    }
    if(resultsTest&&pathname==='/slow-target'){response.setHeader('Content-Type','text/html');return response.end('<!doctype html><title>Slow browser target</title><h1>Browser is visible while loading</h1><img src="/pending-image">')}
    if(resultsTest&&pathname==='/pending-image'){global.extensionFixture.pendingImage=response;return}
    if(pathname==='/target') {response.setHeader('Content-Type','text/html');return response.end('<!doctype html><title>AWE extension target</title><meta name="generator" content="WordPress 6.6"><h1>Extension target</h1>')}
    const file=pathname.startsWith('/assets/')?path.join(frontend,pathname):path.join(frontend,'index.html')
    if(!file.startsWith(frontend+path.sep)||!fs.existsSync(file)){response.statusCode=404;return response.end()}
    response.setHeader('Content-Type',file.endsWith('.js')?'text/javascript':file.endsWith('.css')?'text/css':file.endsWith('.woff2')?'font/woff2':'text/html')
    fs.createReadStream(file).pipe(response)
  })
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve))
  const origin=`http://127.0.0.1:${server.address().port}`,target=`http://awe-extension.test:${server.address().port}/target`
  const window=new BrowserWindow({width:1400,height:900,webPreferences:{session:session.fromPath(path.join(data,'application')),preload:path.resolve(__dirname,'../src/preload.cjs'),sandbox:true,contextIsolation:true,nodeIntegration:false}})
  window.setMenu(null)
  tabs=new Tabs(window,{data},async()=>({in_scope:true}))
  tabs.buildView=async row=>{
    const key=`${row.project_id}:${row.context}`
    let ses=tabs.sessions.get(key)
    if(!ses){
      ses=session.fromPath(path.join(data,'browser',row.project_id,row.context));tabs.sessions.set(key,ses);await ses.setProxy({mode:'direct'})
      ses.serviceWorkers.on('console-message',(_event,details)=>{if(details.level>=2)console.error('Extension worker:',details.message)})
      ses.on('will-download',(_event,item)=>{
        tabs.download(item)
        const file=item.getSaveDialogOptions().defaultPath
        item.setSavePath(file);item.once('done',(_event,status)=>{global.extensionFixture.lastDownload={file,status}})
      })
      await tabs.extensions.initialize(ses,row.project_id,row.context)
    }
    return tabs.attach(row,ses)
  }
  tabs.extensions.confirm=async()=>true
  dialog.showOpenDialog=async(_window,options)=>({canceled:false,filePaths:[options.properties.includes('openFile')?global.extensionFixture.archive:global.extensionFixture.unpacked]})
  let row=[...tabs.rows.values()].find(item=>item.context==='default')
  if(!row)row=await tabs.create(project,'default')
  row.url=target
  global.extensionFixture={tabs,window,project,target,origin,archive,crx,unpacked:path.join(__dirname,'fixtures/extension')}
  ipcMain.handle('awe:desktop',(event,operation,values={})=>{
    if(event.sender!==window.webContents)throw Error('Untrusted sender')
    if(operation==='hide')return tabs.hide()
    if(operation==='list')return tabs.list(values.project)
    if(operation==='create')return tabs.create(values.project,values.context)
    if(operation==='close')return tabs.close(values.project,values.id)
    if(operation==='show')return tabs.show(values.project,values.id,values.bounds)
    if(operation==='capture')return tabs.capture(values.project,values.id)
    if(operation==='action')return tabs.action(values.project,values.id,values.action,values.value)
    if(operation==='extensions')return tabs.extensions.request(values.project,values.id,values.command,values)
    if(operation==='navigate')return tabs.navigate(values.project,values.id,values.url).then(row=>{if(resultsTest)global.extensionFixture.navigationCompleted=true;return row})
    throw Error('Unsupported fixture operation')
  })
  await window.loadURL(resultsTest?'about:blank':`${origin}/projects/${project}/browser?session=${row.id}`)
})
app.on('window-all-closed',()=>app.quit())
app.on('before-quit',()=>server?.close())
