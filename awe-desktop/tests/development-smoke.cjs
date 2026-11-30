// Run explicitly with a desktop display. No installer/runtime provisioning.
const { _electron } = require('@playwright/test')
const fs = require('node:fs'), os = require('node:os'), path = require('node:path'), http = require('node:http')
const { createHash } = require('node:crypto'), { execFileSync } = require('node:child_process')
const assert = require('node:assert/strict')
async function main() {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'awe-desktop-test-'))
  const server = http.createServer((_req, res) => { res.setHeader('Content-Type','text/html'); res.end('<title>AWE native fixture</title><h1>Native Chromium works</h1>') })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  const target = `http://127.0.0.1:${server.address().port}`
  const python = process.env.AWE_DESKTOP_PYTHON || path.resolve(__dirname, '../../awe-backend/.venv/bin/python')
  execFileSync(python, ['-c', `from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from datetime import datetime,timedelta,timezone
from pathlib import Path
import sys,ipaddress
root=Path(sys.argv[1]); key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'127.0.0.1')]);now=datetime.now(timezone.utc)
cert=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(days=1)).add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]),critical=False).sign(key,hashes.SHA256())
(root/'key.pem').write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
(root/'cert.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))`, workspace])
  const secureServer = require('node:https').createServer({key:fs.readFileSync(path.join(workspace,'key.pem')),cert:fs.readFileSync(path.join(workspace,'cert.pem'))}, (_req,res)=>res.end('<title>AWE secure fixture</title><h1>HTTPS works</h1>'))
  await new Promise(resolve=>secureServer.listen(0,'127.0.0.1',resolve))
  const secureTarget = `https://127.0.0.1:${secureServer.address().port}`
  function upgrade(request,socket) {
    const accept=createHash('sha1').update(request.headers['sec-websocket-key']+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64')
    socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+accept+'\r\n\r\n')
    socket.on('data',frame=>{if((frame[0]&15)!==1)return;const length=frame[1]&127;if(length>125)return;const mask=frame.subarray(2,6),payload=Buffer.from(frame.subarray(6,6+length));for(let i=0;i<payload.length;i++)payload[i]^=mask[i%4];socket.write(Buffer.concat([Buffer.from([129,payload.length]),payload]))})
  }
  server.on('upgrade',upgrade);secureServer.on('upgrade',upgrade)
  let application
  const env = { ...process.env, AWE_DESKTOP_WORKSPACE: workspace }
  delete env.ELECTRON_RUN_AS_NODE
  const launch = async () => {
    const application = await _electron.launch({ args: [path.resolve(__dirname, '..')], ...(process.env.AWE_ELECTRON_EXECUTABLE ? { executablePath: process.env.AWE_ELECTRON_EXECUTABLE } : {}), env, timeout: 120000 })
    application.process().stderr.on('data', data => { const text=data.toString(); if (/error|Target console/i.test(text)) console.error(text) })
    const page = await application.firstWindow(); page.on('console', message => { if (message.type() === 'error') console.error('renderer:',message.text()) })
    await page.waitForURL(/http:\/\/127\.0\.0\.1/, { timeout: 120000 })
    return [application, page]
  }
  try {
    let page; [application, page] = await launch()
    const api = async (route, body, method = body ? 'POST' : 'GET') => page.evaluate(async ({route,body,method}) => {
      const csrf = document.cookie.split('; ').find(c => c.startsWith('awe_csrf='))?.split('=')[1]
      const response = await fetch('/api/v1'+route, {method, headers:{'Content-Type':'application/json',...(csrf ? {'X-AWE-CSRF':decodeURIComponent(csrf)}:{})},...(body ? {body:JSON.stringify(body)}:{})})
      if (!response.ok) throw Error(await response.text()); return response.status===204 ? null : response.json()
    },{route,body,method})
    assert.equal((await fetch(new URL('/api/v1/health',page.url()))).status,401,'Runtime rejects requests without desktop capability')
    await api('/auth/setup', {username:'desktop-test',password:'development-smoke-password'})
    const project = await api('/projects',{name:'Desktop fixture',target})
    const tab = await page.evaluate(project => window.aweDesktop.invoke('create',{project}),project.id)
    await page.evaluate(({project,id,url})=>window.aweDesktop.invoke('navigate',{project,id,url}),{project:project.id,id:tab.id,url:target})
    await page.goto(new URL(`/projects/${project.id}/browser?session=${tab.id}`,page.url()).href)
    await page.waitForSelector('[aria-label="Native browser content"]')
    await application.evaluate(async ({webContents}) => {
      const target = webContents.getAllWebContents().find(contents => contents.getURL().startsWith('http://127.0.0.1:') && !contents.getURL().includes('/projects/') && contents.getTitle()==='AWE native fixture')
      if (!target) throw Error('Native tab was not created')
      if (await target.executeJavaScript('typeof window.aweDesktop') !== 'undefined') throw Error('Target inherited privileged preload')
      if (await target.executeJavaScript('typeof process') !== 'undefined') throw Error('Target inherited Node.js')
      await target.executeJavaScript("document.cookie='awe_fixture=first-user; path=/'; document.documentElement.style.backgroundColor='rgb(36,79,101)'")
    })
    const browserBounds = await page.getByLabel('Native browser content').boundingBox()
    assert.ok(Math.abs(browserBounds.y + browserBounds.height - await page.evaluate(() => innerHeight)) < 2, 'Browser fills the available height')
    assert.ok((await page.getByLabel('Browser controls').boundingBox()).height < 50, 'Browser actions occupy one compact row')
    assert.equal(await page.getByLabel('Current browser session', {exact:true}).count(), 0)
    await page.getByLabel('Browser options').click()
    assert.match(await page.locator('.desktop-browser-current-session').innerText(), /default/)
    const storageWindow = application.waitForEvent('window')
    await page.getByRole('button', {name:'Session storage',exact:true}).click()
    const inspector = await storageWindow
    await inspector.getByRole('tab', {name:'Application',exact:true,selected:true}).waitFor()
    await inspector.getByRole('treeitem', {name:'Local storage',exact:true}).waitFor()
    await inspector.getByRole('treeitem', {name:'Session storage',exact:true}).waitFor()
    await inspector.getByRole('treeitem', {name:'Cookies',exact:true}).waitFor()
    await inspector.close()
    await page.getByLabel('Browser options').click()
    await page.waitForFunction(() => document.querySelector('.desktop-browser-preview')?.naturalWidth > 0)
    const previewPixel = await page.locator('.desktop-browser-preview').evaluate(image => {
      const canvas = document.createElement('canvas'); canvas.width = image.naturalWidth; canvas.height = image.naturalHeight
      const context = canvas.getContext('2d'); context.drawImage(image, 0, 0)
      return [...context.getImageData(1, canvas.height - 2, 1, 1).data]
    })
    assert.deepEqual(previewPixel, [36,79,101,255], 'Options retain the actual browser page instead of a white background')
    await page.getByLabel('Browser session', {exact:true}).focus()
    await page.keyboard.press('Escape')
    await page.locator('.desktop-browser-preview').waitFor({state:'detached'})
    await application.evaluate(async ({webContents},endpoint) => {
      const target=webContents.getAllWebContents().find(c=>c.getTitle()==='AWE native fixture')
      target.on('console-message',details=>console.error('Target console:',details.message))
      const echoed=await target.executeJavaScript(`new Promise((resolve,reject)=>{const ws=new WebSocket(${JSON.stringify(endpoint.replace('http:','ws:'))});ws.onopen=()=>ws.send('hello');ws.onmessage=e=>{resolve(e.data);ws.close()};ws.onerror=()=>reject(Error('WebSocket failed'))})`)
      if(echoed!=='hello')throw Error('WebSocket echo failed')
    },target)
    await page.evaluate(({project,id,url})=>window.aweDesktop.invoke('navigate',{project,id,url}),{project:project.id,id:tab.id,url:secureTarget})
    await application.evaluate(async ({webContents},endpoint) => {
      const target=webContents.getAllWebContents().find(c=>c.getTitle()==='AWE secure fixture')
      if(!target)throw Error('HTTPS proxy certificate was rejected')
      target.on('console-message',details=>console.error('Target console:',details.message))
      const echoed=await target.executeJavaScript(`new Promise((resolve,reject)=>{const ws=new WebSocket(${JSON.stringify(endpoint.replace('https:','wss:'))});ws.onopen=()=>ws.send('hello');ws.onmessage=e=>{resolve(e.data);ws.close()};ws.onerror=()=>reject(Error('Secure WebSocket failed'))})`)
      if(echoed!=='hello')throw Error('Secure WebSocket echo failed')
    },secureTarget)
    await application.evaluate(async ({webContents}) => {
      const parent=webContents.getAllWebContents().find(c=>c.getTitle()==='AWE secure fixture')
      await parent.executeJavaScript("window.open('/popup'); undefined",true)
    })
    await new Promise(resolve=>setTimeout(resolve,600))
    const popupRows=await page.evaluate(project=>window.aweDesktop.invoke('list',{project}),project.id)
    const popup=popupRows.find(row=>row.id!==tab.id && row.url.includes('/popup'))
    assert.ok(popup,'Popup became a managed tab')
    await application.evaluate(async ({webContents})=>{
      const popup=webContents.getAllWebContents().find(c=>c.getURL().includes('/popup'))
      if(!await popup.executeJavaScript('Boolean(window.opener)'))throw Error('Popup lost its opener')
    })
    await page.evaluate(({project,id})=>window.aweDesktop.invoke('close',{project,id}),{project:project.id,id:popup.id})
    const second = await page.evaluate(project => window.aweDesktop.invoke('create',{project,context:'second-user'}),project.id)
    assert.notEqual(second.id,tab.id)
    await page.evaluate(({project,id,url})=>window.aweDesktop.invoke('navigate',{project,id,url}),{project:project.id,id:second.id,url:target})
    await application.evaluate(async ({webContents},url)=>{
      const target=webContents.getAllWebContents().find(c=>c.getURL()===url+'/')
      if((await target.executeJavaScript('document.cookie')).includes('awe_fixture'))throw Error('Cookies leaked across named sessions')
    },target)
    await page.screenshot({path:'/tmp/awe-desktop-development.png'})
    await new Promise(resolve=>setTimeout(resolve,1500))
    const rows=await api(`/projects/${project.id}/traffic`)
    assert.ok(rows.length>0,'Fixture traffic captured')
    await application.close(); application = null
    ;[application,page] = await launch()
    // App cookie and project browser metadata survive restarting the runtime.
    const restored = await page.evaluate(project=>window.aweDesktop.invoke('list',{project}),project.id)
    assert.equal(restored.length,2); assert.equal(restored.find(row=>row.id===tab.id).url,secureTarget+'/')
    await page.evaluate(({project,id,url})=>window.aweDesktop.invoke('navigate',{project,id,url}),{project:project.id,id:tab.id,url:secureTarget})
    await application.evaluate(async ({webContents})=>{
      const target=webContents.getAllWebContents().find(c=>c.getTitle()==='AWE secure fixture')
      if(!(await target.executeJavaScript('document.cookie')).includes('awe_fixture=first-user'))throw Error('Project cookies did not survive restart')
    })
    await api(`/projects/${project.id}/intercept`,{enabled:true,patterns:['127\\.0\\.0\\.1']},'PUT')
    const interceptedNavigation=page.evaluate(({project,id,url})=>window.aweDesktop.invoke('navigate',{project,id,url}),{project:project.id,id:tab.id,url:target+'/intercept-check'})
    let pending=[]
    for(let tries=0;tries<40;tries++) { pending=await api(`/projects/${project.id}/intercept/pending`);if(pending.some(row=>row.url.includes('intercept-check')))break;await new Promise(resolve=>setTimeout(resolve,100)) }
    const intercepted=pending.find(row=>row.url.includes('intercept-check'))
    assert.ok(intercepted,'Native request reached interception queue')
    await api(`/projects/${project.id}/intercept/${intercepted.id}/resolve`,{decision:'forward'})
    await interceptedNavigation
    await api(`/projects/${project.id}/intercept`,{enabled:false,patterns:[]},'PUT')
    assert.equal((await api(`/projects/${project.id}/repeater/send`,{method:'GET',url:target+'/repeater-check'})).status_code,200)
    await assert.rejects(page.evaluate(({project,id})=>window.aweDesktop.invoke('navigate',{project,id,url:'https://out-of-scope.invalid/'}),{project:project.id,id:tab.id}))
    console.log('PASS: development startup, auth, native tab, isolated preload, HTTP/HTTPS and WS/WSS proxy capture, named sessions, restart persistence, interception, Repeater, and scope validation')
  } finally {
    if (application) await application.close().catch(()=>{})
    server.closeAllConnections();secureServer.closeAllConnections();
    server.close(); secureServer.close()
    const name='awe-desktop-'+createHash('sha256').update(path.join(workspace,'.awe-desktop')).digest('hex').slice(0,12)
    try { execFileSync('docker',['rm','-f',name],{stdio:'ignore'}); execFileSync('docker',['volume','rm',name],{stdio:'ignore'}) } catch { /* startup may not have created it */ }
    // Preserve failed test diagnostics for inspection; successful runs can be removed.
    console.log('Development smoke workspace:',workspace)
  }
}
main().catch(error=>{console.error(error);process.exitCode=1})
