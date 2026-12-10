const { app, BrowserWindow, session } = require('electron')
const fs = require('node:fs'), path = require('node:path'), http = require('node:http')
const { Tabs } = require('../src/tabs.cjs')
const { BrowserBridge } = require('../src/browser-agent.cjs')
const data = process.env.AWE_BROWSER_AGENT_TEST_ROOT
if (!data) throw Error('Isolated browser agent fixture needs its temporary root')
app.setPath('userData', path.join(data, 'app'))
app.whenReady().then(async () => {
  const target = http.createServer((request, response) => {
    response.setHeader('Content-Type', 'text/html')
    response.setHeader('Set-Cookie', 'agentFixture=shared; Path=/; HttpOnly')
    response.end('<!doctype html><title>AWE browser fixture</title><label>Name<input id="name"></label><button id="save" onclick="document.querySelector(\'h1\').textContent=\'Saved \'+document.querySelector(\'input\').value">Save</button><h1>Ready</h1><a href="/next">Next page</a>')
  })
  await new Promise(resolve => target.listen(0, '127.0.0.1', resolve))
  const window = new BrowserWindow({ width: 1000, height: 800, webPreferences: { sandbox: true, contextIsolation: true, nodeIntegration: false } })
  const runtime = { data, token: 'isolated-browser-agent-test-secret' }
  const tabs = new Tabs(window, runtime, async () => ({ in_scope: true }))
  tabs.buildView = async row => {
    const key = row.project_id + ':' + row.context
    let profile = tabs.sessions.get(key)
    if (!profile) { profile = session.fromPath(path.join(data, 'profiles', row.project_id, row.context)); tabs.sessions.set(key, profile); await profile.setProxy({ mode: 'direct' }) }
    return tabs.attach(row, profile)
  }
  const dom = fs.readFileSync(path.resolve(__dirname, '../../awe-backend/awe_backend/browser_agent_dom.js'), 'utf8')
  const bridge = await new BrowserBridge(tabs, runtime, dom).start()
  global.browserAgentFixture = { tabs, bridge, window, target: `http://127.0.0.1:${target.address().port}` }
  app.on('before-quit', () => { target.close(); void bridge.stop() })
  await window.loadURL('about:blank')
})
app.on('window-all-closed', () => app.quit())
