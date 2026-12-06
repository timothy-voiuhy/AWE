const { app, BrowserWindow, ipcMain, session } = require('electron')
const fs = require('node:fs'), path = require('node:path'), http = require('node:http')
const { installPreferences } = require('../src/preferences.cjs')
const { readSettings } = require('../src/app-settings.cjs')
const { Tabs } = require('../src/tabs.cjs')
const data = process.env.AWE_SETTINGS_TEST_ROOT
if (!data) throw Error('An isolated settings test directory is required')
app.setPath('userData', path.join(data, 'electron'))
let server, tabs, closing = false, probeUserAgent = ''
app.whenReady().then(async () => {
 const root = path.resolve(__dirname, '../../awe-frontend/dist')
 server = http.createServer(async (request, response) => {
  const pathname = new URL(request.url, 'http://localhost').pathname
  if (pathname === '/probe') { probeUserAgent = request.headers['user-agent']; response.setHeader('Content-Type', 'text/html'); response.end('<title>JavaScript did not run</title><script>document.title="JavaScript ran"</script><p>Fixture website</p>'); return }
  const project = pathname.match(/^\/api\/v1\/projects\/([a-f0-9]{16})\/settings$/)
  if (project) {
   const file = path.join(data, 'project-settings.json'), saved = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : {}
   if (request.method === 'PUT') { let body = ''; for await (const chunk of request) body += chunk; saved[project[1]] = { ...saved[project[1]], ...JSON.parse(body) }; fs.writeFileSync(file, JSON.stringify(saved)) }
   response.setHeader('Content-Type', 'application/json'); response.end(JSON.stringify({ default_threads: 10, default_rate_limit: 150, default_concurrency: 25, proxy_port: 8080, upstream_proxy: '', browser_user_agent: null, ...saved[project[1]] })); return
  }
  if (pathname.startsWith('/api/')) { response.setHeader('Content-Type', 'application/json'); response.end(JSON.stringify(pathname.endsWith('/auth/setup-status') ? { configured: true } : pathname.endsWith('/auth/session') ? { username: 'fixture' } : [])); return }
  try {
   const file = pathname.startsWith('/assets/') ? path.resolve(root, '.' + pathname) : path.join(root, 'index.html')
   if (!file.startsWith(root + path.sep)) throw Error('Invalid fixture path')
   response.setHeader('Content-Type', ({ '.js': 'text/javascript', '.css': 'text/css', '.woff2': 'font/woff2', '.png': 'image/png', '.svg': 'image/svg+xml' })[path.extname(file)] || 'text/html')
   response.end(fs.readFileSync(file))
  } catch { response.statusCode = 404; response.end('Not found') }
 })
 await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
 const origin = `http://127.0.0.1:${server.address().port}`
 const window = new BrowserWindow({ width: 1450, height: 950, webPreferences: { additionalArguments: ['--awe-app-settings', '--awe-persisted-preferences'], session: session.fromPath(path.join(data, 'application-session')), preload: path.join(__dirname, '../src/preload.cjs'), sandbox: true, contextIsolation: true, nodeIntegration: false } })
 let preferences
 const store = installPreferences(ipcMain, path.join(data, 'preferences.json'), event => event.sender === window.webContents && event.senderFrame === window.webContents.mainFrame && new URL(event.senderFrame.url).origin === origin, { onChange: value => { preferences = value; tabs?.applySettings() }, clearPermissions: () => tabs.clearPermissionGrants() })
 preferences = readSettings(store.snapshot())
 const ca = path.join(data, 'fixture-ca.txt'); fs.writeFileSync(ca, 'Unused by the HTTP-only fixture')
 tabs = new Tabs(window, { data }, async (route, method = 'GET', body) => {
  if (/^\/projects\/[a-f0-9]{16}\/settings$/.test(route)) {
   const response = await fetch(origin + '/api/v1' + route, { method, headers: { 'Content-Type': 'application/json' }, ...(body ? { body: JSON.stringify(body) } : {}) })
   if (!response.ok) throw Error('Fixture project settings unavailable')
   return response.json()
  }
  return { port: server.address().port, ca, in_scope: true }
 }, () => preferences)
 globalThis.aweSettingsFixture = { tabs, window, store, get probeUserAgent() { return probeUserAgent } }
 console.log('Settings fixture serving:', origin)
 await window.loadURL(origin + '/settings/appearance')
 console.log('Settings fixture loaded')
}).catch(error => { console.error(error); app.exit(1) })
app.on('before-quit', event => { if (closing) return; event.preventDefault(); closing = true; tabs?.shutdown().finally(() => { server?.close(); app.exit(0) }) })
