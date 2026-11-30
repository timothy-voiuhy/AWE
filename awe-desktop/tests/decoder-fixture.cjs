const { app, BrowserWindow, ipcMain, session } = require('electron')
const fs = require('node:fs/promises'), path = require('node:path'), http = require('node:http')
const { installDecoderWorkspaces } = require('../src/decoder-workspaces.cjs')
const { installComparerWorkspaces } = require('../src/comparer-workspaces.cjs')
const data = process.env.AWE_DECODER_TEST_ROOT || process.env.AWE_COMPARER_TEST_ROOT
if (!data) throw Error('An isolated Decoder test directory is required')
app.setPath('userData', path.join(data, 'electron'))
let server, store, comparerStore, closing = false
app.whenReady().then(async () => {
 const root = path.resolve(__dirname, '../../awe-frontend/dist')
 server = http.createServer(async (request, response) => {
  const pathname = new URL(request.url, 'http://localhost').pathname
  if (pathname.startsWith('/api/')) {
   response.setHeader('Content-Type', 'application/json')
   const result = pathname.endsWith('/auth/setup-status') ? { configured: true } : pathname.endsWith('/auth/session') ? { username: 'fixture' } : []
   response.end(JSON.stringify(result)); return
  }
  try {
   const file = pathname.startsWith('/assets/') ? path.resolve(root, '.' + pathname) : path.join(root, 'index.html')
   if (!file.startsWith(root + path.sep)) throw Error('Invalid fixture path')
   response.setHeader('Content-Type', ({ '.js': 'text/javascript', '.css': 'text/css', '.woff2': 'font/woff2', '.png': 'image/png', '.svg': 'image/svg+xml' })[path.extname(file)] || 'text/html')
   response.end(await fs.readFile(file))
  } catch { response.statusCode = 404; response.end('Not found') }
 })
 await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
 const origin = `http://127.0.0.1:${server.address().port}`
 const window = new BrowserWindow({ width: 1450, height: 950, webPreferences: { additionalArguments: ['--awe-decoder-workspaces', '--awe-comparer-workspaces'], session: session.fromPath(path.join(data, 'application-session')), preload: path.join(__dirname, '../src/preload.cjs'), sandbox: true, contextIsolation: true, nodeIntegration: false } })
 store = installDecoderWorkspaces(ipcMain, path.join(data, 'decoder-workspaces'), event => event.sender === window.webContents && event.senderFrame === window.webContents.mainFrame && new URL(event.senderFrame.url).origin === origin)
 comparerStore = installComparerWorkspaces(ipcMain, path.join(data, 'comparer-workspaces'), event => event.sender === window.webContents && event.senderFrame === window.webContents.mainFrame && new URL(event.senderFrame.url).origin === origin)
 await window.loadURL(origin + (process.env.AWE_COMPARER_TEST_ROOT ? '/comparer' : '/projects/one/decoder'))
}).catch(error => { console.error(error); app.exit(1) })
app.on('before-quit', event => { if (closing) return; event.preventDefault(); closing = true; Promise.all([store?.flush(), comparerStore?.flush()]).finally(() => { server?.close(); app.exit(0) }) })
