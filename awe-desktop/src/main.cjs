const { app, BrowserWindow, session, ipcMain, dialog, Menu } = require('electron')
// Browser traffic stays on its authenticated TCP proxy. AWE negotiates HTTP/3
// with origins itself, so direct browser QUIC cannot bypass interception.
app.commandLine.appendSwitch('disable-quic')
app.commandLine.appendSwitch('host-resolver-rules', 'MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1')
const path = require('node:path')
const fs = require('node:fs')
const { Runtime } = require('./runtime.cjs')
const { ModelDrafts } = require('./model-drafts.cjs')
const { installPreferences } = require('./preferences.cjs')
const { readSettings } = require('./app-settings.cjs')
const { installDecoderWorkspaces } = require('./decoder-workspaces.cjs')
const { installComparerWorkspaces } = require('./comparer-workspaces.cjs')
const { Tabs } = require('./tabs.cjs')
const { BrowserBridge, agentContext } = require('./browser-agent.cjs')
const { installWindowShortcuts } = require('./shortcuts.cjs')
let runtime, tabs, window, decoderWorkspaces, comparerWorkspaces, closing = false
function startup(status) { if (window && !window.isDestroyed()) window.webContents.send('awe:startup', status) }
async function boot() {
  Menu.setApplicationMenu(null)
  const locator = path.join(app.getPath('userData'), 'location.json')
  fs.mkdirSync(path.dirname(locator), { recursive: true })
  let workspace = process.env.AWE_DESKTOP_WORKSPACE
  if (!workspace && fs.existsSync(locator)) workspace = JSON.parse(fs.readFileSync(locator)).workspace
  if (!workspace) {
    await dialog.showMessageBox({ message: 'Choose an AWE workspace', detail: 'Select an existing project workspace or an empty folder. Browser profiles and runtime data stay in its .awe-desktop folder. To reuse an existing database, launch with AWE_DESKTOP_MONGO_URI configured.', buttons: ['Choose folder'] })
    const selected = await dialog.showOpenDialog({ properties: ['openDirectory', 'createDirectory'] })
    if (selected.canceled) return app.quit()
    workspace = selected.filePaths[0]
    fs.writeFileSync(locator, JSON.stringify({ workspace }))
  }
  workspace = path.resolve(workspace)
  if (!app.requestSingleInstanceLock({ workspace })) return app.quit()
  process.env.AWE_DESKTOP_WORKSPACE = workspace
  const data = path.join(workspace, '.awe-desktop')
  fs.mkdirSync(data, { recursive: true, mode: 0o700 })
  fs.mkdirSync(path.join(data, 'application-session'), { recursive: true })
  runtime = new Runtime(app.isPackaged ? process.resourcesPath : path.resolve(__dirname, '../..'), data, app.isPackaged)
  window = new BrowserWindow({ width: 1400, height: 900, title: 'AWE', backgroundColor: '#0d111b', icon: path.join(__dirname, 'startup/awe.png'), webPreferences: { additionalArguments: ['--awe-app-settings', '--awe-persisted-preferences', '--awe-decoder-workspaces', '--awe-comparer-workspaces', '--awe-model-drafts'], session: session.fromPath(path.join(data, 'application-session')), preload: path.join(__dirname, 'preload.cjs'), sandbox: true, contextIsolation: true, nodeIntegration: false } })
  let appSettings
  const preferences = installPreferences(ipcMain, path.join(data, 'ui-preferences.json'), event => {
    try { return event.sender === window.webContents && event.senderFrame === window.webContents.mainFrame && new URL(event.senderFrame.url).origin === runtime.origin } catch { return false }
  }, {
    onChange: value => { appSettings = value; tabs?.applySettings() },
    clearPermissions: () => tabs?.clearPermissionGrants(),
    chooseDownloadDirectory: async () => {
      const choose = () => dialog.showOpenDialog(window, { title: 'Choose download folder', properties: ['openDirectory', 'createDirectory'] })
      const result = await (tabs ? tabs.withDialog(choose) : choose())
      return result.canceled ? null : result.filePaths[0]
    },
  })
  appSettings = readSettings(preferences.snapshot())
  decoderWorkspaces = installDecoderWorkspaces(ipcMain, path.join(data, 'decoder-workspaces'), event => {
    try { return event.sender === window.webContents && event.senderFrame === window.webContents.mainFrame && new URL(event.senderFrame.url).origin === runtime.origin } catch { return false }
  })
  comparerWorkspaces = installComparerWorkspaces(ipcMain, path.join(data, 'comparer-workspaces'), event => {
    try { return event.sender === window.webContents && event.senderFrame === window.webContents.mainFrame && new URL(event.senderFrame.url).origin === runtime.origin } catch { return false }
  })
  window.setMenu(null)
  window.setMenuBarVisibility(false)
  installWindowShortcuts(window.webContents, window)
  await window.loadFile(path.join(__dirname, 'startup/index.html'))
  await runtime.start(startup)
  // Let the completion ring settle before revealing the application.
  await new Promise(resolve => setTimeout(resolve, 450))
  const appSession = window.webContents.session
  appSession.on('will-download', (_event, item) => {
    const backups = path.join(data, 'backups')
    fs.mkdirSync(backups, { recursive: true })
    item.setSaveDialogOptions({ title: 'Save AWE export', defaultPath: path.join(backups, path.basename(item.getFilename())) })
  })
  appSession.webRequest.onBeforeSendHeaders({ urls: [`${runtime.origin}/*`, `${runtime.backend}/*`, runtime.origin.replace('http:', 'ws:') + '/*'] }, (details, callback) => callback({ requestHeaders: { ...details.requestHeaders, 'X-AWE-Desktop-Token': runtime.token } }))
  async function api(route, method = 'GET', body) {
    const delegated = agentContext.getStore()
    const cookies = await appSession.cookies.get({ url: runtime.origin })
    const response = await fetch(runtime.backend + '/api/v1' + route, { method,
      headers: { 'X-AWE-Desktop-Token': runtime.token, 'Content-Type': 'application/json', Cookie: delegated ? delegated.cookie : cookies.map(c => `${c.name}=${c.value}`).join('; '), 'X-AWE-CSRF': delegated ? delegated.csrf : cookies.find(c => c.name === 'awe_csrf')?.value || '' },
      ...(body ? { body: JSON.stringify(body) } : {}) })
    if (!response.ok) { const detail = await response.json().catch(() => ({})); throw Error(`${method} ${route}: ${JSON.stringify(detail.detail || response.status)}`) }
    return response.status === 204 ? undefined : response.json()
  }
  const modelDrafts = new ModelDrafts(path.join(data, 'model-drafts'))
  tabs = new Tabs(window, runtime, api, () => appSettings)
  const agentResource = runtime.packaged ? path.join(runtime.root, 'runtime') : runtime.root
  runtime.browserAgent = await new BrowserBridge(tabs, runtime, fs.readFileSync(path.join(agentResource, 'awe-backend/awe_backend/browser_agent_dom.js'), 'utf8')).start()
  ipcMain.handle('awe:desktop', async (event, operation, data) => {
    if (event.sender !== window.webContents || event.senderFrame !== window.webContents.mainFrame || new URL(event.senderFrame.url).origin !== runtime.origin) throw Error('Untrusted desktop IPC sender')
    if (!data || typeof data !== 'object') throw Error('Invalid desktop request')
    if (operation === 'hide') { tabs.hide(); return }
    await api('/auth/session')
    const { project, id } = data
    if (!/^[a-z0-9]{16}$/.test(project)) throw Error('Invalid project')
    if (operation === 'model-draft') { await api(`/projects/${project}`); return modelDrafts.request(project, id, data.action, data.draft) }
    if (operation === 'open-external') {
      await api(`/projects/${project}`)
      const url = new URL(data.url)
      if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) throw Error('Only HTTP and HTTPS links can be opened externally')
      return require('electron').shell.openExternal(url.href)
    }
    if (operation === 'list') { await api(`/projects/${project}`); await tabs.refreshProjectSettings(project); return tabs.list(project) }
    if (operation === 'refresh-project-settings') return tabs.refreshProjectSettings(project)
    if (operation === 'refresh-routing') return tabs.refreshRouting(project, id)
    if (operation === 'create') return tabs.create(project, data.context || appSettings.browser.defaultSession)
    if (operation === 'navigate') { await tabs.refreshProjectSettings(project); return tabs.navigate(project, id, data.url) }
    if (operation === 'close') return tabs.close(project, id)
    if (operation === 'capture') return tabs.capture(project, id)
    if (operation === 'extensions') return tabs.extensions.request(project,id,data.command,data)
    if (operation === 'show') { if (![data.bounds?.x, data.bounds?.y, data.bounds?.width, data.bounds?.height].every(Number.isFinite)) throw Error('Invalid view bounds'); return tabs.show(project, id, data.bounds) }
    if (operation === 'action') { if (['reload', 'back', 'forward'].includes(data.action)) await tabs.refreshProjectSettings(project); return tabs.action(project, id, data.action, data.value) }
    if (operation === 'reset') { const answer = await tabs.withDialog(() => dialog.showMessageBox(window, { message: 'Clear this browser session and close its tabs?', buttons: ['Cancel', 'Clear'], defaultId: 0, cancelId: 0 })); if (answer.response === 1) return tabs.reset(project, data.context || 'default'); return }
    throw Error('Unknown desktop operation')
  })
  window.webContents.setWindowOpenHandler(() => ({ action: 'deny' }))
  window.webContents.on('will-navigate', (event, url) => { if (new URL(url).origin !== runtime.origin) event.preventDefault(); else tabs.hide() })
  window.webContents.on('did-navigate-in-page', (_event, url) => { if (!new URL(url).pathname.match(/\/projects\/[^/]+\/browser/)) tabs.hide() })
  runtime.onFailure = async message => { tabs.hide(); await dialog.showMessageBox(window, { type: 'error', message: 'AWE service stopped', detail: message, buttons: ['Restart AWE'] }); app.relaunch(); app.quit() }
  window.on('close', event => {
    if (closing) return
    event.preventDefault()
    tabs.hide()
    api('/backups/status').then(async status => {
      if (status.busy) {
        await dialog.showMessageBox(window, { message: 'A backup operation is in progress', detail: 'Wait for project import or database restore to finish before closing AWE.', buttons: ['Keep AWE open'] })
        return
      }
      const projects = await api('/projects')
      const results = await Promise.all(projects.flatMap(project => [api(`/projects/${project.id}/transforms/jobs`).catch(() => []), api(`/projects/${project.id}/sessions/interactive`).catch(() => [])]))
      const active = results.flat().some(run => ['running', 'queued', 'stopping', 'active', 'listening', 'starting'].includes(run.status))
      if (active && appSettings.workspace.confirmQuit && (await dialog.showMessageBox(window, { message: 'AWE jobs are active. Quit and interrupt them?', buttons: ['Keep running', 'Quit'], defaultId: 0 })).response === 0) return
      closing = true; await Promise.all([decoderWorkspaces.flush(), comparerWorkspaces.flush()]); await tabs.shutdown(); await runtime.stop(); app.quit()
    }).catch(async () => { closing = true; await Promise.all([decoderWorkspaces.flush(), comparerWorkspaces.flush()]); await tabs.shutdown(); await runtime.stop(); app.quit() })
  })
  await window.loadURL(runtime.origin)
}
app.on('second-instance', () => { window?.show(); window?.focus() })
app.on('window-all-closed', () => app.quit())
app.whenReady().then(boot).catch(async error => { startup({ progress: 0, stage: 0, label: 'Startup needs attention', detail: 'Check the message to retry or close AWE.', error: true }); await dialog.showMessageBox({ type: 'error', message: 'AWE could not start', detail: `${error.message}\n${runtime ? 'Diagnostics: ' + path.join(runtime.data, 'runtime.log') : ''}`, buttons: ['Retry', 'Close'] }).then(result => { if (result.response === 0) app.relaunch() }); await runtime?.stop(); app.exit(1) })
process.on('SIGTERM', async () => { closing = true; await Promise.all([decoderWorkspaces?.flush(), comparerWorkspaces?.flush()]); await tabs?.shutdown(); await runtime?.stop(); app.exit() })
