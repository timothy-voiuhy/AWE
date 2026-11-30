const { WebContentsView, session, dialog, safeStorage, Menu } = require('electron')
const fs = require('node:fs')
const path = require('node:path')
const { randomUUID } = require('node:crypto')
const { webURL, addressURL, ownedTab, verifyProxyCertificate } = require('./security.cjs')
const { installWindowShortcuts } = require('./shortcuts.cjs')
const { openStorageInspector } = require('./storage-inspector.cjs')
const { BrowserExtensions } = require('./extensions.cjs')
const { extensionDownloadInfo } = require('./extension-downloads.cjs')
function abortedNavigation(error) { return error.code === 'ERR_ABORTED' || error.errno === -3 || /\bERR_ABORTED\b/.test(error.message) }
class Tabs {
  constructor(window, runtime, api) {
    Object.assign(this, { window, runtime, api }); this.rows = new Map(); this.views = new Map(); this.sessions = new Map(); this.pendingViews = new Map(); this.cookieWrites = new Map(); this.active = null; this.buildQueue = Promise.resolve(); this.modal = false; this.attachment = null
    this.file = path.join(runtime.data, 'tabs.json')
    this.extensions = new BrowserExtensions(this)
    try { for (const row of JSON.parse(fs.readFileSync(this.file))) this.rows.set(row.id, { ...row, context: row.context || 'default', loading: false, error: '' }) } catch { /* first launch */ }
  }
  save() { fs.writeFileSync(this.file + '.tmp', JSON.stringify([...this.rows.values()]), { mode: 0o600 }); fs.renameSync(this.file + '.tmp', this.file); this.emit() }
  emit() { if (!this.window.isDestroyed()) this.window.webContents.send('awe:browser-state', [...this.rows.values()]) }
  list(project) { return [...this.rows.values()].filter(row => row.project_id === project) }
  async create(project, context = 'default') {
    if (!/^[a-zA-Z0-9_-]{1,80}$/.test(context)) throw Error('Invalid browser session name')
    // Authorize project ownership before writing metadata.
    await this.api(`/projects/${project}`)
    const now = new Date().toISOString()
    const row = { id: randomUUID(), project_id: project, context, url: 'about:blank', title: 'New tab', viewport_width: 1280, viewport_height: 800, created_at: now, updated_at: now }
    this.rows.set(row.id, row); this.save(); return row
  }
  async view(row) {
    if (this.views.has(row.id)) return this.views.get(row.id)
    if (!this.pendingViews.has(row.id)) {
      const build = this.buildQueue.then(() => this.buildView(row)).finally(() => this.pendingViews.delete(row.id))
      this.buildQueue = build.catch(() => {})
      this.pendingViews.set(row.id, build)
    }
    return this.pendingViews.get(row.id)
  }
  async buildView(row) {
    if (this.views.has(row.id)) return this.views.get(row.id)
    const key = `${row.project_id}:${row.context}`
    let ses = this.sessions.get(key)
    if (!ses) {
      const proxy = await this.api(`/desktop/contexts/${row.project_id}/${row.context}`, 'POST')
      const profile = path.join(this.runtime.data, 'browser', row.project_id, row.context)
      fs.mkdirSync(profile, { recursive: true })
      ses = session.fromPath(profile)
      const cookieFile = path.join(profile, 'session-cookies.json')
      if (fs.existsSync(cookieFile)) {
        const saved = JSON.parse(fs.readFileSync(cookieFile))
        const cookies = saved.encrypted ? JSON.parse(safeStorage.decryptString(Buffer.from(saved.data, 'base64'))) : saved.cookies
        for (const cookie of cookies) {
          await ses.cookies.set({ url: `${cookie.secure ? 'https' : 'http'}://${cookie.domain.replace(/^\./, '')}${cookie.path}`, name: cookie.name, value: cookie.value, path: cookie.path, secure: cookie.secure, httpOnly: cookie.httpOnly, sameSite: cookie.sameSite,
            ...(!cookie.hostOnly ? { domain: cookie.domain } : {}) })
        }
      }
      const persist = () => {
        const pending = (this.cookieWrites.get(key) || Promise.resolve()).catch(() => {}).then(async () => {
          const cookies = (await ses.cookies.get({})).filter(cookie => cookie.session)
          const encrypt = safeStorage.isEncryptionAvailable() && (process.platform !== 'linux' || safeStorage.getSelectedStorageBackend() !== 'basic_text')
          const saved = encrypt ? { encrypted: true, data: safeStorage.encryptString(JSON.stringify(cookies)).toString('base64') } : { encrypted: false, cookies }
          fs.writeFileSync(cookieFile + '.tmp', JSON.stringify(saved), { mode: 0o600 })
          fs.renameSync(cookieFile + '.tmp', cookieFile)
          await ses.cookies.flushStore()
        })
        this.cookieWrites.set(key, pending)
      }
      ses.cookies.on('changed', persist)

      await ses.setProxy({ proxyRules: `http://127.0.0.1:${proxy.port}`, proxyBypassRules: '<-loopback>' })
      const ca = fs.readFileSync(proxy.ca, 'utf8')
      ses.setCertificateVerifyProc((request, callback) => callback(request.verificationResult === 'net::OK' ? -3 : (verifyProxyCertificate(request, ca) ? 0 : -2)))
      const grants = new Set()
      ses.setPermissionRequestHandler(async (_contents, permission, callback, details) => {
        const origin = new URL(details.requestingUrl || _contents.getURL()).origin
        const result = await this.withDialog(() => dialog.showMessageBox(this.window, { type: 'question', message: `Allow ${permission} for ${origin}?`, buttons: ['Deny', 'Allow'], defaultId: 0, cancelId: 0 }))
        if (result.response === 1) grants.add(`${permission}:${origin}`)
        callback(result.response === 1); this.emit()
      })
      ses.setPermissionCheckHandler((_contents, permission, origin) => grants.has(`${permission}:${origin}`))
      ses.on('will-download', (_event, item) => this.download(item))
      this.sessions.set(key, ses)
      await this.extensions.initialize(ses,row.project_id,row.context)
    }
    return this.attach(row, ses)
  }
  attach(row, ses, options = {}) {
    if (!this.rows.has(row.id)) throw Error('The browser tab was closed before it finished opening.')
    const view = new WebContentsView({ ...(options.webContents ? { webContents: options.webContents } : {}), webPreferences: { ...options.webPreferences, preload: undefined, session: ses, sandbox: true, contextIsolation: true, nodeIntegration: false, webSecurity: true, safeDialogs: true } })
    const contents = view.webContents
    installWindowShortcuts(contents, this.window)
    contents.setWindowOpenHandler(({url}) => {
      try { if (url && url !== 'about:blank') this.extensions.urlFor(ses,url) } catch { return { action: 'deny' } }
      return { action: 'allow', createWindow: options => {
        const now = new Date().toISOString()
        const child = { ...row, id: randomUUID(), url: url || 'about:blank', title: 'New tab', active: false, created_at: now, updated_at: now }
        this.rows.set(child.id, child)
        const popup = this.attach(child, ses, options)
        this.save()
        return popup.webContents
      } }
    })
    contents.on('before-input-event', (event, input) => {
      if ((input.control || input.meta) && input.key.toLowerCase() === 'l') { event.preventDefault(); this.window.webContents.focus(); this.window.webContents.send('awe:browser-state', { focusAddress: true }) }
      if ((input.control || input.meta) && input.key.toLowerCase() === 'w') { event.preventDefault(); this.close(row.project_id, row.id) }
      if ((input.control || input.meta) && input.key.toLowerCase() === 'f') { event.preventDefault(); this.window.webContents.focus(); this.window.webContents.send('awe:browser-state', { focusFind: true }) }
      if ((input.control || input.meta) && input.key.toLowerCase() === 'r') { event.preventDefault(); contents.reload() }
    })
    contents.on('will-navigate', (event, url) => { try { this.extensions.urlFor(ses,url) } catch { event.preventDefault() } })
    contents.on('context-menu', (_event,params) => { const items = this.extensions.contextMenu(contents,params); if (items.length) Menu.buildFromTemplate(items).popup({window:this.window}) })
    const sync = () => { row.title = contents.getTitle() || 'New tab'; row.url = contents.getURL() || row.url; row.loading = contents.isLoading(); row.can_go_back = contents.navigationHistory.canGoBack(); row.can_go_forward = contents.navigationHistory.canGoForward(); row.updated_at = new Date().toISOString(); this.save() }
    for (const name of ['page-title-updated', 'did-navigate', 'did-navigate-in-page', 'did-start-loading', 'did-stop-loading']) contents.on(name, sync)
    contents.on('did-start-navigation', (_event, _url, inPlace, mainFrame) => { if (mainFrame && !inPlace) { row.error = ''; row.loading = true; this.save() } })
    contents.on('did-finish-load', () => { row.error = ''; sync() })
    contents.on('did-fail-load', (_event, code, description, _url, mainFrame) => { if (mainFrame && code !== -3) this.error(row, Error(description)) })
    contents.on('did-navigate', async (_event, url) => { try { row.in_scope = (await this.api(`/desktop/scope/${row.project_id}`, 'POST', { url })).in_scope; this.save() } catch {} })
    contents.on('render-process-gone', (_event, details) => this.error(row, Error(`Browser process ${details.reason}; reload to recover`)))
    this.views.set(row.id, view)
    this.extensions.attach(contents,this.window)
    return view
  }
  error(row, error) { if (abortedNavigation(error)) return; row.error = error.message; row.loading = false; this.save() }
  download(item) {
    const downloads = path.join(this.runtime.data,'downloads')
    fs.mkdirSync(downloads,{recursive:true,mode:0o700})
    const filename = extensionDownloadInfo(item)?.filename || path.basename(item.getFilename())
    // Configure Electron's own dialog synchronously in will-download. Awaiting
    // a second dialog here lets Chromium start its default save routine first.
    item.setSaveDialogOptions({title:'Save download',defaultPath:path.join(downloads,filename)})
    const send = details => {
      if (!this.window.isDestroyed()) this.window.webContents.send('awe:browser-state',{download:{name:path.basename(item.getSavePath() || filename),...details}})
    }
    item.on('updated', () => send({received:item.getReceivedBytes(),total:item.getTotalBytes()}))
    item.once('done', (_event,state) => send({state}))
    this.emit()
  }
  async capture(project, id) {
    ownedTab(this.rows, project, id)
    const view = this.views.get(id)
    if (!view || view.webContents.isDestroyed()) return ''
    const image = await view.webContents.capturePage()
    return image.isEmpty() ? '' : image.toDataURL()
  }
  hide() { this.active = null; for (const view of this.views.values()) { if (this.window.contentView.children.includes(view)) this.window.contentView.removeChildView(view) } }
  async withDialog(callback) {
    const previous = this.attachment; this.modal = true; this.hide()
    try { return await callback() } finally {
      this.modal = false
      const overlay = await this.window.webContents.executeJavaScript("Boolean(document.querySelector('dialog[open], [role=dialog], .page-options[open]'))").catch(() => true)
      if (!overlay && previous && this.rows.has(previous.id)) await this.show(previous.project, previous.id, previous.bounds)
    }
  }
  async show(project, id, bounds) {
    if (this.modal || !this.rows.has(id)) return
    const row = ownedTab(this.rows, project, id)
    this.active = id
    let view
    try { view = await this.view(row) } catch (error) { if (!this.rows.has(id)) return; throw error }
    if (this.active !== id || !this.rows.has(id)) return
    this.hide(); this.active = id
    const [width, height] = this.window.getContentSize()
    const x = Math.max(0, Math.min(width, Math.round(bounds.x))), y = Math.max(0, Math.min(height, Math.round(bounds.y)))
    view.setBounds({ x, y, width: Math.max(0, Math.min(width - x, Math.round(bounds.width))), height: Math.max(0, Math.min(height - y, Math.round(bounds.height))) })
    this.attachment = {project, id, bounds}
    this.window.contentView.addChildView(view)
    this.extensions.select(view.webContents)
    if (!row.active) { for (const candidate of this.list(project)) candidate.active = candidate.id === id; this.save() }
    if (!view.webContents.getURL() && !view.webContents.isLoading() && row.url !== 'about:blank') view.webContents.loadURL(this.extensions.urlFor(view.webContents.session,row.url)).catch(error => this.error(row, error))
  }
  async navigate(project, id, url, enforceScope = true) {
    const row = ownedTab(this.rows, project, id)
    const view = await this.view(row)
    url = this.extensions.urlFor(view.webContents.session,addressURL(url))
    const scope = /^https?:/.test(url) ? await this.api(`/desktop/scope/${project}`, 'POST', { url }) : {in_scope:true}
    if (enforceScope && !scope.in_scope) throw Error('URL is outside the project scope')
    row.in_scope = scope.in_scope; row.error = ''; row.url = url
    try { await view.webContents.loadURL(url) } catch (error) { if (!abortedNavigation(error)) throw error }
    this.save(); return row
  }
  async action(project, id, action, value) {
    const row = ownedTab(this.rows, project, id), contents = (await this.view(row)).webContents
    if (action === 'back' && contents.navigationHistory.canGoBack()) contents.navigationHistory.goBack()
    else if (action === 'forward' && contents.navigationHistory.canGoForward()) contents.navigationHistory.goForward()
    else if (action === 'reload') contents.reload()
    else if (action === 'stop') contents.stop()
    else if (action === 'devtools') contents.openDevTools({ mode: 'detach' })
    else if (action === 'storage') await openStorageInspector(contents, row.context || 'default')
    else if (action === 'zoom') contents.setZoomLevel(Math.max(-5, Math.min(5, Number(value))))
    else if (action === 'find') { if (value) contents.findInPage(String(value)); else contents.stopFindInPage('clearSelection') }
    return row
  }
  close(project, id) {
    ownedTab(this.rows, project, id)
    const view = this.views.get(id)
    this.rows.delete(id); this.views.delete(id)
    if (view) {
      if (this.window.contentView.children.includes(view)) this.window.contentView.removeChildView(view)
      this.extensions.detach(view.webContents)
      if (!view.webContents.isDestroyed()) view.webContents.close()
    }
    this.save()
  }
  async reset(project, context) {
    if (!/^[a-zA-Z0-9_-]{1,80}$/.test(context)) throw Error('Invalid session')
    for (const row of this.list(project)) if (row.context === context) this.close(project, row.id)
    const key = `${project}:${context}`, ses = this.sessions.get(key)
    if (ses) { await ses.clearStorageData(); await ses.clearCache(); await ses.closeAllConnections(); this.sessions.delete(key) }
    else { const directory = path.join(this.runtime.data, 'browser', project, context); if (fs.existsSync(directory)) { const stored = session.fromPath(directory); await stored.clearStorageData(); await stored.clearCache() } }
    await this.cookieWrites.get(key)
    const snapshot = path.join(this.runtime.data, 'browser', project, context, 'session-cookies.json')
    if (fs.existsSync(snapshot)) fs.unlinkSync(snapshot)
    await this.api(`/desktop/contexts/${project}/${context}`, 'DELETE')
  }
  async shutdown() { await this.buildQueue; await Promise.all([...this.cookieWrites.values()]); for (const ses of this.sessions.values()) await ses.cookies.flushStore(); this.hide(); for (const view of this.views.values()) view.webContents.close(); this.views.clear() }
}
module.exports = { Tabs }
