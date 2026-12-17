const { WebContentsView, session, dialog, safeStorage, Menu } = require('electron')
const fs = require('node:fs')
const path = require('node:path')
const { randomUUID } = require('node:crypto')
const { webURL, addressURL, ownedTab, verifyProxyCertificate } = require('./security.cjs')
const { installWindowShortcuts } = require('./shortcuts.cjs')
const { openStorageInspector } = require('./storage-inspector.cjs')
const { BrowserExtensions } = require('./extensions.cjs')
const { extensionDownloadInfo } = require('./extension-downloads.cjs')
const { defaults, deniedPermission } = require('./app-settings.cjs')
function abortedNavigation(error) { return error.code === 'ERR_ABORTED' || error.errno === -3 || /\bERR_ABORTED\b/.test(error.message) }
class Tabs {
  constructor(window, runtime, api, settings = defaults) {
    this.settings = settings
    this.permissionGrants = new Map()
    this.downloadPaths = new Set()
    this.projectUserAgents = new Map()
    this.projectSettingsRequests = new Map()
    Object.assign(this, { window, runtime, api }); this.rows = new Map(); this.views = new Map(); this.sessions = new Map(); this.pendingViews = new Map(); this.cookieWrites = new Map(); this.active = null; this.buildQueue = Promise.resolve(); this.modal = false; this.attachment = null
    this.file = path.join(runtime.data, 'tabs.json')
    this.extensions = new BrowserExtensions(this)
    try { if (this.settings().browser.restoreTabs) for (const row of JSON.parse(fs.readFileSync(this.file))) this.rows.set(row.id, { ...row, context: row.context || 'default', zoomOffset: Number.isFinite(row.zoomOffset) ? Math.max(-5, Math.min(5, row.zoomOffset)) : 0, loading: false, error: '' }) } catch { /* first launch */ }
  }
  save() { fs.writeFileSync(this.file + '.tmp', JSON.stringify([...this.rows.values()]), { mode: 0o600 }); fs.renameSync(this.file + '.tmp', this.file); this.emit() }
  emit() { if (!this.window.isDestroyed()) this.window.webContents.send('awe:browser-state', [...this.rows.values()]) }
  list(project) { return [...this.rows.values()].filter(row => row.project_id === project) }
  async create(project, context = this.settings().browser.defaultSession) {
    if (!/^[a-zA-Z0-9_-]{1,80}$/.test(context)) throw Error('Invalid browser session name')
    // Authorize project ownership before writing metadata.
    await this.api(`/projects/${project}`)
    await this.refreshProjectSettings(project)
    const now = new Date().toISOString()
    const row = { id: randomUUID(), project_id: project, context, url: this.settings().browser.startPage, title: 'New tab', viewport_width: 1280, viewport_height: 800, created_at: now, updated_at: now }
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
    if (!this.projectUserAgents.has(row.project_id)) await this.refreshProjectSettings(row.project_id)
    const routing = await this.api(`/projects/${row.project_id}/routing?scope=${encodeURIComponent('browser:' + row.id)}`)
    if (routing?.state && routing.state !== 'ready') throw Error(routing.message || 'Browser traffic routing is unavailable')
    const mode = routing?.mode === 'tor' ? 'tor' : 'direct'
    row.routing_mode = mode
    const key = `${row.project_id}:${row.context}${mode === 'tor' ? ':tor' : ''}`
    const proxy = await this.api(`/desktop/contexts/${row.project_id}/${row.context}?mode=${mode}&tab_id=${encodeURIComponent(row.id)}`, 'POST')
    let ses = this.sessions.get(key)
    if (!ses) {
      const profile = path.join(this.runtime.data, mode === 'tor' ? 'browser-tor' : 'browser', row.project_id, row.context)
      fs.mkdirSync(profile, { recursive: true })
      ses = session.fromPath(profile)
      const cookieFile = path.join(profile, 'session-cookies.json')
      if (fs.existsSync(cookieFile)) {
        const saved = JSON.parse(fs.readFileSync(cookieFile))
        const cookies = saved.encrypted ? JSON.parse((await safeStorage.decryptStringAsync(Buffer.from(saved.data, 'base64'))).result) : saved.cookies
        // Chromium may already have a newer persistent cookie. Snapshots only
        // fill missing cookies; never replace the profile's current values.
        const identity = cookie => JSON.stringify([cookie.name, cookie.domain, cookie.path])
        const existing = new Set((await ses.cookies.get({})).map(identity))
        let skipped = 0
        for (const cookie of cookies) {
          try {
            if (existing.has(identity(cookie))) continue
            await ses.cookies.set({ url: `${cookie.secure ? 'https' : 'http'}://${cookie.domain.replace(/^\./, '')}${cookie.path}`, name: cookie.name, value: cookie.value, path: cookie.path, secure: cookie.secure, httpOnly: cookie.httpOnly, sameSite: cookie.sameSite,
              ...(!cookie.hostOnly ? { domain: cookie.domain } : {}) })
            existing.add(identity(cookie))
          } catch {
            // A stale HTTP cookie can conflict with a Secure cookie at another
            // path/domain. Keep Chromium's protection and continue restoring.
            skipped++
          }
        }
        if (skipped) console.warn(`[AWE browser] Skipped ${skipped} rejected saved cookie(s); browser startup will continue.`)
      }
      const persist = () => {
        const pending = (this.cookieWrites.get(key) || Promise.resolve()).catch(() => {}).then(async () => {
          const cookies = (await ses.cookies.get({})).filter(cookie => cookie.session)
          const encrypt = await safeStorage.isAsyncEncryptionAvailable() && (process.platform !== 'linux' || safeStorage.getSelectedStorageBackend() !== 'basic_text')
          const saved = encrypt ? { encrypted: true, data: (await safeStorage.encryptStringAsync(JSON.stringify(cookies))).toString('base64') } : { encrypted: false, cookies }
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
      this.permissionGrants.set(key, grants)
      ses.setPermissionRequestHandler(async (_contents, permission, callback, details) => {
        if (deniedPermission(this.settings(), permission)) return callback(false)
        try {
          const origin = new URL(details.requestingUrl || _contents.getURL()).origin
          const result = await this.withDialog(() => dialog.showMessageBox(this.window, { type: 'question', message: `Allow ${permission} for ${origin}?`, buttons: ['Deny', 'Allow'], defaultId: 0, cancelId: 0 }))
          const allowed = result.response === 1 && !deniedPermission(this.settings(), permission)
          if (allowed) grants.add(`${permission}:${origin}`)
          callback(allowed); this.emit()
        } catch { callback(false) }
      })
      ses.setPermissionCheckHandler((_contents, permission, origin) => !deniedPermission(this.settings(), permission) && grants.has(`${permission}:${origin}`))
      ses.setSpellCheckerEnabled(this.settings().browser.spellcheck)
      ses.on('will-download', (_event, item) => this.download(item))
      this.sessions.set(key, ses)
      await this.extensions.initialize(ses,row.project_id,row.context)
    }
    return this.attach(row, ses)
  }
  async refreshRouting(project, id) {
    await this.buildQueue
    const row = ownedTab(this.rows, project, id)
    const view = this.views.get(id), attachment = this.attachment
    if (view) {
      row.url = view.webContents.getURL() || row.url
      if (this.window.contentView.children.includes(view)) this.window.contentView.removeChildView(view)
      this.extensions.detach(view.webContents)
      this.views.delete(id)
      if (!view.webContents.isDestroyed()) view.webContents.close()
    }
    if (attachment?.id === id) await this.show(project, id, attachment.bounds)
    else await this.view(row)
    this.save()
    return row
  }
  attach(row, ses, options = {}) {
    if (!this.rows.has(row.id)) throw Error('The browser tab was closed before it finished opening.')
    const preferences = this.settings().browser
    const view = new WebContentsView({ ...(options.webContents ? { webContents: options.webContents } : {}), webPreferences: { ...options.webPreferences, zoomFactor: preferences.zoom / 100 * Math.pow(1.2, row.zoomOffset || 0), javascript: preferences.javascript, autoplayPolicy: preferences.autoplay === 'allow' ? 'no-user-gesture-required' : 'document-user-activation-required', spellcheck: preferences.spellcheck, preload: undefined, session: ses, sandbox: true, contextIsolation: true, nodeIntegration: false, webSecurity: true, safeDialogs: true } })
    const contents = view.webContents
    contents.setWebRTCIPHandlingPolicy('disable_non_proxied_udp')
    contents.setZoomFactor(preferences.zoom / 100 * Math.pow(1.2, row.zoomOffset || 0))
    contents.setUserAgent(this.userAgent(row, ses))
    installWindowShortcuts(contents, this.window)
    contents.setWindowOpenHandler(({url}) => {
      if (this.settings().browser.popups === 'block') return { action: 'deny' }
      try { if (url && url !== 'about:blank') this.extensions.urlFor(ses,url) } catch { return { action: 'deny' } }
      return { action: 'allow', createWindow: options => {
        const now = new Date().toISOString()
        const child = { ...row, id: randomUUID(), url: url || 'about:blank', title: 'New tab', active: false, created_at: now, updated_at: now }
        this.rows.set(child.id, child)
        const popup = this.attach(child, ses, options)
        void this.api(`/projects/${child.project_id}/routing?scope=${encodeURIComponent('browser:' + child.id)}`, 'PUT', {mode:row.routing_mode || 'direct'}).catch(error => { child.error = error.message; this.save() })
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
    contents.on('did-finish-load', () => { contents.setZoomFactor(this.settings().browser.zoom / 100 * Math.pow(1.2, row.zoomOffset || 0)); row.error = ''; sync() })
    contents.on('did-fail-load', (_event, code, description, _url, mainFrame) => { if (mainFrame && code !== -3) this.error(row, Error(description)) })
    contents.on('did-navigate', async (_event, url) => { try { row.in_scope = (await this.api(`/desktop/scope/${row.project_id}`, 'POST', { url })).in_scope; this.save() } catch {} })
    contents.on('render-process-gone', (_event, details) => this.error(row, Error(`Browser process ${details.reason}; reload to recover`)))
    this.views.set(row.id, view)
    this.extensions.attach(contents,this.window)
    return view
  }
  error(row, error) { if (abortedNavigation(error)) return; row.error = error.message; row.loading = false; this.save() }
  clearPermissionGrants() { for (const grants of this.permissionGrants.values()) grants.clear() }
  userAgent(row, ses) {
    const override = this.projectUserAgents.get(row?.project_id)
    return override == null ? this.settings().browser.userAgent || ses.getUserAgent() : override || ses.getUserAgent()
  }
  async refreshProjectSettings(project) {
    if (this.projectSettingsRequests.has(project)) return this.projectSettingsRequests.get(project)
    const pending = (async () => {
      const settings = await this.api(`/projects/${project}/settings`)
      const agent = settings?.browser_user_agent ?? null
      if (agent !== null && (typeof agent !== 'string' || agent.length > 512 || /[\x00-\x1f\x7f]/.test(agent))) throw Error('Invalid project user agent')
      this.projectUserAgents.set(project, agent)
      for (const [id, view] of this.views) {
        const row = this.rows.get(id), contents = view.webContents
        if (row?.project_id === project && !contents.isDestroyed()) contents.setUserAgent(this.userAgent(row, contents.session))
      }
      return { browser_user_agent: agent }
    })().finally(() => this.projectSettingsRequests.delete(project))
    this.projectSettingsRequests.set(project, pending)
    return pending
  }
  applySettings() {
    const settings = this.settings().browser
    for (const ses of this.sessions.values()) ses.setSpellCheckerEnabled(settings.spellcheck)
    for (const [id, view] of this.views) {
      const contents = view.webContents
      if (contents.isDestroyed()) continue
      contents.setZoomFactor(settings.zoom / 100 * Math.pow(1.2, this.rows.get(id)?.zoomOffset || 0))
      contents.setUserAgent(this.userAgent(this.rows.get(id), contents.session))
    }
  }
  download(item) {
    const settings = this.settings().browser
    const downloads = settings.downloadDirectory || path.join(this.runtime.data,'downloads')
    fs.mkdirSync(downloads,{recursive:true,mode:0o700})
    const filename = (extensionDownloadInfo(item)?.filename || path.basename(item.getFilename())).replace(/[<>:"/\\|?*\x00-\x1f]/g, '_') || 'download'
    // Configure Electron's own dialog synchronously in will-download. Awaiting
    // a second dialog here lets Chromium start its default save routine first.
    let destination = path.join(downloads, filename)
    if (settings.downloadMode === 'automatic') {
      const extension = path.extname(filename), stem = path.basename(filename, extension)
      for (let index = 1; fs.existsSync(destination) || this.downloadPaths.has(destination); index++) destination = path.join(downloads, `${stem} (${index})${extension}`)
      this.downloadPaths.add(destination)
      item.setSavePath(destination)
    } else item.setSaveDialogOptions({title:'Save download',defaultPath:destination})
    const send = details => {
      if (!this.window.isDestroyed()) this.window.webContents.send('awe:browser-state',{download:{name:path.basename(item.getSavePath() || filename),...details}})
    }
    item.on('updated', () => send({received:item.getReceivedBytes(),total:item.getTotalBytes()}))
    item.once('done', (_event,state) => { this.downloadPaths.delete(destination); send({state}) })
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
  async navigate(project, id, url) {
    const row = ownedTab(this.rows, project, id)
    const view = await this.view(row)
    url = this.extensions.urlFor(view.webContents.session,addressURL(url))
    const scope = /^https?:/.test(url) ? await this.api(`/desktop/scope/${project}`, 'POST', { url }) : {in_scope:true}
    // Scope classifies browser traffic; it does not restrict navigation.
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
    else if (action === 'zoom') { const offset = Number(value); if (!Number.isFinite(offset)) throw Error('Invalid zoom'); row.zoomOffset = Math.max(-5, Math.min(5, offset)); contents.setZoomFactor(this.settings().browser.zoom / 100 * Math.pow(1.2, row.zoomOffset)); this.save() }
    else if (action === 'find') { if (value) contents.findInPage(String(value)); else contents.stopFindInPage('clearSelection') }
    return row
  }
  close(project, id) {
    // Native extension callbacks and renderer requests can close the same tab.
    if (!this.rows.has(id)) return
    ownedTab(this.rows, project, id)
    const view = this.views.get(id)
    this.rows.delete(id); this.views.delete(id)
    if (view) {
      if (this.window.contentView.children.includes(view)) this.window.contentView.removeChildView(view)
      this.extensions.detach(view.webContents)
      if (!view.webContents.isDestroyed()) view.webContents.close()
    }
    this.save()
    void this.api(`/projects/${project}/routing?scope=${encodeURIComponent('browser:' + id)}`, 'DELETE').catch(error => console.warn('Closed tab routing cleanup:', error.message))
  }
  async reset(project, context) {
    if (!/^[a-zA-Z0-9_-]{1,80}$/.test(context)) throw Error('Invalid session')
    for (const row of this.list(project)) if (row.context === context) this.close(project, row.id)
    for (const tor of [false,true]) {
      const key = `${project}:${context}${tor ? ':tor' : ''}`, ses = this.sessions.get(key)
      if (ses) { await ses.clearStorageData(); await ses.clearCache(); await ses.closeAllConnections(); this.sessions.delete(key) }
      else { const directory = path.join(this.runtime.data, tor ? 'browser-tor' : 'browser', project, context); if (fs.existsSync(directory)) { const stored = session.fromPath(directory); await stored.clearStorageData(); await stored.clearCache() } }
      await this.cookieWrites.get(key)
      const snapshot = path.join(this.runtime.data, tor ? 'browser-tor' : 'browser', project, context, 'session-cookies.json')
      if (fs.existsSync(snapshot)) fs.unlinkSync(snapshot)
    }
    await this.api(`/desktop/contexts/${project}/${context}`, 'DELETE')
  }
  async shutdown() { await this.buildQueue; await Promise.all([...this.cookieWrites.values()]); for (const ses of this.sessions.values()) await ses.cookies.flushStore(); this.hide(); for (const view of this.views.values()) view.webContents.close(); this.views.clear() }
}
module.exports = { Tabs }
