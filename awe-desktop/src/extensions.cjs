const fs = require('node:fs')
const path = require('node:path')
const {randomUUID} = require('node:crypto')
const {ownedTab, webURL} = require('./security.cjs')
const {storeId, manifestAt, resourcePath, copyDirectory, unpackArchive} = require('./extension-files.cjs')
const {registerExtensionDownloads} = require('./extension-downloads.cjs')

class BrowserExtensions {
  constructor(tabs) { this.tabs = tabs; this.states = new Map(); this.popupDialogs = new WeakSet() }
  async initialize(ses, project, context) {
    if (this.states.has(ses)) return this.states.get(ses)
    const {ElectronChromeExtensions} = require('electron-chrome-extensions')
    const {installChromeWebStore} = require('electron-chrome-web-store')
    const root = path.join(this.tabs.runtime.data,'browser',project,context,'extensions')
    fs.mkdirSync(root, {recursive:true,mode:0o700})
    const state = {ses,project,context,root,file:path.join(root,'catalog.json'),entries:[],queue:Promise.resolve(),loading:new Set(),icons:new Map()}
    try { state.entries = JSON.parse(fs.readFileSync(state.file,'utf8')) } catch (error) { if (error.code !== 'ENOENT') state.catalogError = 'The extension catalog could not be read. Restore catalog.json from a backup before installing extensions.' }
    if (!Array.isArray(state.entries) || state.entries.some(entry => !entry || !/^[a-p]{32}$/.test(entry.id) || typeof entry.path !== 'string' || typeof entry.name !== 'string' || typeof entry.enabled !== 'boolean')) { state.entries = []; state.catalogError = 'The extension catalog is invalid. Restore catalog.json from a backup before installing extensions.' }
    this.states.set(ses,state)
    state.bridge = new ElectronChromeExtensions({
      session:ses,
      createTab:details => this.createTab(state,details),
      selectTab:contents => this.selectTab(state,contents),
      assignTabDetails:(details,contents) => { const row = this.rowFor(state,contents); if (row && (!details.url || details.url === 'about:blank')) details.url = row.url },
      removeTab:contents => { const row = this.rowFor(state,contents); if (row) this.tabs.close(project,row.id) },
      createWindow:details => this.createWindow(state,details),
      removeWindow:window => { if (window !== this.tabs.window) window.close() },
      requestPermissions:(extension,permissions) => {
        const granted = state.bridge.api.permissions.getAll({extension})
        if ((permissions.permissions || []).every(value => granted?.permissions.includes(value)) && (permissions.origins || []).every(value => granted?.origins.includes(value))) return Promise.resolve(true)
        const popup = state.bridge.api.browserAction.popup
        return this.confirm(extension.name,permissions,context,popup?.extensionId === extension.id ? popup : undefined)
      },
    })
    state.bridge.on('browser-action-popup-created',popup => this.preparePopup(popup))
    registerExtensionDownloads(state)
    ses.registerPreloadScript({id:'awe-extension-lifecycle',type:'service-worker',filePath:path.join(__dirname,'extension-lifecycle-preload.cjs')})
    ses.extensions.on('extension-loaded', (_event, extension) => {
      const entry = state.entries.find(item => item.id === extension.id)
      if (entry || extension.path.startsWith(path.join(root,'store') + path.sep)) {
        const previousVersion = entry?.version
        try { if (!state.catalogError) this.record(state,extension,entry?.source || 'store') }
        catch (error) { state.catalogError = `Could not save the extension catalog: ${error.message}` }
        if (!state.loading.has(extension.path)) void this.background(state,extension,{installed:{reason:entry ? 'update' : 'install',...(entry ? {previousVersion} : {})}}).catch(error => { const current = state.entries.find(item => item.id === extension.id); if (current) { current.error = error.message; if (!state.catalogError) this.save(state); this.changed(state) } })
        this.changed(state)
      }
    })
    ses.extensions.on('extension-unloaded', () => this.changed(state))
    await installChromeWebStore({session:ses,extensionsPath:path.join(root,'store'),loadExtensions:false,autoUpdate:false,minimumManifestVersion:2,
      beforeInstall:async details => ({action:await this.confirm(details.localizedName,details.manifest,context) ? 'allow' : 'deny'})})
    for (const entry of [...state.entries]) if (entry.enabled) {
      try { await this.load(state,this.directory(state,entry),entry.source,{startup:true}); delete entry.error }
      catch (error) { entry.error = error.message }
    }
    return state
  }
  directory(state, entry) {
    const directory = path.resolve(state.root,entry.path)
    if (!directory.startsWith(state.root + path.sep)) throw Error('Invalid managed extension path.')
    return directory
  }
  save(state) {
    if (state.catalogError) throw Error(state.catalogError)
    fs.writeFileSync(state.file + '.tmp',JSON.stringify(state.entries,null,2),{mode:0o600})
    fs.renameSync(state.file + '.tmp',state.file)
  }
  record(state,extension,source) {
    state.icons.delete(extension.id)
    const current = state.entries.find(item => item.id === extension.id)
    const entry = {id:extension.id,name:extension.name,version:extension.version,path:path.relative(state.root,extension.path),source,enabled:true,pinned:current?.pinned ?? true}
    if (current) Object.assign(current,entry,{error:undefined})
    else state.entries.push(entry)
    this.save(state)
    return current || entry
  }
  async load(state,directory,source,lifecycle = {}) {
    state.loading.add(directory)
    let extension
    try { extension = await state.ses.extensions.loadExtension(directory,{allowFileAccess:false}) }
    finally { state.loading.delete(directory) }
    const entry = this.record(state,extension,source)
    try { await this.background(state,extension,lifecycle) }
    catch (error) { entry.error = error.message; this.save(state); throw error }
    return extension
  }
  async background(state,extension,lifecycle) {
    if (extension.manifest.manifest_version === 3 && extension.manifest.background?.service_worker) {
      try {
        let worker
        for (let attempt = 0; ; attempt++) {
          try { worker = await state.ses.serviceWorkers.startWorkerForScope(`chrome-extension://${extension.id}/`); break }
          catch (error) { if (attempt === 9) throw error; await new Promise(resolve => setTimeout(resolve,100)) }
        }
        if (Object.keys(lifecycle).length) worker.send('awe:extension-lifecycle',lifecycle)
      }
      catch (error) { throw Error(`Extension background could not start: ${error.message}`) }
    }
  }
  changed(state) {
    if (!this.tabs.window.isDestroyed()) this.tabs.window.webContents.send('awe:browser-state',{extensionsChanged:true,project:state.project,context:state.context})
  }
  rowFor(state,contents) { return [...this.tabs.rows.values()].find(row => row.project_id === state.project && row.context === state.context && this.tabs.views.get(row.id)?.webContents === contents) }
  selectTab(state,contents) {
    const row = this.rowFor(state,contents)
    if (!row) return
    state.bridge.selectTab(contents)
    for (const candidate of this.tabs.list(state.project)) candidate.active = candidate.id === row.id
    this.tabs.save()
    this.tabs.window.webContents.send('awe:browser-state',{activateTab:row.id,project:state.project})
  }
  url(state,value) {
    if (!value || value === 'about:blank') return 'about:blank'
    const url = new URL(value)
    if (url.protocol === 'chrome-extension:' && state.ses.extensions.getExtension(url.hostname)) return url.href
    return webURL(value)
  }
  urlFor(ses,value) { const state = this.states.get(ses); return state ? this.url(state,value) : webURL(value) }
  async createTab(state, details = {}) {
    const url = this.url(state,details.url)
    const row = await this.tabs.create(state.project,state.context)
    const view = await this.tabs.view(row)
    row.url = url
    if (details.active !== false) this.selectTab(state,view.webContents)
    else this.tabs.save()
    if (url !== 'about:blank') void view.webContents.loadURL(url).catch(error => this.tabs.error(row,error))
    return [view.webContents,this.tabs.window]
  }
  async createWindow(state,details) {
    const {BrowserWindow} = require('electron')
    const value = Array.isArray(details.url) ? details.url[0] : details.url
    const window = new BrowserWindow({parent:this.tabs.window,width:900,height:700,webPreferences:{session:state.ses,sandbox:true,contextIsolation:true,nodeIntegration:false}})
    state.bridge.addTab(window.webContents,window)
    window.webContents.setWindowOpenHandler(() => ({action:'deny'}))
    window.webContents.on('will-navigate',(event,url) => { try { this.url(state,url) } catch { event.preventDefault() } })
    await window.loadURL(this.url(state,value))
    return window
  }
  preparePopup(popup) {
    this.watchPopup(popup)
    const {screen} = require('electron')
    const area = () => screen.getDisplayMatching(this.tabs.window.getBounds()).workArea
    popup.on('will-resize',size => { const work = area(); size.width = Math.min(size.width,work.width); size.height = Math.min(size.height,work.height) })
    popup.on('will-move',position => {
      const work = area(), bounds = popup.browserWindow?.getBounds()
      if (!bounds) return
      position.x = Math.max(work.x,Math.min(position.x,work.x + work.width - bounds.width))
      position.y = Math.max(work.y,Math.min(position.y,work.y + work.height - bounds.height))
    })
    // Electron can emit the preferred size before the SDK resets the initial
    // viewport to 25px. Measure after loading so that reset cannot strand a popup.
    void popup.whenReady().then(async () => {
      if (popup.isDestroyed()) return
      const size = await popup.browserWindow.webContents.executeJavaScript("({width:Math.max(document.body.scrollWidth,document.body.getBoundingClientRect().width),height:Math.max(document.body.scrollHeight,document.body.getBoundingClientRect().height)})")
      if (popup.isDestroyed()) return
      popup.setSize(size); popup.updatePosition(); popup.show()
    }).catch(() => { /* The user may close a popup before it finishes loading. */ })
  }
  watchPopup(popup) {
    const window = popup.browserWindow, parent = this.tabs.window
    const popupContents = window.webContents
    const original = popup.maybeClose
    window.off('blur',original)
    popupContents.off('devtools-closed',original)
    const close = () => {
      if (popup.isDestroyed() || popup.hidden || this.tabs.modal || this.popupDialogs.has(popup) || window.isDestroyed() || popupContents.isDevToolsOpened()) return
      popup.destroy()
    }
    // On Linux, blur can arrive before the parent gains focus. The SDK checks
    // for a focused app window during that gap and leaves the popup open.
    popup.maybeClose = () => setImmediate(() => { if (!popup.isDestroyed() && !window.isDestroyed() && !window.isFocused()) close() })
    window.on('blur',popup.maybeClose)
    popupContents.on('devtools-closed',popup.maybeClose)
    parent.on('focus',popup.maybeClose)
    const outside = (_event,input) => { if (input.type === 'mouseDown') setImmediate(close) }
    const contents = [...this.tabs.views.values()].map(view => view.webContents)
    for (const contentsView of contents) contentsView.on('before-mouse-event',outside)
    const escape = (event,input) => { if (input.type === 'keyDown' && input.key === 'Escape') { event.preventDefault(); setImmediate(close) } }
    popupContents.on('before-input-event',escape)
    window.once('closed',() => {
      parent.off('focus',popup.maybeClose)
      for (const contentsView of contents) contentsView.off('before-mouse-event',outside)
      popupContents.off('before-input-event',escape)
      popupContents.off('devtools-closed',popup.maybeClose)
      window.off('blur',popup.maybeClose)
    })
  }
  async confirm(name,manifest,context = 'default',popup) {
    const {dialog} = require('electron')
    const permissions = [...(manifest.permissions || []),...(manifest.host_permissions || []),...(manifest.origins || [])].filter(item => typeof item === 'string')
    const popupWindow = popup && !popup.isDestroyed() ? popup.browserWindow : null
    if (popupWindow) { this.popupDialogs.add(popup); popupWindow.off('blur',popup.maybeClose) }
    try {
      const result = await this.tabs.withDialog(() => dialog.showMessageBox(popupWindow || this.tabs.window,{type:'question',message:`Allow ${name}?`,detail:`Session: ${context}\n\n${permissions.length ? `Requested access:\n${permissions.join('\n')}` : 'Install this extension in this browser session.'}`,buttons:['Cancel','Allow'],defaultId:0,cancelId:0}))
      return result.response === 1
    } finally { if (popupWindow && !popupWindow.isDestroyed()) { popupWindow.on('blur',popup.maybeClose); popupWindow.focus() } if (popup) this.popupDialogs.delete(popup) }
  }
  attach(contents,window) { this.states.get(contents.session)?.bridge.addTab(contents,window) }
  select(contents) { this.states.get(contents.session)?.bridge.selectTab(contents) }
  detach(contents) { this.states.get(contents.session)?.bridge.removeTab(contents) }
  contextMenu(contents,params) { return this.states.get(contents.session)?.bridge.getContextMenuItems(contents,params) || [] }
  list(state,contents) {
    // This adapter is pinned to electron-chrome-extensions 4.10.0. Its action
    // controller lets our React toolbar use path-based Electron sessions without
    // exposing the package's remote-session IPC to target pages.
    const actions = state.bridge.api.browserAction.getState().actions
    return {context:state.context,error:state.catalogError || '',extensions:state.entries.map(entry => {
      const loaded = state.ses.extensions.getExtension(entry.id)
      let manifest = loaded?.manifest || {}, icon = ''
      try {
        const directory = this.directory(state,entry)
        if (!loaded) manifest = manifestAt(directory)
        const icons = manifest.action?.default_icon || manifest.browser_action?.default_icon || manifest.icons
        const iconFile = typeof icons === 'string' ? icons : icons && (icons['32'] || icons['48'] || icons['128'] || Object.values(icons)[0])
        if (state.icons.has(entry.id)) icon = state.icons.get(entry.id)
        else if (iconFile) { const image = require('electron').nativeImage.createFromPath(resourcePath(directory,iconFile)); if (!image.isEmpty()) icon = image.resize({width:20,height:20}).toDataURL(); state.icons.set(entry.id,icon) }
      } catch { /* Broken resources remain manageable from the list. */ }
      const action = actions.find(item => item.id === entry.id), tabAction = action?.tabs?.[contents.id]
      return {id:entry.id,name:entry.name,version:entry.version,source:entry.source,enabled:entry.enabled,loaded:!!loaded,pinned:entry.pinned,icon,
        error:entry.error || '',hasAction:!!(manifest.action || manifest.browser_action),hasOptions:!!(manifest.options_ui?.page || manifest.options_page),
        permissions:[...(manifest.permissions || []),...(manifest.host_permissions || [])].filter(item => typeof item === 'string'),
        title:tabAction?.title || action?.title || entry.name,badge:tabAction?.text ?? action?.text ?? ''}
    })}
  }
  async installLocal(state, source, archive = false) {
    const directory = path.join(state.root,'packages',randomUUID())
    fs.mkdirSync(path.dirname(directory),{recursive:true})
    try {
      const unpacked = archive ? unpackArchive(source,directory) : (await copyDirectory(source,directory),directory)
      const manifest = manifestAt(unpacked)
      if (!await this.confirm(manifest.name,manifest,state.context)) { fs.rmSync(directory,{recursive:true,force:true}); return }
      await this.load(state,unpacked,archive ? 'archive' : 'unpacked',{installed:{reason:'install'}})
    } catch (error) { if (!state.entries.some(entry => this.directory(state,entry).startsWith(directory))) fs.rmSync(directory,{recursive:true,force:true}); throw error }
  }
  async request(project,id,command,values = {}) {
    const empty = () => ({context:'default',error:'',extensions:[]})
    // Toolbar polling can already be in flight when a native tab is closed.
    if (command === 'list' && !this.tabs.rows.has(id)) return empty()
    const row = ownedTab(this.tabs.rows,project,id)
    let contents
    try { contents = (await this.tabs.view(row)).webContents }
    catch (error) { if (command === 'list' && !this.tabs.rows.has(id)) return empty(); throw error }
    if (command === 'list' && !this.tabs.rows.has(id)) return empty()
    const state = this.states.get(contents.session)
    if (!state) throw Error('Browser extensions are not initialized for this session.')
    if (command === 'list') return this.list(state,contents)
    if (state.catalogError) throw Error(state.catalogError)
    const run = async () => {
      const {dialog} = require('electron')
      if (command === 'install-store') {
        const {downloadExtension} = require('electron-chrome-web-store')
        const extensionId = storeId(values.url)
        if (state.entries.some(entry => entry.id === extensionId)) throw Error('This extension is already installed. Enable or reload it from the list.')
        fs.rmSync(path.join(state.root,'store',extensionId),{recursive:true,force:true})
        const directory = await downloadExtension(extensionId,path.join(state.root,'store'))
        const manifest = manifestAt(directory)
        if (!await this.confirm(manifest.name,manifest,state.context)) { fs.rmSync(directory,{recursive:true,force:true}); return }
        await this.load(state,directory,'store',{installed:{reason:'install'}})
      } else if (command === 'install-unpacked' || command === 'install-archive') {
        const archive = command === 'install-archive'
        const selected = await this.tabs.withDialog(() => dialog.showOpenDialog(this.tabs.window,{title:archive ? 'Choose a Chrome extension archive' : 'Choose an unpacked Chrome extension',properties:[archive ? 'openFile' : 'openDirectory'],...(archive ? {filters:[{name:'Chrome extensions',extensions:['crx','zip']}]} : {})}))
        if (!selected.canceled && selected.filePaths[0]) await this.installLocal(state,selected.filePaths[0],archive)
      } else if (command === 'browse') await this.createTab(state,{url:'https://chromewebstore.google.com/'})
      else {
        const entry = state.entries.find(item => item.id === values.extensionId)
        if (!entry) throw Error('Extension not found in this browser session.')
        if (command === 'set-enabled' || command === 'reload') {
          const enabled = command === 'reload' ? entry.enabled : values.enabled === true
          if (state.ses.extensions.getExtension(entry.id)) state.ses.extensions.removeExtension(entry.id)
          entry.enabled = enabled
          try { if (enabled) await this.load(state,this.directory(state,entry),entry.source,command === 'reload' ? {installed:{reason:'update',previousVersion:entry.version}} : {}); delete entry.error }
          catch (error) { entry.error = error.message; throw error }
          finally { this.save(state) }
        } else if (command === 'pin') { entry.pinned = values.pinned === true; this.save(state) }
        else if (command === 'remove') {
          state.ses.extensions.removeExtension(entry.id)
          let directory = this.directory(state,entry)
          const parts = entry.path.split(path.sep)
          if (['store','packages'].includes(parts[0]) && parts.length > 2) directory = path.join(state.root,parts[0],parts[1])
          state.entries = state.entries.filter(item => item !== entry)
          this.save(state)
          fs.rmSync(directory,{recursive:true,force:true})
        } else if (command === 'action') {
          if (!state.ses.extensions.getExtension(entry.id)) throw Error('Enable this extension before using it.')
          const bounds = values.bounds || {x:0,y:0,width:30,height:30}
          if (![bounds.x,bounds.y,bounds.width,bounds.height].every(Number.isFinite)) throw Error('Invalid extension action position.')
          state.bridge.selectTab(contents)
          state.bridge.api.browserAction.activateClick({extensionId:entry.id,tabId:contents.id,anchorRect:bounds,alignment:'bottom left',eventType:'click'})
        } else if (command === 'options') {
          const extension = state.ses.extensions.getExtension(entry.id)
          if (!extension) throw Error('Enable this extension before opening its options.')
          const page = extension.manifest.options_ui?.page || extension.manifest.options_page
          if (!page) throw Error('This extension has no options page.')
          await this.createTab(state,{url:new URL(page,extension.url).href})
        } else throw Error('Unknown extension operation.')
      }
      this.changed(state)
      return this.list(state,contents)
    }
    const result = state.queue.then(run)
    state.queue = result.catch(() => {})
    return result
  }
}

module.exports = {BrowserExtensions}
