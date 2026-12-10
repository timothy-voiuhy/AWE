// A private backend-to-Electron bridge. Target pages never receive its credential.
const http = require('node:http')
const fs = require('node:fs')
const path = require('node:path')
const { timingSafeEqual, randomBytes } = require('node:crypto')
const { AsyncLocalStorage } = require('node:async_hooks')
const { ownedTab, webURL } = require('./security.cjs')
const agentContext = new AsyncLocalStorage()

class BrowserBridge {
  constructor(tabs, runtime, dom) { Object.assign(this, { tabs, runtime, dom }); this.queues = new Map(); this.active = 0 }
  async start() {
    this.server = http.createServer((request, response) => this.handle(request, response))
    this.server.requestTimeout = 40000
    await new Promise((resolve, reject) => { this.server.once('error', reject); this.server.listen(0, '127.0.0.1', resolve) })
    this.url = `http://127.0.0.1:${this.server.address().port}`
    this.file = path.join(this.runtime.data, 'agent-browser.json')
    fs.writeFileSync(this.file + '.tmp', JSON.stringify({ version: 1, url: this.url, pid: process.pid }), { mode: 0o600 })
    fs.renameSync(this.file + '.tmp', this.file)
    return this
  }
  async stop() {
    if (this.file) { try { if (JSON.parse(fs.readFileSync(this.file)).pid === process.pid) fs.unlinkSync(this.file) } catch {} }
    if (this.server) { this.server.closeAllConnections(); await new Promise(resolve => this.server.close(resolve)) }
  }
  async handle(request, response) {
    const answer = (status, value) => { if (!response.headersSent) response.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }); response.end(JSON.stringify(value)) }
    const supplied = Buffer.from(request.headers.authorization || ''), expected = Buffer.from('Bearer ' + this.runtime.token)
    if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) return answer(401, { error: 'Backend authentication required' })
    if (request.headers.host !== new URL(this.url).host || request.headers.origin || request.method !== 'POST' || request.url !== '/command') return answer(403, { error: 'Invalid bridge request' })
    if (this.active >= 8) return answer(429, { error: 'Browser automation capacity reached' })
    this.active++
    try {
      const chunks = []; let size = 0
      for await (const chunk of request) { size += chunk.length; if (size > 2 * 1024 * 1024) return answer(413, { error: 'Browser request is too large' }); chunks.push(chunk) }
      const payload = JSON.parse(Buffer.concat(chunks).toString('utf8'))
      if (!/^[a-z0-9]{16}$/.test(payload.project_id) || !payload.arguments || typeof payload.arguments !== 'object') return answer(422, { error: 'Invalid project or browser arguments' })
      const args = payload.arguments, key = payload.project_id + ':' + (args.session_id || 'catalog')
      const previous = this.queues.get(key) || Promise.resolve()
      const operation = previous.catch(() => {}).then(() => agentContext.run({ cookie: request.headers['x-awe-agent-cookie'] || '', csrf: request.headers['x-awe-agent-csrf'] || '' }, () => this.dispatch(payload.project_id, payload.command, args)))
      this.queues.set(key, operation)
      try { answer(200, await operation) } finally { if (this.queues.get(key) === operation) this.queues.delete(key) }
    } catch (error) { answer(error.message?.includes('not found') ? 404 : 422, { error: String(error.message || 'Browser operation failed').slice(0, 500) }) }
    finally { this.active-- }
  }
  async evaluate(contents, options) { return contents.executeJavaScript(`(${this.dom})(${JSON.stringify(options)})`, true) }
  async debug(contents, callback) {
    const attached = contents.debugger.isAttached()
    if (!attached) contents.debugger.attach('1.3')
    try { return await callback((method, params = {}) => contents.debugger.sendCommand(method, params)) }
    finally { if (!attached && contents.debugger.isAttached()) contents.debugger.detach() }
  }
  async capture(view, callback) {
    let host
    if (!this.tabs.window.contentView.children.includes(view)) {
      const { BrowserWindow } = require('electron')
      const bounds = view.getBounds()
      host = new BrowserWindow({ show: false, width: bounds.width, height: bounds.height, webPreferences: { sandbox: true, contextIsolation: true, nodeIntegration: false } })
      host.contentView.addChildView(view)
    }
    let timer
    try { return await Promise.race([callback(), new Promise((_, reject) => { timer = setTimeout(() => reject(Error('Browser screenshot timed out')), 10000) })]) }
    finally { clearTimeout(timer); if (host) { host.contentView.removeChildView(view); host.destroy() } }
  }
  async dispatch(project, command, args) {
    if (command === 'list') return this.tabs.list(project).map(row => ({ ...row, provider: 'desktop' }))
    if (command === 'create') return { ...await this.tabs.create(project, args.context || 'default'), provider: 'desktop' }
    const row = ownedTab(this.tabs.rows, project, args.session_id)
    if (command === 'close') { this.tabs.close(project, row.id); return { closed: true } }
    const view = await this.tabs.view(row), contents = view.webContents
    if (!view.getBounds().width) view.setBounds({ x: 0, y: 0, width: row.viewport_width || 1280, height: row.viewport_height || 800 })
    if (!contents.getURL() && (!row.url || row.url === 'about:blank')) await contents.loadURL('about:blank')
    if (!contents.getURL() && row.url && row.url !== 'about:blank') await this.tabs.navigate(project, row.id, row.url)
    if (command === 'navigate') return this.tabs.navigate(project, row.id, webURL(args.url))
    if (command === 'snapshot') return this.evaluate(contents, { action: 'snapshot', prefix: 'awe-' + randomBytes(8).toString('hex'), max_text: args.max_text })
    if (command === 'screenshot') {
      if (!args.full_page) return this.capture(view, async () => ({ content_base64: (await contents.capturePage(undefined, { stayHidden: true, stayAwake: true })).toPNG().toString('base64') }))
      return this.capture(view, () => this.debug(contents, async send => {
        const layout = await send('Page.getLayoutMetrics'), size = layout.cssContentSize || layout.contentSize
        if (size.width * size.height > 16000000) throw Error('Full-page screenshot is too large; capture the viewport or scroll first')
        const image = await send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: true, clip: { x: 0, y: 0, width: size.width, height: size.height, scale: 1 } })
        return { content_base64: image.data }
      }))
    }
    if (command === 'cookies') {
      const url = contents.getURL()
      if (!/^https?:/.test(url)) return []
      return contents.session.cookies.get({ url })
    }
    if (command !== 'action') throw Error('Unknown browser command')
    if (args.expected_url && args.expected_url !== contents.getURL()) throw Error('Page URL changed; refresh the snapshot before acting')
    if (['back', 'forward', 'reload'].includes(args.action)) await this.tabs.action(project, row.id, args.action)
    else if (args.action === 'scroll') await this.evaluate(contents, args)
    else {
      const target = await this.evaluate(contents, { ...args, action: ['fill', 'select', 'check', 'uncheck'].includes(args.action) ? args.action : 'locate' })
      if (['click', 'hover', 'type', 'press'].includes(args.action)) await this.debug(contents, async send => {
        if (args.action === 'click' || args.action === 'hover') {
          await send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: target.x, y: target.y })
          if (args.action === 'click') for (const type of ['mousePressed', 'mouseReleased']) await send('Input.dispatchMouseEvent', { type, x: target.x, y: target.y, button: 'left', clickCount: 1 })
        } else if (args.action === 'type') await send('Input.insertText', { text: args.value })
        else {
          // Named keys and simple modifier chords; no arbitrary CDP methods are exposed.
          const pieces = String(args.key).split('+'), key = pieces.pop()
          if (!key || pieces.some(piece => !['Alt', 'Control', 'Meta', 'Shift'].includes(piece))) throw Error('Unsupported key chord')
          const codes = { Enter: 13, Tab: 9, Escape: 27, Backspace: 8, Delete: 46, ArrowLeft: 37, ArrowUp: 38, ArrowRight: 39, ArrowDown: 40, Home: 36, End: 35, PageUp: 33, PageDown: 34 }
          const code = codes[key] || (key.length === 1 ? key.toUpperCase().charCodeAt(0) : 0)
          if (!code) throw Error('Unsupported key')
          const modifiers = pieces.reduce((mask, piece) => mask | ({ Alt: 1, Control: 2, Meta: 4, Shift: 8 })[piece], 0)
          await send('Input.dispatchKeyEvent', { type: 'keyDown', key, windowsVirtualKeyCode: code, modifiers, ...(key === 'Enter' ? { text: '\r' } : key.length === 1 && !modifiers ? { text: key } : {}) })
          await send('Input.dispatchKeyEvent', { type: 'keyUp', key, windowsVirtualKeyCode: code, modifiers })
        }
      })
    }
    return { session_id: row.id, url: contents.getURL(), title: contents.getTitle() }
  }
}
module.exports = { BrowserBridge, agentContext }
