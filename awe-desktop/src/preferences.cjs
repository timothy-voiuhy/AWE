const fs = require('node:fs')
const path = require('node:path')
const { randomBytes } = require('node:crypto')
const { SETTINGS_KEY, validateSettings } = require('./app-settings.cjs')
const MAX_SIZE = 5 * 1024 * 1024
function validPreference(key, value) {
  if (key === SETTINGS_KEY) { try { validateSettings(value, true); return true } catch { return false } }
  if (typeof key === 'string' && /^awe-models:[a-z0-9_-]{1,128}:active$/i.test(key)) return typeof value === 'string' && (value === '' || /^[a-f0-9]{32}$/.test(value))
  const match = typeof key === 'string' && key.match(/^awe-sitemap:[a-z0-9_-]{1,128}:(expanded|request|query|method|scope|hide-static|filters|detail-tab)$/i)
  if (!match) return false
  const field = match[1]
  if (field === 'expanded') return Array.isArray(value) && value.length <= 20000 && value.every(entry => typeof entry === 'string' && entry.length <= 2048)
  if (['scope', 'hide-static', 'filters'].includes(field)) return typeof value === 'boolean'
  if (field === 'detail-tab') return ['request', 'response', 'render'].includes(value)
  return typeof value === 'string' && value.length <= (field === 'query' ? 2000 : 200)
}
class Preferences {
  constructor(file) {
    this.file = file
    this.values = {}
    try {
      if (fs.statSync(file).size > MAX_SIZE) return
      const data = JSON.parse(fs.readFileSync(file, 'utf8'))
      for (const [key, value] of Object.entries(data)) if (validPreference(key, value)) this.values[key] = value
    } catch { /* A new workspace has no saved view preferences yet. */ }
  }
  snapshot() { return JSON.parse(JSON.stringify(this.values)) }
  set(key, value) {
    if (!validPreference(key, value)) throw Error('Invalid view preference')
    if (JSON.stringify(this.values[key]) === JSON.stringify(value)) return
    const values = { ...this.values, [key]: value }
    const raw = JSON.stringify(values)
    if (Buffer.byteLength(raw) > MAX_SIZE) throw Error('View preferences exceed their storage limit')
    fs.mkdirSync(path.dirname(this.file), { recursive: true, mode: 0o700 })
    const temporary = this.file + '.' + randomBytes(8).toString('hex') + '.tmp'
    let handle
    try {
      handle = fs.openSync(temporary, 'wx', 0o600)
      fs.writeFileSync(handle, raw)
      fs.fsyncSync(handle)
      fs.closeSync(handle); handle = undefined
      fs.renameSync(temporary, this.file)
      this.values = values
    } finally {
      if (handle !== undefined) fs.closeSync(handle)
      fs.rmSync(temporary, { force: true })
    }
  }
}
function installPreferences(ipcMain, file, trusted, options = {}) {
  const store = new Preferences(file)
  ipcMain.on('awe:preferences:get', event => { event.returnValue = trusted(event) ? store.snapshot() : {} })
  ipcMain.on('awe:preferences:set', (event, payload) => {
    if (!trusted(event)) return
    if (payload?.key === SETTINGS_KEY) return // App preferences require an acknowledged save.
    try { store.set(payload?.key, payload?.value) } catch { /* View state must not interrupt the application. */ }
  })
  if (ipcMain.handle) {
    ipcMain.handle('awe:preferences:load', event => {
      if (!trusted(event)) throw Error('Untrusted preferences sender')
      return store.snapshot()
    })
    ipcMain.handle('awe:settings:save', async (event, value) => {
      if (!trusted(event)) throw Error('Untrusted settings sender')
      const clean = validateSettings(value)
      store.set(SETTINGS_KEY, clean)
      options.onChange?.(clean)
      return { saved: true }
    })
    ipcMain.handle('awe:settings:download-directory', event => {
      if (!trusted(event)) throw Error('Untrusted settings sender')
      return options.chooseDownloadDirectory?.() ?? null
    })
    ipcMain.handle('awe:settings:clear-permissions', event => {
      if (!trusted(event)) throw Error('Untrusted settings sender')
      options.clearPermissions?.()
      return { cleared: true }
    })
  }
  return store
}
module.exports = { Preferences, installPreferences }
