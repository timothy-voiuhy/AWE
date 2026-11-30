const fs = require('node:fs')
const path = require('node:path')
const { randomBytes } = require('node:crypto')
const MAX_SIZE = 5 * 1024 * 1024
function validPreference(key, value) {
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
function installPreferences(ipcMain, file, trusted) {
  const store = new Preferences(file)
  ipcMain.on('awe:preferences:get', event => { event.returnValue = trusted(event) ? store.snapshot() : {} })
  ipcMain.on('awe:preferences:set', (event, payload) => {
    if (!trusted(event)) return
    try { store.set(payload?.key, payload?.value) } catch { /* View state must not interrupt the application. */ }
  })
  return store
}
module.exports = { Preferences, installPreferences }
