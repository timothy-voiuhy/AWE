const fs = require('node:fs/promises')
const path = require('node:path')
const { createHash, randomBytes } = require('node:crypto')
const MAX_SIZE = 32 * 1024 * 1024
class WorkspaceStore {
  constructor(directory, { prefix, valid, label }) { this.prefix = prefix; this.valid = valid; this.label = label; this.directory = directory; this.writes = new Map() }
  file(key) { if (!(typeof key === 'string' && key.startsWith(this.prefix) && /^[a-z0-9_-]{1,128}$/i.test(key.slice(this.prefix.length)))) throw Error(`Invalid ${this.label} workspace key`); return path.join(this.directory, createHash('sha256').update(key).digest('hex') + '.json') }
  async get(key) {
    const file = this.file(key)
    await this.writes.get(key)?.catch(() => {})
    try {
      if ((await fs.stat(file)).size > MAX_SIZE) throw Error(`${this.label} workspace exceeds its storage limit`)
      const value = JSON.parse(await fs.readFile(file, 'utf8'))
      if (!this.valid(value)) throw Error(`Stored ${this.label} workspace is invalid`)
      return value
    } catch (error) { if (error.code === 'ENOENT') return null; throw error }
  }
  set(key, value) {
    const file = this.file(key)
    if (!this.valid(value)) throw Error(`Invalid ${this.label} workspace`)
    const raw = JSON.stringify(value)
    if (Buffer.byteLength(raw) > MAX_SIZE) throw Error(`${this.label} workspace exceeds its 32 MiB storage limit`)
    const pending = (this.writes.get(key) || Promise.resolve()).catch(() => {}).then(async () => {
      await fs.mkdir(this.directory, { recursive: true, mode: 0o700 })
      const temporary = file + '.' + randomBytes(8).toString('hex') + '.tmp'
      let handle
      try {
        handle = await fs.open(temporary, 'wx', 0o600)
        await handle.writeFile(raw); await handle.sync(); await handle.close(); handle = undefined
        await fs.rename(temporary, file)
        return { saved: true }
      } finally { if (handle) await handle.close(); await fs.rm(temporary, { force: true }) }
    })
    this.writes.set(key, pending)
    pending.finally(() => { if (this.writes.get(key) === pending) this.writes.delete(key) }).catch(() => {})
    return pending
  }
  async flush() { await Promise.allSettled([...this.writes.values()]) }
}
module.exports = { WorkspaceStore }
