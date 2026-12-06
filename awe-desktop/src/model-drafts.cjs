const fs = require('node:fs')
const path = require('node:path')
const { randomBytes } = require('node:crypto')
const MAX_BYTES = 12 * 1024 * 1024
class ModelDrafts {
  constructor(root) {
    this.root = root
    if (fs.existsSync(root) && fs.lstatSync(root).isSymbolicLink()) throw Error('Model recovery storage cannot be a symbolic link')
    fs.mkdirSync(root, { recursive: true, mode: 0o700 })
  }
  request(project, id, action, draft) {
    if (!/^[a-z0-9]{16}$/.test(project) || !/^[a-f0-9]{32}$/.test(id)) throw Error('Invalid model recovery identifier')
    const file = path.join(this.root, project + '-' + id + '.json')
    if (fs.lstatSync(file, { throwIfNoEntry: false })?.isSymbolicLink()) throw Error('Model recovery files cannot be symbolic links')
    if (action === 'delete') { fs.rmSync(file, { force: true }); return }
    if (action === 'get') {
      if (!fs.existsSync(file)) return
      if (fs.statSync(file).size > MAX_BYTES) throw Error('Model recovery file exceeds its size limit')
      const value = JSON.parse(fs.readFileSync(file, 'utf8'))
      this.validate(project, id, value)
      return value
    }
    if (action !== 'set') throw Error('Invalid model recovery action')
    this.validate(project, id, draft)
    const raw = JSON.stringify(draft)
    if (Buffer.byteLength(raw) > MAX_BYTES) throw Error('Model recovery drafts are limited to 12 MiB')
    const temporary = file + '.' + randomBytes(8).toString('hex') + '.tmp'
    let handle
    try {
      handle = fs.openSync(temporary, 'wx', 0o600)
      fs.writeFileSync(handle, raw); fs.fsyncSync(handle); fs.closeSync(handle); handle = undefined
      fs.renameSync(temporary, file)
    } finally { if (handle !== undefined) fs.closeSync(handle); fs.rmSync(temporary, { force: true }) }
  }
  validate(project, id, value) {
    if (!value || value.project !== project || value.id !== id || !/^[a-f0-9]{64}$/.test(value.baseRevision) || !value.values || typeof value.values.title !== 'string' || !value.values.scene || !Array.isArray(value.values.scene.elements)) throw Error('Invalid model recovery draft')
  }
}
module.exports = { ModelDrafts }
