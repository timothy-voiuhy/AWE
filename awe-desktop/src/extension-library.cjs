const fs = require('node:fs')
const path = require('node:path')

const extensionId = /^[a-p]{32}$/
const contextName = /^[a-zA-Z0-9_-]{1,80}$/
function catalog(file) {
  const entries = JSON.parse(fs.readFileSync(file,'utf8'))
  if (!Array.isArray(entries) || entries.some(entry => !entry || !extensionId.test(entry.id) || typeof entry.path !== 'string' || typeof entry.name !== 'string' || typeof entry.enabled !== 'boolean')) throw Error('Invalid extension catalog')
  return entries
}

// Package paths and install preferences are shared. Electron profiles continue
// to own cookies, extension storage, permissions and service workers separately.
class ExtensionLibrary {
  constructor(data) {
    this.data = path.resolve(data)
    this.root = path.join(this.data,'browser-extensions')
    this.file = path.join(this.root,'catalog.json')
    this.entries = []
    fs.mkdirSync(this.root,{recursive:true,mode:0o700})
    try {
      if (fs.existsSync(this.file)) this.entries = catalog(this.file)
      else this.migrate()
      for (const entry of this.entries) this.directory(entry)
    } catch (error) {
      this.entries = []
      this.error = `The shared extension catalog could not be read. Restore its catalog.json or the legacy session catalog from a backup before installing extensions. ${error.message}`
    }
  }
  managed(directory) {
    const relative = path.relative(this.data,path.resolve(directory)).split(path.sep)
    if (relative.includes('..') || path.isAbsolute(relative[0])) return false
    return relative[0] === 'browser-extensions' && ['packages','store'].includes(relative[1]) && relative.length > 2 ||
      ['browser','browser-tor'].includes(relative[0]) && /^[a-f0-9]{16}$/.test(relative[1]) && contextName.test(relative[2]) && relative[3] === 'extensions' && ['packages','store'].includes(relative[4]) && relative.length > 5
  }
  directory(entry) {
    const directory = path.resolve(this.root,entry.path)
    if (!this.managed(directory)) throw Error('Invalid managed extension path.')
    if (fs.existsSync(directory) && !this.managed(fs.realpathSync(directory))) throw Error('Extension package points outside managed storage.')
    return directory
  }
  migrate() {
    const found = new Map()
    for (const profiles of ['browser','browser-tor']) {
      const base = path.join(this.data,profiles)
      if (!fs.existsSync(base)) continue
      for (const project of fs.readdirSync(base,{withFileTypes:true})) {
        if (!project.isDirectory() || !/^[a-f0-9]{16}$/.test(project.name)) continue
        const projectRoot = path.join(base,project.name)
        for (const context of fs.readdirSync(projectRoot,{withFileTypes:true})) {
          if (!context.isDirectory() || !contextName.test(context.name)) continue
          const root = path.join(projectRoot,context.name,'extensions'), file = path.join(root,'catalog.json')
          if (!fs.existsSync(file)) continue
          const modified = fs.statSync(file).mtimeMs
          for (const entry of catalog(file)) {
            const directory = path.resolve(root,entry.path)
            if (!directory.startsWith(root + path.sep)) throw Error('Invalid legacy extension path.')
            const migrated = {...entry,path:path.relative(this.root,directory)}
            this.directory(migrated)
            if (!found.has(entry.id) || found.get(entry.id).modified < modified) found.set(entry.id,{modified,entry:migrated})
          }
        }
      }
    }
    // Keep legacy packages in place: unpacked extension IDs depend on their
    // absolute path. Moving them would orphan existing extension storage.
    this.entries = [...found.values()].map(value => value.entry)
    this.save()
  }
  save() {
    if (this.error) throw Error(this.error)
    fs.writeFileSync(this.file + '.tmp',JSON.stringify(this.entries,null,2),{mode:0o600})
    fs.renameSync(this.file + '.tmp',this.file)
  }
  removalRoot(entry) {
    const directory = this.directory(entry)
    const relative = path.relative(this.data,directory).split(path.sep)
    const index = relative[0] === 'browser-extensions' ? 1 : 4
    return path.join(this.data,...relative.slice(0,index + 2))
  }
}

module.exports = {ExtensionLibrary}
