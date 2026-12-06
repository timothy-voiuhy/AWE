const fs = require('node:fs')
const path = require('node:path')
const {createHash,verify} = require('node:crypto')

function protobufFields(buffer) {
  let offset = 0
  const fields = new Map()
  function integer() {
    let value = 0, shift = 0
    while (offset < buffer.length && shift <= 28) { const byte = buffer[offset++]; value += (byte & 127) * 2 ** shift; if (!(byte & 128)) return value; shift += 7 }
    throw Error('Invalid CRX metadata.')
  }
  while (offset < buffer.length) {
    const tag = integer(), field = Math.floor(tag / 8), wire = tag & 7
    if (wire === 2) {
      const length = integer(), end = offset + length
      if (end > buffer.length) throw Error('Invalid CRX metadata length.')
      if (!fields.has(field)) fields.set(field,[])
      fields.get(field).push(buffer.subarray(offset,end)); offset = end
    } else if (wire === 0) integer()
    else if (wire === 1) offset += 8
    else if (wire === 5) offset += 4
    else throw Error('Invalid CRX metadata field.')
    if (offset > buffer.length) throw Error('Invalid CRX metadata length.')
  }
  return fields
}

function crxContents(buffer) {
  if (buffer.subarray(0,4).toString() !== 'Cr24') return {zip:buffer}
  if (buffer.length < 16) throw Error('Invalid CRX header.')
  const version = buffer.readUInt32LE(4)
  let key, signature, zip, signed
  if (version === 2) {
    const keyEnd = 16 + buffer.readUInt32LE(8), end = keyEnd + buffer.readUInt32LE(12)
    if (end >= buffer.length) throw Error('Invalid CRX archive.')
    key = buffer.subarray(16,keyEnd); signature = buffer.subarray(keyEnd,end); zip = buffer.subarray(end); signed = zip
  } else if (version === 3) {
    const end = 12 + buffer.readUInt32LE(8)
    if (end >= buffer.length) throw Error('Invalid CRX archive.')
    const fields = protobufFields(buffer.subarray(12,end)), header = fields.get(10000)?.[0]
    if (!header) throw Error('The CRX archive has no signed header.')
    const id = protobufFields(header).get(1)?.[0]
    if (!id || id.length !== 16) throw Error('Invalid CRX extension identity.')
    for (const proof of [...(fields.get(2) || []),...(fields.get(3) || [])]) {
      const values = protobufFields(proof), candidate = values.get(1)?.[0]
      if (candidate && createHash('sha256').update(candidate).digest().subarray(0,16).equals(id)) { key = candidate; signature = values.get(2)?.[0]; break }
    }
    if (!key || !signature) throw Error('The CRX signing key does not match its extension ID.')
    zip = buffer.subarray(end)
    const size = Buffer.alloc(4); size.writeUInt32LE(header.length)
    signed = Buffer.concat([Buffer.from('CRX3 SignedData\0'),size,header,zip])
  } else throw Error('Unsupported CRX format. Use a CRX2, CRX3, or ZIP archive.')
  if (!verify(version === 2 ? 'sha1' : 'sha256',signed,{key,format:'der',type:'spki'},signature)) throw Error('The CRX archive signature is invalid.')
  return {zip,key:key.toString('base64')}
}

function storeId(value) {
  if (typeof value !== 'string') throw Error('Enter a Chrome Web Store URL or extension ID.')
  const text = value.trim()
  if (/^[a-p]{32}$/.test(text)) return text
  try {
    const url = new URL(text)
    if (url.protocol === 'https:' && ['chromewebstore.google.com','chrome.google.com'].includes(url.hostname)) {
      const id = url.pathname.split('/').filter(Boolean).at(-1)
      if (/^[a-p]{32}$/.test(id)) return id
    }
  } catch { /* Show the same actionable error for malformed URLs. */ }
  throw Error('Enter a Chrome Web Store URL or a 32-character extension ID.')
}

function manifestAt(directory) {
  const manifest = JSON.parse(fs.readFileSync(path.join(directory, 'manifest.json'), 'utf8'))
  if (![2,3].includes(manifest.manifest_version) || typeof manifest.name !== 'string' || !manifest.name || typeof manifest.version !== 'string') throw Error('This folder does not contain a valid Chrome extension manifest.')
  return manifest
}

function resourcePath(directory, resource) {
  if (typeof resource !== 'string' || !resource || resource.includes('\\') || path.isAbsolute(resource)) throw Error('Invalid extension resource path.')
  const root = fs.realpathSync(directory), file = path.resolve(root, resource)
  if (!file.startsWith(root + path.sep)) throw Error('Extension resources must stay inside the extension folder.')
  const resolved = fs.realpathSync(file)
  if (!resolved.startsWith(root + path.sep)) throw Error('Extension resource points outside the extension folder.')
  return resolved
}

async function copyDirectory(source, destination) {
  manifestAt(source)
  async function verify(directory) {
    for (const entry of await fs.promises.readdir(directory, {withFileTypes:true})) {
      if (entry.isSymbolicLink()) throw Error('Extension folders cannot contain symbolic links. Choose a built extension folder.')
      if (entry.isDirectory()) await verify(path.join(directory, entry.name))
    }
  }
  await verify(source)
  await fs.promises.cp(source, destination, {recursive:true, errorOnExist:true, force:false})
}

function unpackArchive(file, destination) {
  const AdmZip = require('adm-zip')
  if (fs.statSync(file).size > 64 * 1024 * 1024) throw Error('Extension archives must be smaller than 64 MB.')
  const contents = crxContents(fs.readFileSync(file))
  const archive = new AdmZip(contents.zip), entries = archive.getEntries()
  if (entries.length > 20000 || entries.reduce((total, entry) => total + entry.header.size, 0) > 256 * 1024 * 1024) throw Error('The extension archive is too large to extract.')
  for (const entry of entries) {
    const name = entry.entryName.replaceAll('\\','/')
    if (name.startsWith('/') || /^[a-z]:/i.test(name) || name.split('/').includes('..') || ((entry.header.attr >>> 16) & 0o170000) === 0o120000) throw Error('The extension archive contains an unsafe file path.')
    const target = path.join(destination, name)
    if (entry.isDirectory) fs.mkdirSync(target, {recursive:true})
    else { fs.mkdirSync(path.dirname(target), {recursive:true}); fs.writeFileSync(target, entry.getData(), {mode:0o600}) }
  }
  function finish(directory) {
    const manifest = manifestAt(directory)
    if (contents.key) fs.writeFileSync(path.join(directory,'manifest.json'),JSON.stringify({...manifest,key:contents.key},null,2),{mode:0o600})
    return directory
  }
  if (fs.existsSync(path.join(destination,'manifest.json'))) return finish(destination)
  const folders = fs.readdirSync(destination, {withFileTypes:true}).filter(entry => entry.isDirectory() && fs.existsSync(path.join(destination,entry.name,'manifest.json')))
  if (folders.length !== 1) throw Error('The archive must contain one Chrome extension with a manifest.json file.')
  const directory = path.join(destination, folders[0].name)
  return finish(directory)
}

module.exports = {storeId, manifestAt, resourcePath, copyDirectory, unpackArchive}
