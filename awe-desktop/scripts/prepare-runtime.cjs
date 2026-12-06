// Explicit packaging-only step. Never imported by the development runtime.
const { execFileSync } = require('node:child_process')
const { createHash } = require('node:crypto')
const fs = require('node:fs'), path = require('node:path')
async function main() {
  const triples = { 'linux-x64': 'x86_64-unknown-linux-gnu', 'linux-arm64': 'aarch64-unknown-linux-gnu', 'darwin-x64': 'x86_64-apple-darwin', 'darwin-arm64': 'aarch64-apple-darwin', 'win32-x64': 'x86_64-pc-windows-msvc', 'win32-arm64': 'aarch64-pc-windows-msvc' }
  const target = `${process.platform}-${process.arch}`, triple = triples[target]
  if (!triple) throw Error(`Unsupported packaging host: ${target}`)
  const directory = path.resolve(__dirname, '../runtime'); fs.mkdirSync(directory, { recursive: true })
  const release = process.env.AWE_PYTHON_RELEASE
  const response = await fetch('https://api.github.com/repos/astral-sh/python-build-standalone/releases/' + (release ? `tags/${release}` : 'latest'))
  if (!response.ok) throw Error(`Python release metadata failed: ${response.status}`)
  const metadata = await response.json()
  const asset = metadata.assets.find(a => a.name.startsWith('cpython-3.12.') && a.name.includes(triple) && a.name.includes('install_only_stripped') && a.name.endsWith('.tar.gz'))
  if (!asset || !asset.digest?.startsWith('sha256:')) throw Error('No checksummed standalone Python asset for ' + target)
  const download = await fetch(asset.browser_download_url)
  if (!download.ok) throw Error('Python download failed')
  const bytes = Buffer.from(await download.arrayBuffer()), sha = createHash('sha256').update(bytes).digest('hex')
  if (`sha256:${sha}` !== asset.digest) throw Error('Python distribution checksum mismatch')
  const archive = path.join(directory, 'python.tar.gz'); fs.writeFileSync(archive, bytes)
  execFileSync('tar', ['-xzf', archive, '-C', directory], { stdio: 'inherit' }); fs.unlinkSync(archive)
  const python = path.join(directory, 'python', process.platform === 'win32' ? 'python.exe' : 'bin/python3')
  execFileSync(python, ['-m', 'ensurepip'], { stdio: 'inherit' })
  execFileSync(python, ['-m', 'pip', 'install', path.resolve(__dirname, '../../awe-backend')], { stdio: 'inherit' })
  execFileSync(python, ['-m', 'playwright', 'install', 'chromium'], { stdio: 'inherit', env: { ...process.env, PLAYWRIGHT_BROWSERS_PATH: path.join(directory, 'browsers') } })
  fs.writeFileSync(path.join(directory, 'python-dependencies.txt'), execFileSync(python, ['-m', 'pip', 'freeze']))
  fs.writeFileSync(path.join(directory, 'runtime-lock.json'), JSON.stringify({ target, release: metadata.tag_name, asset: asset.name, sha256: sha }, null, 2))
  // Preserve the Python distribution's licenses and dependency package metadata.
}
if (require.main === module) main().catch(error => { console.error(error); process.exitCode = 1 })
module.exports = { main }
