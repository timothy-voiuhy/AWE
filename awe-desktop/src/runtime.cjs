const { spawn, execFile } = require('node:child_process')
const { promisify } = require('node:util')
const { randomBytes, createHash } = require('node:crypto')
const fs = require('node:fs')
const path = require('node:path')
const exec = promisify(execFile)
class Runtime {
  constructor(root, data, packaged) { Object.assign(this, { root, data, packaged }); this.children = []; this.token = randomBytes(32).toString('hex') }
  child(binary, args, env) {
    const log = fs.openSync(path.join(this.data, 'runtime.log'), 'a', 0o600)
    const child = spawn(binary, args, { cwd: this.root, env, stdio: ['pipe', 'pipe', log], windowsHide: true })
    fs.closeSync(log)
    this.children.push(child)
    child.on('error', error => { this.error = error.message })
    child.on('exit', code => { if (!this.stopping && !this.failureReported && this.onFailure) { this.failureReported = true; this.onFailure?.(`Service exited (${code}). See ${path.join(this.data, 'runtime.log')}`) } })
    return child
  }
  async start(report = () => {}) {
    const status = (progress, stage, label, detail) => report({ progress, stage, label, detail })
    status(8, 0, 'Preparing your workspace', 'Loading your settings and saved sessions.')
    fs.mkdirSync(this.data, { recursive: true })
    const configFile = path.join(this.data, 'runtime.json')
    let config = fs.existsSync(configFile) ? JSON.parse(fs.readFileSync(configFile)) : {}
    let mongo = process.env.AWE_DESKTOP_MONGO_URI || config.mongo_uri
    status(20, 1, 'Checking your tools', 'Connecting to Docker and checking your environment.')
    const info = JSON.parse((await exec('docker', ['info', '--format', '{{json .}}'])).stdout)
    if (info.OSType !== 'linux') throw Error('Docker must use Linux containers')
    const containerArch = ['aarch64', 'arm64'].includes(info.Architecture) ? 'arm64' : 'amd64'
    let dockerHost = process.env.DOCKER_HOST
    if (!dockerHost) { const contexts = JSON.parse((await exec('docker', ['context', 'inspect'])).stdout); dockerHost = contexts[0]?.Endpoints?.docker?.Host }
    status(35, 2, 'Opening your database', 'Connecting your projects to their local database. The first launch can take a little longer.')
    if (!mongo) {
      const name = 'awe-desktop-' + createHash('sha256').update(this.data).digest('hex').slice(0, 12)
      let exists = true
      try { await exec('docker', ['inspect', name]) } catch { exists = false }
      if (!exists) await exec('docker', ['run', '-d', '--name', name, '--label', 'awe.desktop=true', '-p', '127.0.0.1::27017', '-v', name + ':/data/db', 'mongo:7'], { timeout: 300000 })
      else await exec('docker', ['start', name])
      const {stdout} = await exec('docker', ['port', name, '27017/tcp'])
      mongo = 'mongodb://' + stdout.trim().split('\n')[0]
      config = { ...config, container: name }
    } else if (config.container) {
      await exec('docker', ['start', config.container])
      const {stdout} = await exec('docker', ['port', config.container, '27017/tcp'])
      mongo = 'mongodb://' + stdout.trim().split('\n')[0]
    }
    // Only explicitly supplied existing database URIs are persisted; managed
    // Docker port mappings are discovered again on each launch.
    if (process.env.AWE_DESKTOP_MONGO_URI) config.mongo_uri = mongo
    if (process.env.AWE_DESKTOP_SECRET_KEY) config.secret = process.env.AWE_DESKTOP_SECRET_KEY
    if (!config.secret) config.secret = randomBytes(32).toString('hex')
    fs.writeFileSync(configFile, JSON.stringify(config, null, 2), { mode: 0o600 })
    const resource = this.packaged ? path.join(this.root, 'runtime') : this.root
    const python = this.packaged ? path.join(resource, 'python', process.platform === 'win32' ? 'python.exe' : 'bin/python3') : (process.env.AWE_DESKTOP_PYTHON || (fs.existsSync(path.join(this.root, 'awe-backend/.venv', process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python')) ? path.join(this.root, 'awe-backend/.venv', process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python') : (process.platform === 'win32' ? 'python' : 'python3')))
    status(52, 3, 'Preparing your services', 'Getting interactive tools ready for your workspace.')
    const runner = path.join(this.data, `pty-linux-${containerArch}`)
    if (!this.packaged && (!fs.existsSync(runner) || fs.statSync(runner).mtimeMs < fs.statSync(path.join(this.root, 'awe-backend/pty-runner/main.go')).mtimeMs)) {
      await exec('go', ['build', '-o', runner, path.join(this.root, 'awe-backend/pty-runner/main.go')], { env: { ...process.env, GOOS: 'linux', GOARCH: containerArch, CGO_ENABLED: '0' } }).catch(() => { throw Error('Install Go 1.24+ to build the development container PTY helper') })
    }
    this.env = { ...process.env, ...(dockerHost ? { DOCKER_HOST: dockerHost } : {}), PYTHONPATH: [path.join(resource, 'awe-backend'), path.join(resource, 'src')].join(path.delimiter),
      PYTHONUNBUFFERED: '1', AWE_VAULT_DIR: process.env.AWE_DESKTOP_VAULT_DIR || path.join(this.data, 'vault'), AWE_RUNTIME_DIR: this.data, AWE_DESKTOP_TOKEN: this.token,
      AWE_MCP_STORE_PATH: process.env.AWE_MCP_STORE_PATH || path.join(this.data, 'mcp', 'access.sqlite3'),
      AWE_WORKSPACE_DIR: process.env.AWE_DESKTOP_WORKSPACE || path.dirname(this.data),
      AWE_DOCKER_WORKSPACE_DIR: process.env.AWE_DESKTOP_DOCKER_WORKSPACE || process.env.AWE_DESKTOP_WORKSPACE || path.dirname(this.data),
      AWE_AUTH_FILE: process.env.AWE_DESKTOP_AUTH_FILE || path.join(this.data, 'account.json'), AWE_SECRET_KEY: config.secret,
      AWE_MONGO_URI: mongo, AWE_ENVIRONMENT: 'development', AWE_AUTH_ENABLED: 'true', AWE_SECURE_COOKIES: 'false',
      AWE_LEGACY_SRC_DIR: path.join(resource, 'src'), AWE_PROXY_USERNAME: randomBytes(16).toString('hex'), AWE_PROXY_PASSWORD: randomBytes(32).toString('hex'),
      AWE_PROXY_CONTROL_HOST: '127.0.0.1', AWE_PROXY_CONTROL_PORT: '0',
      AWE_PTY_RUNNER_PATH: this.packaged ? path.join(resource, 'pty-runner', `linux-${containerArch}`) : runner,
      ...(this.packaged ? { AWE_DESKTOP_FRONTEND: path.join(this.root, 'frontend'), PLAYWRIGHT_BROWSERS_PATH: path.join(resource, 'browsers') } : {}) }
    status(65, 3, 'Starting your services', 'Bringing your project tools and browser connection online.')
    const backend = this.child(python, ['-m', 'awe_backend.desktop_runtime'], this.env)
    const ready = await new Promise((resolve, reject) => {
      let buffer = ''
      const timer = setTimeout(() => reject(Error('Backend readiness timed out. Check runtime.log and Python dependencies.')), 60000)
      backend.once('error', error => { clearTimeout(timer); reject(error) })
      backend.once('exit', code => { clearTimeout(timer); reject(Error(`Backend exited (${code}). Check runtime.log`)) })
      backend.stdout.on('data', data => {
        buffer += data.toString()
        while (buffer.includes('\n')) {
          const offset = buffer.indexOf('\n'), line = buffer.slice(0, offset); buffer = buffer.slice(offset + 1)
          try {
            const value = JSON.parse(line)
            if (value.event === 'ready') { clearTimeout(timer); resolve(value) }
            else if (value.event === 'startup_error') { clearTimeout(timer); reject(Error(value.message)) }
          } catch { /* Python diagnostics aren't readiness messages. */ }
        }
      })
    })
    status(82, 4, 'Preparing the interface', 'Opening your desktop workspace.')
    this.backend = `http://127.0.0.1:${ready.port}`
    if (this.packaged) this.origin = this.backend
    else {
      const node = process.execPath
      const vite = path.join(this.root, 'awe-frontend/node_modules/vite/bin/vite.js')
      // Electron's executable can run Node with this environment setting.
      const net = require('node:net'); const probe = net.createServer()
      await new Promise(resolve => probe.listen(0, '127.0.0.1', resolve)); const port = probe.address().port
      await new Promise(resolve => probe.close(resolve))
      this.child(node, ['-r', path.join(__dirname, 'parent-watch.cjs'), vite, path.join(this.root, 'awe-frontend'), '--config', path.join(this.root, 'awe-frontend/vite.config.ts'), '--host', '127.0.0.1', '--port', String(port)], { ...this.env, ELECTRON_RUN_AS_NODE: '1', AWE_DESKTOP_BACKEND: this.backend, AWE_DESKTOP_VITE_ROOT: path.join(this.root, 'awe-frontend') })
      this.origin = `http://127.0.0.1:${port}`
    }
    for (let tries = 0; tries < 200; tries++) {
      try { const response = await fetch(this.origin + '/api/v1/health', { headers: { 'X-AWE-Desktop-Token': this.token } }); if (response.ok) { status(100, 5, 'Your workspace is ready', 'Opening AWE. Let’s get started.'); return this } } catch { /* still starting */ }
      await new Promise(resolve => setTimeout(resolve, 100))
    }
    throw Error('Frontend readiness timed out')
  }
  async stop() {
    this.stopping = true
    await this.browserAgent?.stop()
    await Promise.all(this.children.map(child => new Promise(resolve => {
      if (child.exitCode !== null) return resolve()
      child.once('exit', resolve)
      child.stdin?.end()
      child.kill()
      const timer = setTimeout(() => {
        if (process.platform === 'win32') execFile('taskkill', ['/PID', String(child.pid), '/T', '/F'])
        else child.kill('SIGKILL')
        resolve()
      }, 5000); timer.unref()
    })))
  }
}
module.exports = { Runtime }
