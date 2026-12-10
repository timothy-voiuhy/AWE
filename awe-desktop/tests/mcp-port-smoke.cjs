// Exercise the real desktop sidecars without requiring a display or packaging.
const assert = require('node:assert/strict')
const fs = require('node:fs'), os = require('node:os'), path = require('node:path'), net = require('node:net')
const { createHash } = require('node:crypto')
const { execFileSync } = require('node:child_process')
const { Runtime } = require('../src/runtime.cjs')

async function main() {
  const root = path.resolve(__dirname, '../..')
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'awe-mcp-port-'))
  const data = path.join(workspace, '.awe-desktop')
  const port = Number(process.env.AWE_DESKTOP_PORT || 33153)
  process.env.AWE_DESKTOP_WORKSPACE = workspace
  const endpoint = `http://127.0.0.1:${port}/api/v1/mcp`
  let runtime, blocker, cookies = '', csrf = '', success = false
  const start = async () => {
    runtime = new Runtime(root, data, false)
    await runtime.start()
    assert.equal(runtime.backend, `http://127.0.0.1:${port}`)
  }
  const api = async (route, body, method = body ? 'POST' : 'GET') => {
    const response = await fetch(runtime.backend + '/api/v1' + route, {
      method, headers: { 'X-AWE-Desktop-Token': runtime.token, Cookie: cookies, 'X-AWE-CSRF': csrf, 'Content-Type': 'application/json' },
      ...(body ? { body: JSON.stringify(body) } : {}),
    })
    const updated = response.headers.getSetCookie()
    if (updated.length) cookies = updated.map(cookie => cookie.split(';')[0]).join('; ')
    assert.ok(response.ok, `Desktop API ${route} returned ${response.status}`)
    return response.status === 204 ? null : response.json()
  }
  const rpc = async (token, method, params = {}) => {
    const response = await fetch(endpoint, {
      method: 'POST', headers: { Authorization: `Bearer ${token}`, Accept: 'application/json, text/event-stream', 'Content-Type': 'application/json', 'Mcp-Protocol-Version': '2025-11-25' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    })
    assert.equal(response.status, 200)
    const value = await response.json()
    assert.equal(value.error, undefined)
    return value.result
  }
  try {
    await start()
    const setup = await api('/auth/setup', { username: 'mcp-port-fixture', password: 'mcp-port-smoke-password' })
    csrf = setup.csrf_token
    const overview = await api('/integrations/mcp')
    assert.equal(overview.endpoint, endpoint)
    assert.equal(overview.enabled, false)
    await api('/integrations/mcp/configuration', { ...overview.configuration, enabled: true }, 'PUT')
    const credential = await api('/integrations/mcp/tokens', { name: 'Restart test', modules: ['notebook'], projects: [], permissions: ['read'], ttl_days: 1 })
    assert.equal((await rpc(credential.token, 'initialize', { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'port-smoke', version: '1' } })).serverInfo.name, 'awe')
    await runtime.stop()
    await start()
    assert.equal((await api('/integrations/mcp')).endpoint, endpoint)
    assert.ok((await rpc(credential.token, 'tools/list')).tools.some(tool => tool.name === 'awe.notebook.index'))
    await runtime.stop()
    blocker = net.createServer()
    await new Promise((resolve, reject) => { blocker.once('error', reject); blocker.listen(port, '127.0.0.1', resolve) })
    runtime = new Runtime(root, data, false)
    await assert.rejects(runtime.start(), error => error.message.includes(`127.0.0.1:${port}`) && error.message.includes('AWE_DESKTOP_PORT'))
    success = true
    console.log(`PASS: fixed port ${port}, direct MCP endpoint, authenticated MCP, persisted token across restart, and visible port-conflict error`)
  } finally {
    await runtime?.stop()
    if (blocker?.listening) await new Promise(resolve => blocker.close(resolve))
    const name = 'awe-desktop-' + createHash('sha256').update(data).digest('hex').slice(0, 12)
    try { execFileSync('docker', ['rm', '-f', name], { stdio: 'ignore' }); execFileSync('docker', ['volume', 'rm', name], { stdio: 'ignore' }) } catch { /* Startup may not have created a database. */ }
    if (success) fs.rmSync(workspace, { recursive: true, force: true })
    else console.error('MCP port smoke diagnostics:', workspace)
  }
}
main().catch(error => { console.error(error); process.exitCode = 1 })
