const { _electron } = require('@playwright/test')
const assert = require('node:assert/strict'), fs = require('node:fs'), os = require('node:os'), path = require('node:path')
async function main() {
  const data = fs.mkdtempSync(path.join(os.tmpdir(), 'awe-browser-agent-'))
  let application
  try {
    const env = { ...process.env, AWE_BROWSER_AGENT_TEST_ROOT: data }; delete env.ELECTRON_RUN_AS_NODE
    application = await _electron.launch({ args: [path.join(__dirname, 'browser-agent-fixture.cjs')], env, chromiumSandbox: true, timeout: 30000 })
    await application.firstWindow()
    const fixture = await application.evaluate(() => ({ url: global.browserAgentFixture.bridge.url, target: global.browserAgentFixture.target }))
    const project = 'aaaaaaaaaaaaaaaa'
    async function command(command, arguments = {}, project_id = project, token = 'isolated-browser-agent-test-secret') {
      const response = await fetch(fixture.url + '/command', { method: 'POST', headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' }, body: JSON.stringify({ project_id, command, arguments }) })
      return { status: response.status, data: await response.json() }
    }
    assert.equal((await command('list', {}, project, 'wrong')).status, 401)
    const first = (await command('create', { context: 'research' })).data
    assert.equal(first.context, 'research')
    assert.equal((await command('navigate', { session_id: first.id, url: fixture.target })).status, 200)
    let snapshot = (await command('snapshot', { session_id: first.id, max_text: 10000 })).data
    assert.equal(snapshot.title, 'AWE browser fixture')
    const name = snapshot.nodes.find(node => node.name === 'Name'), save = snapshot.nodes.find(node => node.name === 'Save')
    assert.ok(name?.ref && save?.ref)
    assert.equal((await command('action', { session_id: first.id, action: 'fill', ref: name.ref, value: 'Agent', expected_url: fixture.target + '/' })).status, 200)
    assert.equal((await command('action', { session_id: first.id, action: 'click', ref: save.ref })).status, 200)
    snapshot = (await command('snapshot', { session_id: first.id })).data
    assert.match(snapshot.text, /Saved Agent/)
    const cookies = (await command('cookies', { session_id: first.id })).data
    assert.ok(cookies.some(cookie => cookie.name === 'agentFixture' && cookie.httpOnly))
    const second = (await command('create', { context: 'research' })).data
    await command('navigate', { session_id: second.id, url: fixture.target })
    assert.ok((await command('cookies', { session_id: second.id })).data.some(cookie => cookie.name === 'agentFixture'))
    const screenshot = await command('screenshot', { session_id: first.id })
    assert.equal(screenshot.status, 200)
    assert.equal(Buffer.from(screenshot.data.content_base64, 'base64').subarray(1, 4).toString(), 'PNG')
    assert.equal((await command('snapshot', { session_id: first.id }, 'bbbbbbbbbbbbbbbb')).status, 404)
    assert.equal((await command('close', { session_id: first.id })).status, 200)
    assert.equal((await command('list')).data.length, 1)
    console.log('Native AWE browser: navigation, snapshots, fill/click, shared session cookies, screenshot, ownership and close passed.')
  } finally {
    await application?.close()
    fs.rmSync(data, { recursive: true, force: true })
  }
}
main().catch(error => { console.error(error); process.exitCode = 1 })
