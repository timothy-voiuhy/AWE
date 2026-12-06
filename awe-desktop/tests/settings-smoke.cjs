const { _electron, expect } = require('@playwright/test')
const fs = require('node:fs/promises'), path = require('node:path'), os = require('node:os'), assert = require('node:assert/strict')
async function main() {
 const data = await fs.mkdtemp(path.join(os.tmpdir(), 'awe-settings-native-')); let app
 async function launch() { const env = { ...process.env, AWE_SETTINGS_TEST_ROOT: data }; delete env.ELECTRON_RUN_AS_NODE; app = await _electron.launch({ args: [path.join(__dirname, 'settings-fixture.cjs')], env, chromiumSandbox: true, timeout: 60000 }); app.process().stderr.on('data', chunk => { if (String(chunk).includes('Error')) process.stderr.write(chunk) }); const page = await app.firstWindow(); page.setDefaultTimeout(20000); page.on('pageerror', error => console.error('Settings fixture page:', error.message)); await page.getByLabel('Theme', { exact: true }).waitFor(); return page }
 try {
  let page = await launch(); const firstOrigin = new URL(page.url()).origin
  await page.getByLabel('Theme', { exact: true }).selectOption('light'); await page.getByLabel('Interface scale', { exact: true }).fill('125'); await page.getByLabel('Code and terminal font', { exact: true }).selectOption('courier'); await page.getByRole('button', { name: 'Save changes', exact: true }).click(); await expect(page.getByRole('button', { name: 'Save changes', exact: true })).toBeDisabled()
  await page.getByRole('link', { name: 'Embedded browser', exact: true }).click()
  await page.getByLabel('Paste user agents', { exact: true }).fill('AWE settings smoke/1\nAWE settings smoke/2'); await page.getByRole('button', { name: 'Add to list', exact: true }).click(); await page.getByRole('radio', { name: 'AWE settings smoke/2', exact: true }).check()
  await page.getByLabel('New tab page', { exact: true }).fill(firstOrigin + '/probe'); await page.getByLabel('Default session for new tabs', { exact: true }).fill('research'); await page.getByLabel('Default website zoom', { exact: true }).fill('150'); await page.getByLabel('Allow website JavaScript', { exact: true }).uncheck(); await page.getByLabel('Check spelling on websites', { exact: true }).uncheck(); await page.getByLabel('Website pop-ups and new windows', { exact: true }).selectOption('block'); await page.getByRole('button', { name: 'Save changes', exact: true }).click(); await expect(page.getByRole('button', { name: 'Save changes', exact: true })).toBeDisabled()
  const result = await app.evaluate(async () => {
   const { tabs, window } = globalThis.aweSettingsFixture
   const row = await tabs.create('0000000000000001'), view = await tabs.view(row)
   await view.webContents.loadURL(row.url)
   const bounds = await window.webContents.executeJavaScript('(() => { const r = document.querySelector(".app-settings-content").getBoundingClientRect(); return { x: Math.round(r.x), y: Math.round(r.y), width: Math.round(r.width), height: Math.round(r.height) } })()')
   await tabs.show('0000000000000001', row.id, bounds)
   const placed = view.getBounds(), size = window.getContentSize()
   const prefs = view.webContents.getLastWebPreferences()
   return { fits: placed.x >= 0 && placed.y >= 0 && placed.x + placed.width <= size[0] + 1 && placed.y + placed.height <= size[1] + 1, userAgent: view.webContents.getUserAgent(), requestUserAgent: globalThis.aweSettingsFixture.probeUserAgent, context: row.context, zoom: view.webContents.getZoomFactor(), title: view.webContents.getTitle(), spellcheck: view.webContents.session.isSpellCheckerEnabled(), javascript: prefs.javascript, sandbox: prefs.sandbox, contextIsolation: prefs.contextIsolation, nodeIntegration: prefs.nodeIntegration, webSecurity: prefs.webSecurity }
  })
  assert.equal(result.fits, true); assert.equal(result.context, 'research'); assert.ok(Math.abs(result.zoom - 1.5) < .001); assert.equal(result.title, 'JavaScript did not run'); assert.equal(result.spellcheck, false); assert.equal(result.javascript, false); assert.equal(result.sandbox, true); assert.equal(result.contextIsolation, true); assert.equal(result.nodeIntegration, false); assert.equal(result.webSecurity, true)
  assert.equal(result.userAgent, 'AWE settings smoke/2'); assert.equal(result.requestUserAgent, 'AWE settings smoke/2')
  const projectAgents = await app.evaluate(async () => {
   const fixture = globalThis.aweSettingsFixture, tabs = fixture.tabs, origin = new URL(fixture.window.webContents.getURL()).origin, observed = {}
   for (const [project, agent] of [['0000000000000002', 'Project Alpha/1'], ['0000000000000003', 'Project Beta/1'], ['0000000000000004', null], ['0000000000000005', '']]) {
    await tabs.api(`/projects/${project}/settings`, 'PUT', { browser_user_agent: agent })
    const row = await tabs.create(project), view = await tabs.view(row)
    await view.webContents.loadURL(origin + '/probe')
    observed[project] = { agent: view.webContents.getUserAgent(), header: fixture.probeUserAgent }
   }
   const alpha = '0000000000000002', view = await tabs.view(tabs.list(alpha)[0])
   await tabs.api(`/projects/${alpha}/settings`, 'PUT', { browser_user_agent: null }); await tabs.refreshProjectSettings(alpha)
   await view.webContents.loadURL(origin + '/probe'); observed.inheritedAfterChange = fixture.probeUserAgent
   await tabs.api(`/projects/${alpha}/settings`, 'PUT', { browser_user_agent: 'Project Alpha/1' }); await tabs.refreshProjectSettings(alpha)
   return observed
  })
  assert.deepEqual(projectAgents['0000000000000002'], { agent: 'Project Alpha/1', header: 'Project Alpha/1' })
  assert.deepEqual(projectAgents['0000000000000003'], { agent: 'Project Beta/1', header: 'Project Beta/1' })
  assert.deepEqual(projectAgents['0000000000000004'], { agent: 'AWE settings smoke/2', header: 'AWE settings smoke/2' })
  assert.equal(projectAgents['0000000000000005'].agent, projectAgents['0000000000000005'].header); assert.notEqual(projectAgents['0000000000000005'].header, 'AWE settings smoke/2')
  assert.equal(projectAgents.inheritedAfterChange, 'AWE settings smoke/2')
  await app.close(); app = null
  page = await launch(); assert.notEqual(new URL(page.url()).origin, firstOrigin)
  await expect(page.getByLabel('Theme', { exact: true })).toHaveValue('light'); await expect(page.getByLabel('Code and terminal font', { exact: true })).toHaveValue('courier')
  await page.getByRole('link', { name: 'Embedded browser', exact: true }).click(); await expect(page.getByLabel('Default session for new tabs', { exact: true })).toHaveValue('research'); await expect(page.getByLabel('Default website zoom', { exact: true })).toHaveValue('150')
  await expect(page.getByLabel('Allow website JavaScript', { exact: true })).not.toBeChecked()
  await expect(page.getByRole('radio', { name: 'AWE settings smoke/2', exact: true })).toBeChecked(); await expect(page.getByRole('list', { name: 'Saved user agents', exact: true }).locator('li')).toHaveCount(2)
  const restoredAgents = await app.evaluate(async () => {
   const fixture = globalThis.aweSettingsFixture, observed = {}, origin = new URL(fixture.window.webContents.getURL()).origin
   for (const project of ['0000000000000002', '0000000000000003']) {
    const row = fixture.tabs.list(project)[0], view = await fixture.tabs.view(row)
    await view.webContents.loadURL(origin + '/probe'); observed[project] = fixture.probeUserAgent
   }
   return observed
  })
  assert.deepEqual(restoredAgents, { '0000000000000002': 'Project Alpha/1', '0000000000000003': 'Project Beta/1' })
  console.log('Native app settings and project user agents survive restart; real requests retain separate project overrides, inherited app defaults and explicit Chromium defaults.')
 } finally { if (app) { const child = app.process(), timer = setTimeout(() => child.kill('SIGKILL'), 5000); try { await app.close() } finally { clearTimeout(timer) } } await fs.rm(data, { recursive: true, force: true }) }
}
main().catch(error => { console.error(error); process.exitCode = 1 })
