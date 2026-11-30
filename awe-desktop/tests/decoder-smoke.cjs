const { _electron, expect } = require('@playwright/test')
const fs = require('node:fs/promises'), path = require('node:path'), os = require('node:os'), assert = require('node:assert/strict')
async function main() {
 const data = await fs.mkdtemp(path.join(os.tmpdir(), 'awe-decoder-native-'))
 let app
 async function launch() {
  const env = { ...process.env, AWE_DECODER_TEST_ROOT: data }; delete env.ELECTRON_RUN_AS_NODE
  app = await _electron.launch({ args: [path.join(__dirname, 'decoder-fixture.cjs')], env, chromiumSandbox: true, timeout: 60000 })
  const page = await app.firstWindow(); await page.getByLabel('Decoder input', { exact: true }).waitFor(); return page
 }
 try {
  let page = await launch(), firstOrigin = new URL(page.url()).origin
  await page.getByLabel('Decoder input', { exact: true }).fill('native%2520restart%2520data')
  await page.getByRole('combobox', { name: 'Preset or saved recipe', exact: true }).selectOption('double-url-decode')
  await expect(page.getByLabel('Decoder output', { exact: true })).toHaveValue('native restart data')
  await expect(page.getByRole('status').filter({ hasText: 'Saved locally' })).toBeVisible()
  await app.close(); app = null
  page = await launch()
  const secondOrigin = new URL(page.url()).origin
  assert.notEqual(firstOrigin, secondOrigin, 'The fixture must use a different origin after restarting')
  await expect(page.getByLabel('Decoder input', { exact: true })).toHaveValue('native%2520restart%2520data')
  await expect(page.getByLabel('Repeat step 1', { exact: true })).toHaveValue('2')
  await expect(page.getByLabel('Decoder output', { exact: true })).toHaveValue('native restart data')
  await page.goto(secondOrigin + '/projects/two/decoder')
  await expect(page.getByLabel('Decoder input', { exact: true })).toHaveValue('')
  await page.goto(secondOrigin + '/projects/one/decoder')
  await expect(page.getByLabel('Decoder input', { exact: true })).toHaveValue('native%2520restart%2520data')
  await page.getByLabel('Decoder input', { exact: true }).fill('last%2520edit')
  await app.close(); app = null
  const { DecoderWorkspaces } = require('../src/decoder-workspaces.cjs')
  const saved = await new DecoderWorkspaces(path.join(data, 'decoder-workspaces')).get('awe-decoder:v1:one')
  assert.equal(saved.buffers[0].input, 'last%2520edit')
  console.log('Native Electron Decoder persistence passed across changing origins, a full restart, project navigation, and immediate-close flushing.')
 } finally { await app?.close(); await fs.rm(data, { recursive: true, force: true }) }
}
main().catch(error => { console.error(error); process.exitCode = 1 })
