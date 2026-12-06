import { test, expect, type Page } from '@playwright/test'
import { readFileSync } from 'node:fs'
const schema = JSON.parse(readFileSync(new URL('../../awe-desktop/src/settings-schema.json', import.meta.url), 'utf8')) as Record<string, Record<string, { default: unknown }>>
import { readFile } from 'node:fs/promises'
const defaults = () => ({ version: 1, ...Object.fromEntries(Object.entries(schema).map(([group, fields]) => [group, Object.fromEntries(Object.entries(fields).map(([key, field]) => [key, field.default]))])) })
async function fixtures(page: Page, native = false) {
 if (native) await page.addInitScript(() => {
  window.aweDesktop = {
   getPreference: key => key === 'awe-settings:v1' ? JSON.parse(localStorage.getItem('fixture-settings') || 'null') || undefined : undefined,
   saveAppSettings: async value => { if (localStorage.getItem('fixture-settings-failure')) throw Error('Disk unavailable'); localStorage.setItem('fixture-settings', JSON.stringify(value)); return { saved: true } },
   chooseDownloadDirectory: async () => '/tmp/awe-downloads', clearBrowserPermissions: async () => { localStorage.setItem('fixture-permissions-cleared', 'yes'); return { cleared: true } },
   invoke: async <T,>() => undefined as T, subscribe: () => () => {},
  }
 })
 const project = { id: 'settings', name: 'Settings fixture', target: 'https://example.test', created_at: '2026-12-03T00:00:00Z', updated_at: '2026-12-03T00:00:00Z' }
 const capture = { id: 'capture', host: 'example.test', path: '/api', method: 'POST', status_code: 200, timestamp: '2026-12-03T10:00:00Z', request: { method: 'POST', url: 'https://example.test/api', headers: { 'Content-Type': 'application/json' }, body: '{"name":"original","count":1}' }, response: { status_code: 200, reason: 'OK', headers: { 'Content-Type': 'application/json' }, body: '{"ok":true}' } }
 await page.route('**/api/v1/**', route => {
  const path = new URL(route.request().url()).pathname.replace('/api/v1', '')
  const json = path === '/auth/setup-status' ? { configured: true } : path === '/auth/session' ? { username: 'fixture' } : path === '/projects' ? [project] : path === '/projects/settings' ? project : path.endsWith('/scope') ? { entries: [], include_subdomains: true } : path.endsWith('/traffic') ? [capture] : path.includes('/traffic/') ? capture : []
  return route.fulfill({ json })
 })
}
const save = (page: Page) => page.getByRole('button', { name: 'Save changes', exact: true })

test('global appearance preferences apply, scale to the viewport, and survive navigation and reload', async ({ page }) => {
 await fixtures(page); await page.setViewportSize({ width: 1440, height: 950 }); await page.goto('/settings/appearance')
 await expect(page.getByRole('heading', { name: 'Settings', exact: true })).toBeVisible()
 await expect(page.locator('.primary-nav > a[title="Settings"]')).toHaveClass('active')
 await page.getByLabel('Theme', { exact: true }).selectOption('light'); await page.getByLabel('Accent color', { exact: true }).selectOption('teal')
 await page.getByLabel('Interface font', { exact: true }).selectOption('system'); await page.getByLabel('Interface scale', { exact: true }).fill('125'); await save(page).click()
 await expect(page.locator('html')).toHaveAttribute('data-awe-theme', 'light')
 expect(await page.locator('body').evaluate(element => getComputedStyle(element).backgroundColor)).toBe('rgb(244, 247, 251)')
 const bounds = await page.locator('main').boundingBox(); expect(bounds!.y + bounds!.height).toBeLessThanOrEqual(952)
 expect(await page.locator('main').evaluate(element => element.scrollWidth - element.clientWidth)).toBeLessThanOrEqual(2)
 await page.getByRole('link', { name: 'Editors', exact: true }).click(); await expect(page.locator('html')).toHaveAttribute('data-awe-theme', 'light')
 await page.reload(); await expect(page.locator('html')).toHaveAttribute('data-awe-theme', 'light')
 await page.getByRole('link', { name: 'Appearance', exact: true }).click(); await expect(page.getByLabel('Interface scale', { exact: true })).toHaveValue('125')
 await page.screenshot({ path: '/tmp/awe-settings-light.png' })
})

test('editor defaults control shared messages without changing their original content', async ({ page }) => {
 await fixtures(page); await page.goto('/settings/editor')
 await page.getByLabel('Editor font size', { exact: true }).fill('16')
 await page.getByLabel('Wrap long lines by default', { exact: true }).uncheck(); await page.getByLabel('Show message line numbers', { exact: true }).uncheck(); await page.getByLabel('Pretty-print message bodies by default', { exact: true }).uncheck(); await page.getByLabel('Indentation', { exact: true }).selectOption('4')
 await save(page).click(); await expect(save(page)).toBeDisabled()
 expect(await page.evaluate(() => JSON.parse(localStorage.getItem('awe-settings:v1') || '{}').editor)).toMatchObject({ wrap: false, lineNumbers: false, pretty: false, tabSize: 4, fontSize: 16 })
 await page.goto('/settings/appearance'); await page.getByLabel('Interface scale', { exact: true }).fill('125'); await save(page).click(); await expect(save(page)).toBeDisabled()
 await page.goto('/projects/settings/history')
 const request = page.getByRole('region', { name: 'Request viewer', exact: true })
 await expect(request.getByRole('button', { name: 'Wrap', exact: true })).toHaveAttribute('aria-pressed', 'false')
 await expect(request.getByRole('button', { name: 'Raw', exact: true })).toHaveAttribute('aria-pressed', 'true')
 await expect(request.locator('.cm-lineNumbers')).toHaveCount(0)
 await expect(request.locator('.cm-content')).toContainText('{"name":"original","count":1}')
 expect(await request.locator('.cm-scroller').evaluate(element => getComputedStyle(element).fontSize)).toBe('16px')
 const trigger = request.getByLabel('Request options', { exact: true }); await trigger.click()
 const panel = page.locator('.page-options-floating'), anchor = (await trigger.boundingBox())!, menu = (await panel.boundingBox())!
 expect(Math.abs(menu.x + menu.width - anchor.x - anchor.width)).toBeLessThan(3)
 await trigger.click()
 const content = request.locator('.cm-content'); await content.click(); await page.keyboard.press('ControlOrMeta+a')
 const box = (await content.boundingBox())!, point = { x: box.x + 30, y: box.y + 24 }
 await page.mouse.click(point.x, point.y, { button: 'right' })
 const contextMenu = page.getByRole('menu', { name: 'Message actions', exact: true }); await expect(contextMenu).toBeVisible()
 const positioned = (await contextMenu.boundingBox())!; expect(Math.abs(positioned.x - point.x)).toBeLessThan(3)

})

test('native browser settings save with acknowledgement and failed saves retain the last applied settings', async ({ page }) => {
 await fixtures(page, true); await page.goto('/settings/browser')
 await page.getByLabel('New tab page', { exact: true }).fill('https://example.test/')
 await page.getByLabel('Default session for new tabs', { exact: true }).fill('research')
 await page.getByLabel('Default website zoom', { exact: true }).fill('150')
 await page.getByLabel('Website pop-ups and new windows', { exact: true }).selectOption('block')
 await page.getByRole('button', { name: 'Browse…', exact: true }).click(); await expect(page.getByLabel('Download folder', { exact: true })).toHaveValue('/tmp/awe-downloads')
 await save(page).click(); await expect(save(page)).toBeDisabled(); await page.reload()
 await expect(page.getByLabel('Default session for new tabs', { exact: true })).toHaveValue('research')
 await page.getByRole('button', { name: 'Clear temporary permission grants' }).click()
 expect(await page.evaluate(() => localStorage.getItem('fixture-permissions-cleared'))).toBe('yes')
 await page.evaluate(() => localStorage.setItem('fixture-settings-failure', 'yes'))
 await page.getByRole('link', { name: 'Appearance', exact: true }).click(); await page.getByLabel('Theme', { exact: true }).selectOption('light'); await save(page).click()
 await expect(page.getByRole('alert')).toContainText('Disk unavailable'); await expect(page.locator('html')).toHaveAttribute('data-awe-theme', 'dark')
 await page.getByRole('button', { name: 'Discard', exact: true }).click(); await expect(page.getByLabel('Theme', { exact: true })).toHaveValue('dark')
})

test('search, validated imports, exports, reset and mobile settings keep drafts reviewable', async ({ page }) => {
 await fixtures(page); await page.setViewportSize({ width: 390, height: 844 }); await page.goto('/settings/appearance')
 await page.getByLabel('Theme', { exact: true }).selectOption('midnight')
 await page.getByRole('link', { name: 'Editors', exact: true }).click(); await expect(save(page)).toBeEnabled()
 await page.getByRole('link', { name: 'Appearance', exact: true }).click(); await expect(page.getByLabel('Theme', { exact: true })).toHaveValue('midnight')
 await page.getByLabel('Search settings', { exact: true }).fill('scrollback'); await expect(page.getByLabel('Terminal scrollback', { exact: true })).toBeVisible()
 await page.getByRole('button', { name: 'Clear search', exact: true }).click(); await page.getByRole('link', { name: 'Import & export', exact: true }).click()
 const settings = defaults(); (settings.appearance as Record<string, unknown>).theme = 'contrast'
 await page.getByLabel('Import preferences file').setInputFiles({ name: 'settings.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(settings)) })
 await expect(page.getByText('Preferences imported into the form. Save changes to apply them.')).toBeVisible(); await save(page).click()
 await expect(page.locator('html')).toHaveAttribute('data-awe-theme', 'contrast')
 const before = await page.evaluate(() => localStorage.getItem('awe-settings:v1'))
 await page.getByLabel('Import preferences file').setInputFiles({ name: 'bad.json', mimeType: 'application/json', buffer: Buffer.from('{"version":9}') })
 await expect(page.getByRole('alert')).toContainText('Import failed'); expect(await page.evaluate(() => localStorage.getItem('awe-settings:v1'))).toBe(before)
 const download = page.waitForEvent('download'); await page.locator('.app-settings-data-card').getByRole('button', { name: 'Export preferences', exact: true }).click(); const file = await download
 expect(JSON.parse(await readFile((await file.path())!, 'utf8')).appearance.theme).toBe('contrast')
 await page.locator('.app-settings-data-card').getByRole('button', { name: 'Restore all defaults', exact: true }).click(); await expect(save(page)).toBeEnabled(); await save(page).click(); await expect(page.locator('html')).toHaveAttribute('data-awe-theme', 'dark')
 expect(await page.locator('main').evaluate(element => element.scrollWidth - element.clientWidth)).toBeLessThanOrEqual(2)
 await page.screenshot({ path: '/tmp/awe-settings-mobile.png' })
})

test('system theme follows OS changes and workspace preferences persist', async ({ page }) => {
 await fixtures(page); await page.emulateMedia({ colorScheme: 'light' }); await page.goto('/settings/appearance')
 await page.getByLabel('Theme', { exact: true }).selectOption('system'); await page.getByLabel('Animations', { exact: true }).selectOption('reduce'); await save(page).click(); await expect(save(page)).toBeDisabled()
 await expect(page.locator('html')).toHaveAttribute('data-awe-theme', 'light'); await expect(page.locator('html')).toHaveAttribute('data-awe-motion', 'reduce')
 await page.emulateMedia({ colorScheme: 'dark' }); await expect(page.locator('html')).toHaveAttribute('data-awe-theme', 'dark')
 await page.getByRole('link', { name: 'Workspace', exact: true }).click(); await page.getByRole('switch', { name: 'Collapse navigation sidebar', exact: true }).check(); await save(page).click(); await expect(page.locator('.app-shell')).toHaveClass(/shell-collapsed/)
 await page.reload(); await expect(page.locator('.app-shell')).toHaveClass(/shell-collapsed/)
 await page.getByRole('link', { name: 'Settings fixture', exact: false }).click(); await expect(page).toHaveURL(/\/projects\/settings\/settings$/)
})

test('interface scaling preserves drawing coordinates and light workbench colors', async ({ page }) => {
 test.setTimeout(90000)
 await fixtures(page); await page.setViewportSize({ width: 1600, height: 1050 })
 const id = 'a'.repeat(32)
 let model = { format: 'awe-model', version: 1, id, title: 'Scale fixture', folder: '', description: '', tags: [], pinned: false, is_template: false, revision: 'r1', created_at: '2026-12-03T00:00:00Z', updated_at: '2026-12-03T00:00:00Z', deleted_at: null, scene: { elements: [] as { type: string; width: number; height: number }[], appState: { viewBackgroundColor: '#ffffff', zoom: { value: 1 }, scrollX: 0, scrollY: 0 }, files: {}, libraryItems: [] } }
 await page.route('**/api/v1/projects/settings/models**', async route => {
  const path = new URL(route.request().url()).pathname
  if (route.request().method() === 'PUT') model = { ...model, ...route.request().postDataJSON(), revision: 'r' + Date.now() }
  return route.fulfill({ json: path.endsWith('/' + id) ? model : [{ ...model, scene: undefined, element_count: model.scene.elements.length, reference_count: 0, preview: [] }] })
 })
 await page.goto('/settings/appearance'); await page.getByLabel('Theme', { exact: true }).selectOption('light'); await page.getByLabel('Interface scale', { exact: true }).fill('125'); await save(page).click(); await expect(save(page)).toBeDisabled()
 await page.goto(`/projects/settings/models?model=${id}`)
 const canvas = page.locator('.model-canvas canvas').first(); await expect(canvas).toBeVisible({ timeout: 60000 })
 await page.locator('label').filter({ has: page.getByRole('radio', { name: 'Rectangle', exact: true }) }).click()
 const box = (await canvas.boundingBox())!
 await page.mouse.move(box.x + 330, box.y + 230); await page.mouse.down(); await page.mouse.move(box.x + 480, box.y + 330, { steps: 10 }); await page.mouse.up()
 await expect.poll(() => model.scene.elements.filter(element => element.type === 'rectangle').length).toBe(1)
 const rectangle = model.scene.elements.find(element => element.type === 'rectangle')!
 const canvasScale = await canvas.evaluate(element => element.getBoundingClientRect().width / element.clientWidth)
 expect(Math.abs(rectangle.width * model.scene.appState.zoom.value * canvasScale - 150)).toBeLessThan(4)
 expect(Math.abs(rectangle.height * model.scene.appState.zoom.value * canvasScale - 100)).toBeLessThan(4)
})

test('navigation preference updates preserve pending form edits and do not create false unsaved changes', async ({ page }) => {
 await fixtures(page); await page.goto('/settings/appearance')
 await page.getByRole('button', { name: 'Collapse navigation sidebar', exact: true }).click(); await expect(page.locator('.app-shell')).toHaveClass(/shell-collapsed/); await expect(save(page)).toBeDisabled()
 await page.getByLabel('Interface font', { exact: true }).selectOption('arial')
 await page.getByRole('button', { name: 'Expand navigation sidebar', exact: true }).click(); await expect(page.locator('.app-shell')).not.toHaveClass(/shell-collapsed/)
 await expect(page.getByLabel('Interface font', { exact: true })).toHaveValue('arial'); await expect(save(page)).toBeEnabled()
 await save(page).click(); await expect(save(page)).toBeDisabled(); await expect(page.locator('.app-shell')).not.toHaveClass(/shell-collapsed/)
})

test('saved user agents support bulk paste, search, selection, removal and durable defaults', async ({ page }) => {
 await fixtures(page, true); await page.goto('/settings/browser')
 const agent = page.getByLabel('Custom user agent', { exact: true }), collection = page.getByRole('list', { name: 'Saved user agents', exact: true })
 const chrome = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/140.0 Safari/537.36'
 const firefox = 'Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/143.0'
 const mobile = 'Mozilla/5.0 (Linux; Android 15) Chrome/140.0 Mobile Safari/537.36'
 await agent.fill('ExistingAgent/1'); await page.getByRole('button', { name: 'Add current user agent', exact: true }).click()
 await page.getByLabel('Paste user agents', { exact: true }).fill(`${chrome}\r\n${firefox}\n\n${mobile}\n${chrome}\nExistingAgent/1`)
 await page.getByRole('button', { name: 'Add to list', exact: true }).click(); await expect(collection.locator('li')).toHaveCount(4)
 await expect(page.getByText('3 added, 2 duplicates skipped. Save changes to keep this collection.', { exact: true })).toBeVisible()
 await page.getByLabel('Search user agents', { exact: true }).fill('LINUX firefox'); await expect(collection.locator('li')).toHaveCount(1)
 await page.getByRole('radio', { name: firefox, exact: true }).check(); await expect(agent).toHaveValue(firefox)
 await save(page).click(); await expect(save(page)).toBeDisabled(); await page.reload()
 await expect(collection.locator('li')).toHaveCount(4); await expect(page.getByRole('radio', { name: firefox, exact: true })).toBeChecked()
 expect(await page.evaluate(() => JSON.parse(localStorage.getItem('fixture-settings')!).browser.userAgents)).toEqual(['ExistingAgent/1', chrome, firefox, mobile])
 await page.getByLabel('User-agent file', { exact: true }).setInputFiles({ name: 'agents.txt', mimeType: 'text/plain', buffer: Buffer.from(`${chrome}\r\nSafari/18 (Macintosh)\r\n`) }); await expect(collection.locator('li')).toHaveCount(5)
 await page.getByLabel('User-agent file', { exact: true }).setInputFiles({ name: 'agents.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(['Safari/18 (Macintosh)', 'AnotherBrowser/1'])) }); await expect(collection.locator('li')).toHaveCount(6)
 await page.getByLabel('User-agent file', { exact: true }).setInputFiles({ name: 'invalid.json', mimeType: 'application/json', buffer: Buffer.from('["Good/1","bad\\nagent"]') }); await expect(page.getByRole('alert')).toContainText('embedded newlines'); await expect(collection.locator('li')).toHaveCount(6)
 await save(page).click(); await expect(save(page)).toBeDisabled()
 await page.getByLabel('Search user agents', { exact: true }).fill('unmatched'); await expect(page.getByText('No user agents match your search.', { exact: true })).toBeVisible()
 await page.getByRole('radio', { name: 'Chromium default', exact: true }).check(); await expect(agent).toHaveValue('')
 await page.getByRole('button', { name: 'Discard', exact: true }).click(); await expect(agent).toHaveValue(firefox)
 await page.getByLabel('Search user agents', { exact: true }).fill('Firefox')
 await page.getByRole('button', { name: `Remove ${firefox}`, exact: true }).click(); await expect(agent).toHaveValue(''); await expect(page.getByRole('radio', { name: 'Chromium default', exact: true })).toBeChecked()
 await save(page).click(); await expect(save(page)).toBeDisabled(); await page.reload(); await expect(collection.locator('li')).toHaveCount(5); await expect(agent).toHaveValue('')
})

test('large user-agent collections import, page, search and export without overflowing mobile layouts', async ({ page }) => {
 await fixtures(page, true); await page.setViewportSize({ width: 390, height: 844 }); await page.goto('/settings/data')
 const settings = defaults(), values = Array.from({ length: 1000 }, (_, index) => `Mozilla/5.0 (AWE Device ${String(index).padStart(4, '0')}) TestBrowser/1.0 ${'x'.repeat(100)}`)
 Object.assign(settings.browser, { userAgents: values, userAgent: values[998] })
 const buffer = Buffer.from(JSON.stringify(settings)); expect(buffer.length).toBeGreaterThan(65536)
 await page.getByLabel('Import preferences file').setInputFiles({ name: 'user-agents.json', mimeType: 'application/json', buffer })
 await save(page).click(); await expect(save(page)).toBeDisabled(); await page.getByRole('link', { name: 'Embedded browser', exact: true }).click()
 const collection = page.getByRole('list', { name: 'Saved user agents', exact: true })
 await expect(collection.locator('li')).toHaveCount(50)
 await page.getByRole('button', { name: 'Next user agents', exact: true }).click(); await expect(collection.locator('li').first()).toContainText('0050')
 await page.getByLabel('Search user agents', { exact: true }).fill('DEVICE 0999'); await expect(collection.locator('li')).toHaveCount(1)
 await page.getByRole('radio', { name: values[999], exact: true }).check(); await save(page).click(); await expect(save(page)).toBeDisabled()
 expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
 await page.screenshot({ path: '/tmp/awe-settings-user-agents-mobile.png' })
 await page.getByRole('link', { name: 'Import & export', exact: true }).click()
 const transfer = page.waitForEvent('download'); await page.locator('.app-settings-data-card').getByRole('button', { name: 'Export preferences', exact: true }).click()
 const output = JSON.parse(await readFile((await (await transfer).path())!, 'utf8'))
 expect(output.browser.userAgents).toEqual(values); expect(output.browser.userAgent).toBe(values[999])
})

test('project user agents select from the shared collection, preserve execution drafts and remain isolated from app defaults', async ({ page }) => {
 test.setTimeout(90000)
 await fixtures(page, true)
 await page.addInitScript(() => { window.aweDesktop!.invoke = async <T,>(operation: string, payload?: Record<string, unknown>) => { if (operation === 'refresh-project-settings') localStorage.setItem('fixture-project-refresh', String(payload?.project)); return undefined as T } })
 const initial = defaults(); Object.assign(initial.browser, { userAgent: 'Global/1', userAgents: ['Project Firefox/1', 'Project Chrome/1'] })
 await page.addInitScript(value => localStorage.setItem('awe-settings:v1', JSON.stringify(value)), initial)
 const base = { default_threads: 10, default_rate_limit: 150, default_concurrency: 25, proxy_port: 8080, upstream_proxy: '', browser_user_agent: null as string|null }
 const states = { settings: { ...base }, beta: { ...base } }, bodies: Record<string, unknown>[] = []
 await page.route('**/api/v1/projects/beta', route => route.fulfill({ json: { id: 'beta', name: 'Beta', target: 'https://beta.test' } }))
 await page.route('**/api/v1/projects/*/settings', route => {
  const id = new URL(route.request().url()).pathname.split('/')[4] as keyof typeof states
  if (route.request().method() === 'PUT') { const payload = route.request().postDataJSON(); bodies.push(payload); Object.assign(states[id], payload) }
  return route.fulfill({ json: states[id] })
 })
 const mode = page.getByLabel('Project user-agent mode', { exact: true }), projectSave = page.getByRole('button', { name: 'Save user agent', exact: true })
 await page.goto('/projects/settings/settings'); await expect(mode).toHaveValue('inherit')
 await expect(page.locator('.project-browser-effective')).toContainText('Global/1')
 await page.getByLabel('default threads', { exact: true }).fill('37')
 await mode.selectOption('custom'); await page.getByLabel('Search user agents', { exact: true }).fill('FIREFOX')
 await page.getByRole('radio', { name: 'Project Firefox/1', exact: true }).check(); await projectSave.click(); await expect(projectSave).toBeDisabled()
 await expect(page.getByLabel('default threads', { exact: true })).toHaveValue('37'); expect(states.settings.default_threads).toBe(10)
 expect(await page.evaluate(() => localStorage.getItem('fixture-project-refresh'))).toBe('settings')
 await page.getByRole('button', { name: 'Save settings', exact: true }).click(); await expect.poll(() => states.settings.default_threads).toBe(37)
 expect(states.settings.browser_user_agent).toBe('Project Firefox/1'); expect(bodies.at(-1)).not.toHaveProperty('browser_user_agent')
 await page.goto('/projects/beta/settings'); await expect(mode).toHaveValue('inherit'); await mode.selectOption('custom')
 await page.getByLabel('Project user agent', { exact: true }).fill('Beta custom/1'); await projectSave.click(); await expect(projectSave).toBeDisabled()
 await page.goto('/settings/browser'); await page.getByLabel('Custom user agent', { exact: true }).fill('Global/2'); await save(page).click(); await expect(save(page)).toBeDisabled()
 await page.goto('/projects/settings/settings'); await expect(mode).toHaveValue('custom'); await expect(page.getByLabel('Project user agent', { exact: true })).toHaveValue('Project Firefox/1')
 await mode.selectOption('default'); await projectSave.click(); await expect(projectSave).toBeDisabled(); expect(states.settings.browser_user_agent).toBe('')
 await expect(page.locator('.project-browser-effective')).toContainText('Chromium default')
 await page.goto('/projects/beta/settings'); await expect(page.getByLabel('Project user agent', { exact: true })).toHaveValue('Beta custom/1')
 await mode.selectOption('inherit'); await projectSave.click(); await expect(projectSave).toBeDisabled(); expect(states.beta.browser_user_agent).toBeNull()
 await expect(page.locator('.project-browser-effective')).toContainText('Global/2')
 expect(await page.evaluate(() => JSON.parse(localStorage.getItem('fixture-settings')!).browser.userAgents)).toEqual(['Project Firefox/1', 'Project Chrome/1'])
 await page.setViewportSize({ width: 390, height: 844 }); await mode.selectOption('custom'); await page.getByLabel('Project user agent', { exact: true }).fill('Mobile project/1')
 expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
})

test('project user-agent errors keep saved values intact and allow retry', async ({ page }) => {
 await fixtures(page)
 const settings = { default_threads: 10, default_rate_limit: 150, default_concurrency: 25, proxy_port: 8080, upstream_proxy: '', browser_user_agent: null as string|null }
 let unavailable = true
 await page.route('**/api/v1/projects/settings/settings', route => {
  if (route.request().method() === 'PUT') {
   if (unavailable) return route.fulfill({ status: 503, json: { detail: 'Project settings unavailable' } })
   Object.assign(settings, route.request().postDataJSON())
  }
  return route.fulfill({ json: settings })
 })
 await page.goto('/projects/settings/settings')
 const mode = page.getByLabel('Project user-agent mode', { exact: true }), button = page.getByRole('button', { name: 'Save user agent', exact: true })
 await mode.selectOption('custom'); await button.click(); await expect(page.getByRole('alert')).toContainText('Enter or choose')
 await page.getByLabel('Project user agent', { exact: true }).fill('Project/1'); await button.click(); await expect(page.getByRole('alert')).toContainText('Project settings unavailable'); expect(settings.browser_user_agent).toBeNull()
 unavailable = false; await button.click(); await expect(button).toBeDisabled(); expect(settings.browser_user_agent).toBe('Project/1')
 await page.reload(); await expect(mode).toHaveValue('custom'); await expect(page.getByLabel('Project user agent', { exact: true })).toHaveValue('Project/1')
})
