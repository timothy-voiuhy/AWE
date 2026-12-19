import { expect, test, type Page } from '@playwright/test'

const reply = { status_code: 200, reason: 'OK', headers: { 'Content-Type': 'text/html', 'X-Response': 'kept' }, body: '<h1>Second response</h1><p>Exact saved response</p>', elapsed_ms: 11, body_truncated: false }
async function fixture(page: Page) {
 await page.addInitScript(() => {
  localStorage.setItem('awe-repeater-tabs-alpha', JSON.stringify([
   { id: 'first', name: 'First request', method: 'GET', url: 'https://example.test/first', headers: { Accept: '*/*' }, body: '' },
   { id: 'second', name: 'Second request', method: 'POST', url: 'https://example.test/second', headers: { 'Content-Type': 'text/plain' }, body: 'Original second body' },
  ]))
  localStorage.setItem('awe-repeater-tabs-beta', JSON.stringify([{ id: 'beta', name: 'Beta request', method: 'GET', url: 'https://beta.test/', headers: {}, body: 'Beta body' }]))
 })
 await page.route('**/api/v1/**', route => {
  const path = new URL(route.request().url()).pathname.replace('/api/v1', '')
  const project = (id: string) => ({ id, name: id, target: `https://${id}.test`, created_at: '2026-12-03T00:00:00Z' })
  return route.fulfill({ json: path === '/auth/setup-status' ? { configured: true } : path === '/auth/session' ? { username: 'fixture' } : path === '/projects' ? [project('alpha'), project('beta')] : /^\/projects\/(alpha|beta)$/.test(path) ? project(path.split('/')[2]) : path.endsWith('/scope') ? { entries: [], include_subdomains: true } : path.endsWith('/repeater/send') ? reply : [] })
 })
}
const tabs = (page: Page) => page.locator('.repeater-tabs > button')
const requestPane = (page: Page) => page.locator('.repeater-pane').first()
async function edit(page: Page, label: string, value: string) {
 const viewer = page.getByRole('region', { name: `${label} viewer`, exact: true })
 await viewer.getByRole('button', { name: 'Raw', exact: true }).click()
 const editor = viewer.getByRole('textbox', { name: label, exact: true })
 await editor.click(); await editor.press('ControlOrMeta+a'); await page.keyboard.insertText(value)
}

test('Repeater restores the active request, response, unapplied message and both view modes after navigation and reload', async ({ page }) => {
 await fixture(page); await page.goto('/projects/alpha/repeater'); await tabs(page).nth(1).click()
 await page.getByRole('button', { name: 'Send request', exact: true }).click(); await expect(page.getByText('200 OK · 11 ms', { exact: true })).toBeVisible()
 await page.locator('.response-pane > header').getByRole('button', { name: 'Render', exact: true }).click()
 await requestPane(page).locator('header').getByRole('button', { name: 'Message', exact: true }).click()
 const draft = 'PATCH /unfinished HTTP/1.1\nHost: example.test\nX-Unfinished: kept\n\n  still editing  '
 await edit(page, 'HTTP message', draft)
 await page.getByRole('link', { name: 'Decoder', exact: true }).click(); await page.goBack()
 await expect(tabs(page).nth(1)).toHaveClass(/selected/)
 await expect(requestPane(page).locator('header').getByRole('button', { name: 'Message', exact: true })).toHaveClass(/selected/)
 await expect(page.locator('.response-pane > header').getByRole('button', { name: 'Render', exact: true })).toHaveClass(/selected/)
 await expect(page.frameLocator('iframe[title="Sandboxed response"]').getByRole('heading', { name: 'Second response' })).toBeVisible()
 await expect(page.getByRole('region', { name: 'HTTP message viewer', exact: true })).toContainText('still editing')
 await page.reload(); await expect(tabs(page).nth(1)).toHaveClass(/selected/)
 await expect(page.frameLocator('iframe[title="Sandboxed response"]').getByRole('heading', { name: 'Second response' })).toBeVisible()
 await expect(page.getByRole('region', { name: 'HTTP message viewer', exact: true })).toContainText('X-Unfinished')
 const stored = await page.evaluate(() => JSON.parse(localStorage.getItem('awe-repeater:v1:alpha')!))
 expect(stored.activeId).toBe('second'); expect(stored.tabs[1].rawDraft).toBe(draft); expect(stored.tabs[1].response).toEqual(reply)
 await tabs(page).nth(0).click(); await expect(requestPane(page).locator('header').getByRole('button', { name: 'Structured', exact: true })).toHaveClass(/selected/)
 await expect(page.getByText('Send the request to inspect its response.', { exact: true })).toBeVisible()
 await tabs(page).nth(1).click(); await expect(page.getByRole('region', { name: 'HTTP message viewer', exact: true })).toContainText('X-Unfinished')
})

test('unfinished structured headers remain attached to the right request when switching tabs and navigating away', async ({ page }) => {
 await fixture(page); await page.goto('/projects/alpha/repeater')
 await edit(page, 'Request headers JSON', '{unfinished')
 await tabs(page).nth(1).click(); await expect(page.getByRole('region', { name: 'Request headers JSON viewer', exact: true })).toContainText('Content-Type')
 await tabs(page).nth(0).click(); await expect(page.getByRole('region', { name: 'Request headers JSON viewer', exact: true })).toContainText('{unfinished')
 await page.getByRole('link', { name: 'Decoder', exact: true }).click(); await page.goBack()
 await expect(tabs(page).nth(0)).toHaveClass(/selected/)
 await expect(requestPane(page).locator('header').getByRole('button', { name: 'Structured', exact: true })).toHaveClass(/selected/)
 await expect(page.getByRole('region', { name: 'Request headers JSON viewer', exact: true })).toContainText('{unfinished')
 await expect(page.getByRole('alert').filter({ hasText: 'Headers must be valid JSON' })).toBeVisible()
})

test('a response arriving after leaving Repeater stays with its original project and request', async ({ page }) => {
 await fixture(page)
 let complete!: () => Promise<void>, started = false
 await page.route('**/api/v1/projects/alpha/repeater/send', route => new Promise<void>(resolve => { started = true; complete = async () => { await route.fulfill({ json: { ...reply, body: '<p>Late response</p>' } }); resolve() } }))
 await page.goto('/projects/alpha/repeater'); await tabs(page).nth(1).click(); await page.getByRole('button', { name: 'Send request', exact: true }).click()
 await expect.poll(() => started).toBe(true)
 await page.evaluate(() => { history.pushState(null, '', '/projects/beta/repeater'); dispatchEvent(new PopStateEvent('popstate')) })
 await expect(tabs(page)).toHaveCount(1); await expect(page.getByPlaceholder('https://target.example/api')).toHaveValue('https://beta.test/')
 await complete()
 await expect(page.getByText('Send the request to inspect its response.', { exact: true })).toBeVisible()
 await page.goBack(); await expect(tabs(page).nth(1)).toHaveClass(/selected/)
 await expect(page.getByRole('region', { name: 'Response viewer', exact: true })).toContainText('Late response')
 await expect(page.getByRole('button', { name: 'Send request', exact: true })).toBeEnabled()
 await page.reload(); await expect(page.getByRole('region', { name: 'Response viewer', exact: true })).toContainText('Late response')
})

test('sending selected text to global Decoder and Comparer preserves project navigation and the active Repeater state', async ({ page }) => {
 test.setTimeout(90000)
 await fixture(page); await page.goto('/projects/alpha/repeater'); await tabs(page).nth(1).click()
 const selected = '  hello%20world  '
 await edit(page, 'Request body', selected)
 await page.getByRole('button', { name: 'Send request', exact: true }).click(); await expect(page.getByText('200 OK · 11 ms', { exact: true })).toBeVisible()
 await page.locator('.response-pane > header').getByRole('button', { name: 'Render', exact: true }).click()
 const selectBody = async () => {
  const content = page.getByRole('region', { name: 'Request body viewer', exact: true }).locator('.cm-content')
  await content.focus(); await content.press('ControlOrMeta+a'); await content.locator('.cm-line').first().click({ button: 'right', position: { x: 32, y: 8 } })
 }
 await selectBody(); await page.getByRole('menuitem', { name: 'Decode', exact: true }).click()
 await expect(page).toHaveURL(/\/decoder$/); await expect(page.getByLabel('Decoder input', { exact: true })).toHaveValue(selected)
 const workspace = page.locator('.workspace-nav')
 await expect(workspace.getByRole('link', { name: 'Repeater', exact: true })).toHaveAttribute('href', '/projects/alpha/repeater')
 await expect.poll(() => page.evaluate(() => history.state.usr)).toEqual({ projectId: 'alpha' })
 await page.reload(); await expect(workspace.getByRole('link', { name: 'History', exact: true })).toHaveAttribute('href', '/projects/alpha/history')
 await workspace.getByRole('link', { name: 'Repeater', exact: true }).click()
 await expect(tabs(page).nth(1)).toHaveClass(/selected/)
 await expect(requestPane(page).locator('header').getByRole('button', { name: 'Structured', exact: true })).toHaveClass(/selected/)
 await expect(page.frameLocator('iframe[title="Sandboxed response"]').getByRole('heading', { name: 'Second response' })).toBeVisible()
 await selectBody(); await page.getByRole('menuitem', { name: 'Compare as original', exact: true }).click()
 await expect(page).toHaveURL(/\/comparer$/); await expect(page.getByLabel('Original input', { exact: true })).toHaveValue(selected)
 await expect(workspace.getByRole('link', { name: 'Repeater', exact: true })).toHaveAttribute('href', '/projects/alpha/repeater')
 await expect.poll(() => page.evaluate(() => history.state.usr)).toEqual({ projectId: 'alpha' })
 await page.getByRole('link', { name: 'Decoder', exact: true }).click(); await expect(page.getByLabel('Decoder input', { exact: true })).toHaveValue(selected)
 await expect(workspace.getByRole('link', { name: 'Repeater', exact: true })).toHaveAttribute('href', '/projects/alpha/repeater')
 await page.goto('/projects/beta/repeater'); await page.getByRole('link', { name: 'Decoder', exact: true }).click()
 await expect(workspace.getByRole('link', { name: 'Repeater', exact: true })).toHaveAttribute('href', '/projects/beta/repeater')
 await expect(page.getByLabel('Decoder input', { exact: true })).toHaveValue(selected)
 await page.getByRole('link', { name: 'Projects', exact: true }).click()
 await page.getByRole('link', { name: 'Decoder', exact: true }).click()
 await expect(workspace.getByRole('link', { name: 'Repeater', exact: true })).toHaveAttribute('href', '/projects/beta/repeater')
 await expect(page.getByLabel('Decoder input', { exact: true })).toHaveValue(selected)
})
