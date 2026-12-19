import { expect, test, type Page } from '@playwright/test'
import { spawn, type ChildProcess } from 'node:child_process'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { resolve } from 'node:path'
import { createServer } from 'node:net'

test.use({ trace: 'off', video: 'off' })
let backend: ChildProcess, apiUrl = '', workspace = '', output = ''
async function api<T = Record<string, unknown>>(path: string, body?: unknown, method = body === undefined ? 'GET' : 'POST'): Promise<T> {
  const response = await fetch(apiUrl + '/api/v1' + path, { method, headers: { 'Content-Type': 'application/json' }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) })
  if (!response.ok) throw Error(`${response.status}: ${await response.text()}`)
  return response.json()
}
test.beforeAll(async () => {
  test.setTimeout(120000)
  workspace = await mkdtemp(resolve(tmpdir(), 'awe-results-scope-'))
  const port = await new Promise<number>(done => {
    const server = createServer(); server.listen(0, '127.0.0.1', () => { const address = server.address(); const port = typeof address === 'object' && address ? address.port : 0; server.close(() => done(port)) })
  })
  apiUrl = `http://127.0.0.1:${port}`
  backend = spawn(resolve(process.cwd(), '../awe-backend/.venv/bin/python'), [resolve(process.cwd(), 'e2e/fixtures/results_scope_server.py'), '--port', String(port), '--workspace', workspace], { stdio: ['ignore', 'pipe', 'pipe'] })
  backend.stdout?.on('data', data => { output += String(data) }); backend.stderr?.on('data', data => { output += String(data) })
  await expect.poll(async () => {
    if (backend.exitCode !== null) throw Error(output)
    try { return (await fetch(apiUrl + '/api/v1/projects')).ok } catch { return false }
  }, { timeout: 90000 }).toBe(true)
})
test.afterAll(async () => { backend?.kill('SIGTERM'); if (workspace) await rm(workspace, { recursive: true, force: true }) })
test.afterEach(async ({ page }) => { await page.unrouteAll({ behavior: 'ignoreErrors' }) })

function record(key: string, data: Record<string, unknown>, category = 'http', session = 'one', source = 'httpx') {
  return { id: `${key}-${session}`, category, session_id: session, tool_run_id: 'fixture', result_key: key, data, sources: [source], reviewed: false }
}
async function setup(page: Page, rows = [
  record('https://api.example.test/public', { url: 'https://api.example.test/public', status_code: 200 }),
  record('https://outside.test/', { url: 'https://outside.test/', status_code: 200 }),
  record('https://private.example.test/', { url: 'https://private.example.test/', status_code: 200 }),
  record('no-target', { title: 'No identifiable target' }),
  record('app.example.test', { domain: 'app.example.test' }, 'subdomain'),
  record('outside.test', { domain: 'outside.test', ip_addresses: ['192.0.2.1'] }, 'subdomain'),
  record('outside-dns', { name: 'outside.test', record_type: 'CNAME', value: 'api.example.test' }, 'dns'),
  record('word', { word: 'example.test' }, 'wordlist'),
  record('https://api.example.test/public', { url: 'https://api.example.test/public', status_code: 200 }, 'http', 'two', 'proxy'),
]) {
  const project = await api<{ id: string }>('/projects', { name: 'Scope filtering', target: 'https://example.test' })
  await api(`/projects/${project.id}/scope`, { include_subdomains: true, entries: [{ value: 'example.test', entry_type: 'domain', in_scope: true }, { value: 'private.example.test', entry_type: 'domain', in_scope: false }] }, 'PUT')
  await fetch(apiUrl + `/__fixture/${project.id}/results`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ rows }) })
  await page.route('**/api/v1/**', async route => {
    const url = new URL(route.request().url()), path = url.pathname.replace('/api/v1', '')
    const reply = (json: unknown) => route.fulfill({ json })
    if (path === '/auth/setup-status') return reply({ configured: true })
    if (path === '/auth/session') return reply({ username: 'results-scope-fixture' })
    if (path === '/projects' || /^\/projects\/[^/]+$/.test(path) || path.endsWith('/scope') || path.includes('/results') || path.endsWith('/sessions')) {
      const response = await route.fetch({ url: apiUrl + url.pathname + url.search })
      return route.fulfill({ response })
    }
    return reply([])
  })
  return project.id
}
const table = (page: Page) => page.getByRole('region', { name: 'Results table' })
async function scope(page: Page, value: string) { await page.getByRole('combobox', { name: 'Result scope', exact: true }).selectOption(value) }

test('scope, category, source and session filters compose and CSV contains only visible targets', async ({ page }) => {
  const project = await setup(page)
  await page.goto(`/projects/${project}/results`)
  await expect(table(page).locator('tbody tr')).toHaveCount(4)
  await scope(page, 'in')
  await expect(table(page).locator('tbody tr')).toHaveCount(1)
  await expect(table(page)).toContainText('https://api.example.test/public')
  await expect(page.locator('.result-total')).toHaveText('2 of 8 unique')
  await page.locator('.result-source-tabs').getByRole('button', { name: /^proxy / }).click()
  await expect(table(page).locator('tbody tr')).toHaveCount(1)
  await page.getByLabel('Results options', { exact: true }).click()
  const downloaded = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Export CSV', exact: true }).click()
  const csv = await readFile((await (await downloaded).path())!, 'utf8')
  expect(csv).toContain('https://api.example.test/public'); expect(csv).not.toContain('outside.test'); expect(csv).not.toContain('private.example.test')
  await page.getByRole('combobox', { name: 'Result session', exact: true }).selectOption('two')
  await expect(table(page).locator('tbody tr')).toHaveCount(1)
  await expect(page.locator('.result-source-tabs')).toContainText('proxy')
  await scope(page, 'out')
  await expect(page.getByText('No results match this view.', { exact: true })).toBeVisible()
  await page.getByRole('combobox', { name: 'Result session', exact: true }).selectOption('all')
  await expect(table(page).locator('tbody tr')).toHaveCount(2)
  await scope(page, 'unknown')
  await expect(table(page).locator('tbody tr')).toHaveCount(1)
  await expect(table(page)).toContainText('No identifiable target')
  await page.getByRole('button', { name: /Subdomain Enum/ }).click()
  await scope(page, 'in'); await expect(table(page)).toContainText('app.example.test')
  await scope(page, 'out'); await expect(table(page)).toContainText('outside.test')
  await page.getByRole('button', { name: /DNS Records/ }).click()
  await expect(table(page).locator('tbody tr')).toHaveCount(1)
})

test('scope selection and row selection survive navigation and remain project-specific', async ({ page }) => {
  const rows = Array.from({ length: 100 }, (_, i) => record(`https://${i % 2 ? 'outside.test' : 'api.example.test'}/item-${i}`, { url: `https://${i % 2 ? 'outside.test' : 'api.example.test'}/item-${i}`, status_code: 200 }))
  const project = await setup(page, rows)
  const other = await api<{ id: string }>('/projects', { name: 'Other scope', target: 'outside.test' })
  await fetch(apiUrl + `/__fixture/${other.id}/results`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ rows }) })
  await page.goto(`/projects/${project}/results`)
  await scope(page, 'in')
  await expect(table(page).locator('tbody tr')).toHaveCount(50)
  await table(page).getByRole('checkbox', { name: 'Select https://api.example.test/item-20', exact: true }).check()
  await table(page).evaluate(element => { element.scrollTop = 400; element.dispatchEvent(new Event('scroll')) })
  await page.getByRole('link', { name: 'History', exact: true }).click()
  await page.getByRole('link', { name: 'Results', exact: true }).click()
  await expect(page.getByLabel('Result scope', { exact: true })).toHaveValue('in')
  await expect(table(page).getByRole('checkbox', { name: 'Select https://api.example.test/item-20', exact: true })).toBeChecked()
  await expect.poll(() => table(page).evaluate(element => element.scrollTop)).toBeGreaterThan(350)
  await page.goto(`/projects/${other.id}/results`)
  await expect(page.getByLabel('Result scope', { exact: true })).toHaveValue('all')
  await expect(table(page).locator('tbody tr')).toHaveCount(100)
})

test('URL-specific rules and subsequent scope edits are reflected on refresh', async ({ page }) => {
  const project = await setup(page, [
    record('allowed', { url: 'https://example.test:8443/api/public', status_code: 200 }),
    record('excluded', { url: 'https://example.test:8443/api/private/key', status_code: 200 }),
    record('wrong-port', { url: 'https://example.test/api/public', status_code: 200 }),
    record('host-only', { domain: 'example.test' }, 'subdomain'),
  ])
  await api(`/projects/${project}/scope`, { include_subdomains: true, entries: [{ value: 'https://example.test:8443/api/', entry_type: 'url', in_scope: true }, { value: 'https://example.test:8443/api/private', entry_type: 'url', in_scope: false }] }, 'PUT')
  await page.goto(`/projects/${project}/results`)
  await scope(page, 'in'); await expect(table(page).locator('tbody tr')).toHaveCount(1)
  await scope(page, 'out'); await expect(table(page).locator('tbody tr')).toHaveCount(2)
  await page.getByRole('button', { name: /Subdomain Enum/ }).click()
  await scope(page, 'unknown'); await expect(table(page).locator('tbody tr')).toHaveCount(1)
  await api(`/projects/${project}/scope`, { include_subdomains: true, entries: [{ value: 'example.test', entry_type: 'domain', in_scope: true }] }, 'PUT')
  await page.getByLabel('Results options', { exact: true }).click()
  await page.getByRole('button', { name: 'Refresh results', exact: true }).click()
  await expect(page.getByText('No results match this view.', { exact: true })).toBeVisible()
  await scope(page, 'in'); await expect(table(page).locator('tbody tr')).toHaveCount(1)
  await api(`/projects/${project}/scope`, { include_subdomains: true, entries: [{ value: 'outside.test', entry_type: 'domain', in_scope: true }] }, 'PUT')
  await page.getByRole('link', { name: 'History', exact: true }).click()
  await page.getByRole('link', { name: 'Results', exact: true }).click()
  await expect(page.getByText('No results match this view.', { exact: true })).toBeVisible()
  await scope(page, 'out'); await expect(table(page).locator('tbody tr')).toHaveCount(1)
})

for (const viewport of [{ width: 1440, height: 900 }, { width: 390, height: 844 }]) test(`scope controls fit and remain usable at ${viewport.width}px`, async ({ page }) => {
  const project = await setup(page)
  await page.setViewportSize(viewport)
  await page.goto(`/projects/${project}/results`)
  await scope(page, 'in')
  await expect(table(page).locator('tbody tr')).toHaveCount(1)
  await expect(page.getByLabel('Result scope', { exact: true })).toBeInViewport()
  const boxes = await page.locator('.results-toolbar').evaluate(element => [...element.querySelectorAll('select,input')].map(control => control.getBoundingClientRect().toJSON()))
  for (let i = 0; i < boxes.length; i++) for (let j = i + 1; j < boxes.length; j++) {
    const a = boxes[i], b = boxes[j]
    expect(a.x < b.x + b.width && a.x + a.width > b.x && a.y < b.y + b.height && a.y + a.height > b.y).toBe(false)
  }
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
})
