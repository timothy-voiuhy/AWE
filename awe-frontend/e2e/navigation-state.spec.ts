import { expect, test, type Locator, type Page } from '@playwright/test'
const stamp = '2026-12-01T10:00:00Z'
const project = (id: string) => ({ id, name: id, target: 'https://example.test' })
const traffic = Array.from({ length: 180 }, (_, i) => ({ id: `capture-${i}`, host: 'example.test', path: `/api/item-${String(i).padStart(3, '0')}`, method: 'GET', status_code: 403, timestamp: stamp, tool_source: null, request: { url: `http://example.test:8080/api/item-${String(i).padStart(3, '0')}` }, response: { status_code: 403, body: `Response ${i}` } }))
const results = ['http', 'subdomain'].flatMap(category => traffic.map((item, i) => ({ id: `${category}-${i}`, category, result_key: category === 'http' ? item.request.url : `host-${String(i).padStart(3, '0')}.example.test`, data: category === 'http' ? { url: item.request.url, status_code: 403, title: 'Denied' } : { domain: `host-${String(i).padStart(3, '0')}.example.test` }, sources: ['fixture'], reviewed: false, session_id: 'session' })))
async function fixture(page: Page) {
  const removed = new Set<string>(), state = { delay: 0, empty: false }
  await page.route('**/api/v1/**', async route => {
    const url = new URL(route.request().url()), path = url.pathname.replace('/api/v1', '')
    const reply = (json: unknown) => route.fulfill({ json })
    if (path === '/auth/setup-status') return reply({ configured: true })
    if (path === '/auth/session') return reply({ username: 'navigation-fixture' })
    if (path === '/projects') return reply([project('alpha'), project('beta')])
    if (/^\/projects\/(alpha|beta)$/.test(path)) return reply(project(path.split('/')[2]))
    if (path.endsWith('/scope')) return reply({ entries: [], include_subdomains: true })
    if (path.endsWith('/sessions')) return reply([{ id: 'session', name: 'Saved session', started_at: stamp }])
    if (path.endsWith('/results')) { if (state.delay) await new Promise(resolve => setTimeout(resolve, state.delay)); return reply(state.empty ? [] : results.filter(item => !removed.has(item.result_key))) }
    if (path.endsWith('/traffic')) return reply(traffic.map(item => ({ ...item, response: {} })))
    if (path.includes('/traffic/')) return reply(traffic.find(item => path.endsWith(item.id)))
    if (path.endsWith('/evidence')) return reply(traffic.slice(0, 80).map((item, i) => ({ id: `evidence-${i}`, title: `Evidence ${i}`, kind: 'http', source_type: 'proxy', source_id: item.id, summary: 'Captured request', tags: [], entity_ids: [], relationship_ids: [], data: {}, created_at: stamp })))
    if (path === '/proxy/status') return reply({ online: true, settings: { paused: false }, stats: {} })
    if (path === '/proxy/info') return reply({ scheme: 'http', host: 'localhost', port: 8199 })
    if (path === '/proxy/activity/page') {
      const start = Number(url.searchParams.get('before') || '0')
      return reply({ items: traffic.slice(start, start + 20), next_cursor: start < 160 ? String(start + 20) : null })
    }
    if (path.startsWith('/proxy/activity/')) return reply(traffic.find(item => path.endsWith(item.id)))
    if (path.endsWith('/crawler/capabilities')) return reply({ browser: true, proxy_enabled: true })
    if (path.endsWith('/crawler/runs')) return reply([{ id: 'crawl', name: 'Saved fixture crawl', status: 'completed', message: 'Done', last_error: '', created_at: stamp, requests_sent: 180, elapsed_seconds: 1, states: 180, responses: 180, skipped: 0, tasks: {}, options: { personas: [{ name: 'Anonymous' }] } }])
    if (/\/crawler\/runs\/crawl\/(states|edges|requests|tasks|events)$/.test(path)) {
      const offset = Number(url.searchParams.get('offset') || '0')
      return reply({ items: traffic.slice(offset, offset + 20).map((item, i) => ({ id: offset + i, url: item.request.url, method: 'GET', status: 403, title: 'Page', persona: 0, data: {} })), total: 180, limit: 20, offset })
    }
    if (path.endsWith('/runs')) return reply([{ id: 'remembered-run', kind: 'tool.fixture', tool_key: 'fixture', status: 'completed', created_at: stamp, output_channels: ['logs'] }])
    if (path.endsWith('/runs/remembered-run')) return reply({ id: 'remembered-run', kind: 'tool.fixture', tool_key: 'fixture', status: 'completed', created_at: stamp, output_channels: ['logs'], result: {} })
    if (path.endsWith('/events')) return reply({ events: [], cursor: 0, truncated: false })
    return reply([])
  })
  return { removed, state }
}
async function scrollTo(table: Locator, top: number, left = 0) {
  await table.evaluate((element, point) => element.scrollTo({ ...point, behavior: 'instant' }), { top, left })
  await expect.poll(() => table.evaluate(element => element.scrollTop)).toBeGreaterThan(0)
  return table.evaluate(element => ({ top: element.scrollTop, left: element.scrollLeft }))
}
async function position(table: Locator, expected: { top: number; left: number }) {
  await expect.poll(() => table.evaluate(element => ({ top: Math.round(element.scrollTop), left: Math.round(element.scrollLeft) })) ).toEqual({ top: Math.round(expected.top), left: Math.round(expected.left) })
}
const nav = (page: Page, name: string) => page.locator(`.sidebar a[title="${name}"]`).first().click()

test('Results restores category, multi-selection and both scroll axes across navigation and delayed reloads', async ({ page }) => {
  const { state } = await fixture(page)
  await page.goto('/projects/alpha/results')
  await page.addStyleTag({ content: '.result-data-table table { min-width:1600px }' })
  await page.getByRole('button', { name: /Subdomain Enum/ }).click()
  const table = page.getByRole('region', { name: 'Results table' })
  await table.locator('tbody tr').nth(40).getByRole('checkbox').check()
  await table.locator('tbody tr').nth(41).getByRole('checkbox').check()
  const point = await scrollTo(table, 1200, 240)
  await nav(page, 'History'); await nav(page, 'Results')
  await expect(page.getByRole('button', { name: /Subdomain Enum/ })).toHaveClass('selected')
  await expect(page.getByRole('group', { name: 'results selection' })).toContainText('2 selected')
  await position(table, point)
  state.delay = 600
  await page.reload()
  await page.addStyleTag({ content: '.result-data-table table { min-width:1600px }' })
  await expect(table.locator('tbody tr')).toHaveCount(180)
  await expect(page.getByRole('group', { name: 'results selection' })).toContainText('2 selected')
  await position(table, point)
  // Persistence stores IDs and view settings, never capture/response objects.
  const saved = await page.evaluate(() => Object.entries(sessionStorage).filter(([key]) => key.startsWith('awe-navigation:')))
  expect(JSON.stringify(saved)).not.toMatch(/Response 40|request_headers|response_headers/)
})

test('Results keeps projects isolated and prunes deleted rows after data arrives', async ({ page }) => {
  const { removed, state } = await fixture(page)
  await page.goto('/projects/alpha/results')
  const table = page.getByRole('region', { name: 'Results table' })
  await table.locator('tbody tr').nth(10).getByRole('checkbox').check()
  await table.locator('tbody tr').nth(11).getByRole('checkbox').check()
  const point = await scrollTo(table, 700)
  await page.goto('/projects/beta/results')
  await expect(page.getByRole('group', { name: 'results selection' })).toContainText('0 selected')
  await position(table, { top: 0, left: 0 })
  removed.add(results[10].result_key); state.delay = 400
  await page.goto('/projects/alpha/results')
  await expect(table.locator('tbody tr')).toHaveCount(179)
  await expect(page.getByRole('group', { name: 'results selection' })).toContainText('1 selected')
  await position(table, point)
  state.empty = true
  await page.reload()
  await expect(page.getByText('No results match this view.')).toBeVisible()
  await expect(page.getByRole('group', { name: 'results selection' })).toContainText('0 selected')
  state.empty = false
  await page.reload()
  await expect(table.locator('tbody tr')).toHaveCount(179)
  await expect(page.getByRole('group', { name: 'results selection' })).toContainText('0 selected')
})

test('History restores inspected request, detail tab, batch selection and scroll', async ({ page }) => {
  await fixture(page)
  await page.goto('/projects/alpha/history')
  const table = page.locator('.history-table-wrap')
  await table.locator('tbody tr').nth(55).locator('.history-path').click()
  await page.locator('.history-detail-tabs').getByRole('button', { name: 'response', exact: true }).click()
  const point = await scrollTo(table, 1400, 90)
  await nav(page, 'Results'); await nav(page, 'History')
  await expect(table.locator('tbody tr').nth(55)).toHaveClass('selected')
  await expect(page.getByRole('group', { name: 'history selection' })).toContainText('1 selected')
  await expect(page.locator('.history-detail-tabs').getByRole('button', { name: 'response', exact: true })).toHaveClass('selected')
  await position(table, point)
})

test('Sitemap restores its tree position and selected endpoint without revealing it again', async ({ page }) => {
  await fixture(page)
  await page.goto('/projects/alpha/sitemap?request=capture-80&reveal=1')
  const tree = page.getByLabel('Sitemap tree', { exact: true })
  const selected = page.locator('.site-tree-leaf[data-traffic-id="capture-80"]')
  await expect(selected).toHaveAttribute('aria-pressed', 'true')
  await selected.locator('..').getByRole('checkbox').check()
  const point = await scrollTo(tree, 1300)
  await nav(page, 'Results'); await nav(page, 'Site Map')
  await expect(selected).toHaveAttribute('aria-pressed', 'true')
  await expect(page.getByRole('group', { name: 'sitemap selection' })).toContainText('1 selected')
  await position(tree, point)
})

test('Proxy remembers its page, filter and selected row without reopening the capture dialog', async ({ page }) => {
  await fixture(page)
  await page.goto('/proxy')
  await page.getByLabel('Filter activity').fill('example')
  await page.getByRole('button', { name: 'Next traffic page' }).click()
  await page.getByRole('table', { name: 'Proxy traffic' }).locator('tbody tr').nth(5).getByRole('button').click()
  await page.getByRole('button', { name: 'Close capture details' }).click()
  await nav(page, 'Decoder'); await nav(page, 'Proxy')
  await expect(page.getByLabel('Filter activity')).toHaveValue('example')
  await expect(page.getByLabel('Traffic pages')).toContainText('Page 2')
  await expect(page.getByRole('table', { name: 'Proxy traffic' }).locator('tbody tr').nth(5)).toHaveClass('selected')
  await expect(page.getByRole('dialog')).toHaveCount(0)
})

test('Crawler restores its dataset, pagination and search', async ({ page }) => {
  await fixture(page)
  await page.goto('/projects/alpha/crawler')
  await page.getByRole('navigation', { name: 'Crawl datasets' }).getByRole('button', { name: 'Network', exact: true }).click()
  await page.getByLabel('Search crawl records').fill('private')
  await page.getByRole('button', { name: 'Next crawl records' }).click()
  await expect(page.locator('.crawler-pagination')).toContainText('21–40')
  await nav(page, 'Results'); await nav(page, 'Crawler')
  await expect(page.getByLabel('Search crawl records')).toHaveValue('private')
  await expect(page.getByRole('navigation', { name: 'Crawl datasets' }).getByRole('button', { name: 'Network', exact: true })).toHaveAttribute('aria-current', 'page')
  await expect(page.locator('.crawler-pagination')).toContainText('21–40')
})

test('automatic scroll restoration also covers evidence lists without a special scroll hook', async ({ page }) => {
  await fixture(page)
  await page.goto('/projects/alpha/network/evidence')
  const list = page.locator('.evidence-list')
  await list.getByRole('button', { name: /^Evidence 30 / }).click()
  const point = await scrollTo(list, 900)
  await nav(page, 'Results'); await nav(page, 'Evidence')
  await expect(list.locator('.evidence-card.selected')).toContainText('Evidence 30')
  await position(list, point)
})

test('tool-run selection survives returning through the workspace navigation link', async ({ page }) => {
  await fixture(page)
  await page.goto('/projects/alpha/runs/remembered-run')
  await expect(page.getByRole('navigation', { name: 'Tool run selection' }).getByRole('link')).toHaveAttribute('aria-current', 'page')
  await nav(page, 'Results'); await nav(page, 'Tool runs')
  await expect(page).toHaveURL(/\/projects\/alpha\/runs$/)
  await expect(page.getByRole('navigation', { name: 'Tool run selection' }).getByRole('link')).toHaveAttribute('aria-current', 'page')
  await expect(page.locator('.run-detail-heading')).toBeVisible()
})

test('browser Back preserves a Results source filter on an explicit session link', async ({ page }) => {
  await fixture(page)
  await page.goto('/projects/alpha/results?session=session')
  const source = page.locator('.result-source-tabs button').nth(1)
  await source.click()
  const table = page.getByRole('region', { name: 'Results table' })
  await table.locator('tbody tr').nth(25).getByRole('checkbox').check()
  const point = await scrollTo(table, 600)
  await nav(page, 'History'); await page.goBack()
  await expect(page.getByLabel('Result session')).toHaveValue('session')
  await expect(source).toHaveClass('selected')
  await expect(page.getByRole('group', { name: 'results selection' })).toContainText('1 selected')
  await position(table, point)
})
