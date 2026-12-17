import { expect, test, type Page } from '@playwright/test'
const project = { id: 'selection', name: 'Selection fixture', target: 'https://example.test' }
const urls = ['http://one.example.test:8080/Admin?Q=One', 'https://two.example.test:8443/private', 'https://three.example.test/private']
const traffic = urls.map((url, index) => ({ id: `capture-${index}`, host: new URL(url).host, path: new URL(url).pathname + new URL(url).search, method: 'GET', status_code: 403, timestamp: '2026-12-01T10:00:00Z', tool_source: null, request: { url, headers: { Authorization: 'secret-must-not-transfer' }, body: 'private-payload' }, response: { status_code: 403, body: 'Denied' } }))
const specs = [{ key: 'max_requests', label: 'Per-target request budget', type: 'text', default: '8' }, { key: 'max_targets', label: 'Maximum batch targets', type: 'text', default: '200' }, { key: 'request_context', label: 'Request context', type: 'secret', default: '' }]
const registrations = [{ id: '403', label: '403 bypasser…', transform_id: 'composite:probe_403_bypass', kinds: ['url', 'subdomain', 'ip'], multiple: true, featured: true }, { id: 'future', label: 'Future endpoint tool', transform_id: 'future:tool', kinds: ['url'], multiple: false, featured: false }]
async function fixture(page: Page, bare = false) {
  const submissions: Record<string, unknown>[] = [], preflights: Record<string, unknown>[] = []
  let removed = false
  await page.route('**/api/v1/**', route => {
    const path = new URL(route.request().url()).pathname.replace('/api/v1', ''), method = route.request().method()
    const reply = (json: unknown) => route.fulfill({ json })
    if (path === '/auth/setup-status') return reply({ configured: true })
    if (path === '/auth/session') return reply({ username: 'fixture' })
    if (path === '/projects') return reply([project])
    if (path === '/projects/selection') return reply(project)
    if (path.endsWith('/scope')) return reply({ entries: [], include_subdomains: true })
    if (path === '/docker/tools') return reply([{ key: 'awe_403_bypass', display_name: '403 bypasser', param_specs: specs, source_metadata: { selection_actions: registrations } }])
    if (path.endsWith('/selection/preflight')) { preflights.push(route.request().postDataJSON()); return reply({ ready: true, tools: [{ tool_key: 'awe_403_bypass', ready: true, issues: [] }] }) }
    if (path === '/projects/selection/selection/transforms' && method === 'POST') { submissions.push(route.request().postDataJSON()); return reply({ id: 'job', operation_id: 'operation', status: 'queued' }) }
    if (path.endsWith('/transforms/job')) return reply({ id: 'job', operation_id: 'operation', status: 'completed', message: 'Completed' })
    if (path.endsWith('/transforms')) return reply([{ id: 'composite:probe_403_bypass', parameters: specs, requires_approval: true }, { id: 'future:tool', parameters: specs, requires_approval: false }])
    if (path.endsWith('/results')) {
      if (method === 'DELETE') { removed = true; return reply({ deleted_count: 1 }) }
      return reply(removed ? [] : urls.map((url, i) => ({ id: `result-${i}`, category: bare ? 'subdomain' : 'http', result_key: bare ? new URL(url).hostname : url, data: bare ? { domain: new URL(url).hostname, ...(i === 0 ? { urls: [url] } : {}) } : { url, status_code: 403 }, sources: ['fixture'], reviewed: false, session_id: 'session' })))
    }
    if (path.endsWith('/traffic')) return reply(traffic)
    if (path.includes('/traffic/')) return reply(traffic.find(item => path.endsWith(item.id)))
    return reply([])
  })
  return { submissions, preflights }
}
for (const surface of ['results', 'history', 'sitemap']) test(`${surface}: batch selection launches registered 403 tool with exact targets and no request secrets`, async ({ page }) => {
  const state = await fixture(page)
  await page.goto(`/projects/selection/${surface}`)
  const group = page.getByRole('group', { name: `${surface} selection` })
  await group.getByLabel('Select all listed items').check()
  await expect(group).toContainText('3 selected')
  await group.getByRole('button', { name: 'Actions for selected' }).click()
  const menu = page.getByRole('menu')
  await expect(menu.getByRole('menuitem', { name: '403 bypasser…', exact: true })).toBeEnabled()
  await menu.getByRole('menuitem', { name: '403 bypasser…', exact: true }).click()
  const dialog = page.getByRole('dialog', { name: '403 bypasser', exact: true })
  await expect(dialog).toContainText('3 unique targets')
  await expect(dialog.getByLabel('Request context', { exact: true })).toHaveValue('')
  await expect(dialog.getByRole('button', { name: 'Run tool', exact: true })).toBeDisabled()
  await dialog.getByRole('checkbox', { name: /Approve this active/ }).check()
  await dialog.getByRole('button', { name: 'Run tool', exact: true }).click()
  await expect.poll(() => state.submissions.length).toBe(1)
  expect((state.submissions[0].targets as Array<{ value: string }>).map(target => target.value).sort()).toEqual([...urls].sort())
  expect(JSON.stringify(state.submissions)).not.toMatch(/secret-must-not-transfer|private-payload/)
  expect(state.submissions[0]).toMatchObject({ transform_id: 'composite:probe_403_bypass', approved: true, parameters: { max_requests: '8' } })
  await expect(dialog.getByRole('link', { name: 'View run' })).toHaveAttribute('href', '/projects/selection/runs/operation')
})
test('results: ctrl/shift selection, right click preservation, filter reset and future tool subscription', async ({ page }) => {
  await fixture(page)
  await page.goto('/projects/selection/results')
  const rows = page.getByRole('region', { name: 'Results table' }).locator('tbody tr')
  await rows.nth(0).locator('td').nth(1).click()
  await rows.nth(2).locator('td').nth(1).click({ modifiers: ['Shift'] })
  await expect(page.getByRole('group', { name: 'results selection' })).toContainText('3 selected')
  await rows.nth(1).click({ button: 'right' })
  await page.getByRole('menuitem', { name: 'Run tool…', exact: true }).click()
  const menu = page.getByRole('menu')
  await menu.getByLabel('Search tool actions').fill('future')
  await expect(menu.getByRole('menuitem', { name: 'Future endpoint tool' })).toBeDisabled()
  await menu.press('Escape')
  await rows.nth(0).click()
  await rows.nth(0).press('Shift+F10')
  await page.getByRole('menuitem', { name: 'Run tool…', exact: true }).click()
  await menu.getByLabel('Search tool actions').fill('future')
  await expect(menu.getByRole('menuitem', { name: 'Future endpoint tool' })).toBeEnabled()
  await menu.getByRole('menuitem', { name: 'Future endpoint tool' }).click()
  await expect(page.getByRole('dialog', { name: 'Future endpoint tool' })).toBeVisible()
  await page.getByRole('button', { name: 'Close tool configuration' }).click()
  await page.getByLabel('Search results').fill('two.')
  await expect(page.getByRole('group', { name: 'results selection' })).toContainText('0 selected')
})
test('mixed results retain bare hosts and known URLs for adaptive discovery', async ({ page }) => {
  const state = await fixture(page, true)
  await page.goto('/projects/selection/results')
  await expect(page.getByRole('button', { name: /Live HTTP Hosts/ })).toHaveClass('selected')
  await page.getByRole('button', { name: /Subdomain Enum/ }).click()
  await page.getByLabel('Select all listed items').check()
  await page.getByRole('button', { name: 'Actions for selected' }).click()
  await page.getByRole('menuitem', { name: '403 bypasser…', exact: true }).click()
  await expect.poll(() => state.preflights.length).toBe(1)
  expect((state.preflights[0].targets as Array<{ kind: string; value: string }>).map(({ kind, value }) => ({ kind, value }))).toEqual([{ kind: 'url', value: urls[0] }, { kind: 'subdomain', value: 'two.example.test' }, { kind: 'subdomain', value: 'three.example.test' }])
})

test('context menu uses compact rows and keyboard focus follows the tool list', async ({ page }) => {
  await fixture(page)
  await page.goto('/projects/selection/results')
  await page.getByRole('button', { name: `Actions for ${urls[0]}`, exact: true }).click()
  const menu = page.getByRole('menu')
  const rows = await menu.getByRole('menuitem').evaluateAll(items => items.map(item => ({ height: item.getBoundingClientRect().height, padding: getComputedStyle(item).paddingTop })))
  expect(rows.every(row => row.height <= 27 && Number.parseFloat(row.padding) <= 4)).toBe(true)
  expect((await menu.boundingBox())!.height).toBeLessThan(330)
  await page.screenshot({ path: '/tmp/awe-selection-compact-menu.png' })
  await menu.getByRole('menuitem', { name: 'Run tool…', exact: true }).click()
  await expect(menu.getByLabel('Search tool actions')).toBeFocused()
  await menu.getByLabel('Search tool actions').press('ArrowDown')
  await expect(menu.getByRole('menuitem', { name: '← All actions', exact: true })).toBeFocused()
})

test('results defaults to Live HTTP Hosts even when only subdomain results exist', async ({ page }) => {
  await fixture(page, true)
  await page.goto('/projects/selection/results')
  await expect(page.getByRole('button', { name: /Live HTTP Hosts/ })).toHaveClass('selected')
  await expect(page.getByText('No results match this view.')).toBeVisible()
  await page.getByRole('button', { name: /Subdomain Enum/ }).click()
  await expect(page.getByRole('region', { name: 'Results table' }).locator('tbody tr')).toHaveCount(3)
})
