import { expect, test, type Page } from '@playwright/test'
function capture(id: string, seconds = 0) {
  return { id, host: 'example.test', path: `/${id}`, method: 'GET', status_code: 200, timestamp: `2026-12-01T10:00:${String(seconds).padStart(2, '0')}Z`, tool_source: null,
    request: { method: 'GET', url: `https://example.test/${id}`, headers: {}, body: `Request ${id}` },
    response: { status_code: 200, headers: { 'Content-Type': 'text/plain' }, body: `Response ${id}` } }
}
async function fixture(page: Page) {
  const entries = new Map(['first', 'older', 'newest'].map(id => [id, capture(id)]))
  const state = { listed: ['first', 'older'], detailCalls: [] as string[], listCalls: 0, deleted: new Set<string>() }
  await page.route('**/api/v1/**', route => {
    const path = new URL(route.request().url()).pathname.replace('/api/v1', '')
    const reply = (json: unknown) => route.fulfill({ json })
    if (path === '/auth/setup-status') return reply({ configured: true })
    if (path === '/auth/session') return reply({ username: 'history-live-fixture' })
    if (path === '/projects') return reply([{ id: 'live-history', name: 'History', target: 'example.test' }])
    if (path === '/projects/live-history') return reply({ id: 'live-history', target: 'example.test' })
    if (path.endsWith('/scope')) return reply({ entries: [], include_subdomains: true })
    if (path.endsWith('/traffic')) { state.listCalls++; return reply(state.listed.filter(id => !state.deleted.has(id)).map(id => ({ ...entries.get(id)!, request: { url: entries.get(id)!.request.url }, response: {} }))) }
    if (path.includes('/traffic/')) {
      const id = path.split('/').pop()!
      if (route.request().method() === 'DELETE') { state.deleted.add(id); return reply({ deleted: true }) }
      state.detailCalls.push(id)
      if (state.deleted.has(id)) return route.fulfill({ status: 404, json: { detail: 'Capture no longer exists' } })
      return reply(entries.get(id))
    }
    return reply([])
  })
  return state
}
async function poll(page: Page, state: { listCalls: number }) {
  const before = state.listCalls
  await page.clock.runFor(5100)
  await expect.poll(() => state.listCalls).toBeGreaterThan(before)
}
const detail = (page: Page) => page.locator('.history-detail')
const row = (page: Page, id: string) => page.locator('.history-table-wrap tbody tr').filter({ has: page.locator('code', { hasText: new RegExp(`^/${id}$`) }) })

test('the initially displayed request stays pinned while new captures arrive', async ({ page }) => {
  const state = await fixture(page)
  await page.clock.install()
  await page.goto('/projects/live-history/history')
  await expect(detail(page)).toContainText('Request first')
  await page.locator('.history-detail-tabs').getByRole('button', { name: 'response', exact: true }).click()
  await expect(detail(page)).toContainText('Response first')
  const editor = detail(page).locator('.cm-content')
  await editor.focus()
  state.listed = ['newest', 'first', 'older']
  await poll(page, state)
  await expect(row(page, 'newest')).toHaveCount(1)
  await expect(row(page, 'first')).toHaveClass('selected')
  await expect(detail(page)).toContainText('Response first')
  expect(state.detailCalls).not.toContain('newest')
  await expect(editor).toBeFocused()
  await poll(page, state)
  await expect(detail(page)).toContainText('Response first')
})

test('a chosen request remains inspectable after it leaves the live window or is hidden by filters', async ({ page }) => {
  const state = await fixture(page)
  await page.clock.install()
  await page.goto('/projects/live-history/history')
  await row(page, 'older').locator('.history-path').click()
  await expect(detail(page)).toContainText('Request older')
  state.listed = ['newest'] // Simulates the selected capture aging out of the bounded summaries.
  await poll(page, state)
  await expect(row(page, 'older')).toHaveCount(0)
  await expect(detail(page)).toContainText('Request older')
  expect(state.detailCalls).not.toContain('newest')
  await page.getByLabel('History options').click()
  await page.getByRole('button', { name: 'Show filters', exact: true }).click()
  await page.getByPlaceholder('Search URL, headers, or body…').fill('does-not-match')
  await expect(page.getByText('No requests match the active filters.')).toBeVisible()
  await expect(detail(page)).toContainText('Request older')
  await page.getByRole('button', { name: 'Reset', exact: true }).click()
  await row(page, 'newest').locator('.history-path').click()
  await expect(detail(page)).toContainText('Request newest')
})

test('returning to History fetches the pinned capture directly even when it is no longer listed', async ({ page }) => {
  const state = await fixture(page)
  await page.goto('/projects/live-history/history')
  await row(page, 'older').locator('.history-path').click()
  await expect(detail(page)).toContainText('Request older')
  state.listed = ['newest']
  state.detailCalls = []
  await page.reload()
  await expect(row(page, 'newest')).toHaveCount(1)
  await expect(detail(page)).toContainText('Request older')
  expect(state.detailCalls).toContain('older')
  expect(state.detailCalls).not.toContain('newest')
})

test('deleting the inspected request allows the next request to be chosen', async ({ page }) => {
  const state = await fixture(page)
  await page.goto('/projects/live-history/history')
  await expect(detail(page)).toContainText('Request first')
  page.once('dialog', dialog => dialog.accept())
  await detail(page).getByRole('button', { name: 'Delete', exact: true }).click()
  await expect.poll(() => state.deleted.has('first')).toBe(true)
  await expect(detail(page)).toContainText('Request older')
  await expect(row(page, 'older')).toHaveClass('selected')
})
