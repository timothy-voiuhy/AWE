import { expect, test, type Page } from '@playwright/test'
import { readFile } from 'node:fs/promises'

function observation(index: number) {
  return { id: `item-${index}`, rule_id: 'reflection', kind: 'reflection', title: `Reflected input ${index}`, description: 'An observed reflection requires contextual review; this is not a confirmed vulnerability.',
    confidence: 'high', severity: 'info', method: 'GET', url: `https://example.test/search/${index}?q=captured-value`, details: { parameter: 'query', context: 'HTML text' },
    status: 'new', notes: '', count: 2, first_seen: '2026-12-01T10:00:00Z', last_seen: '2026-12-01T10:00:00Z',
    evidence: [{ capture_id: `capture-${index}`, section: 'response.body', line: 3, column: 4, offset: 20, length: 8, snippet: '<p>example reflection</p>', snippet_start: 0 }] }
}
async function fixture(page: Page) {
  const state = { items: Array.from({ length: 75 }, (_, i) => observation(i)), calls: 0, settingsCalls: [] as Record<string, unknown>[], evidenceCalls: 0,
    status: { generation: 'one', observation_revision: 'revision-one', phase: 'idle', worker_running: true, settings: { enabled: true, delay_ms: 1000, max_body_bytes: 524288, disabled_rules: [] as string[] },
      processed: 85, observation_count: 75, partial: 2, skipped: 3, failed: 0, limited: 0, last_error: '', last_warnings: [], last_processed_at: null, max_findings: 10000, engine_version: '2',
      rules: [{ id: 'reflection', name: 'Request reflections', category: 'reflections', description: 'Observed input, not a confirmed vulnerability.' }, { id: 'javascript', name: 'JavaScript analysis', category: 'javascript', description: 'Offline syntax tree extraction.' }] } }
  await page.route('**/api/v1/**', route => {
    const url = new URL(route.request().url()), path = url.pathname.replace('/api/v1', ''), method = route.request().method()
    const reply = (json: unknown, status = 200) => route.fulfill({ json, status })
    if (path === '/auth/setup-status') return reply({ configured: true })
    if (path === '/auth/session') return reply({ username: 'static-analysis-fixture' })
    if (path === '/projects') return reply([{ id: 'analysis-fixture', name: 'Analysis', target: 'example.test' }])
    if (path === '/projects/analysis-fixture') return reply({ id: 'analysis-fixture', name: 'Analysis', target: 'example.test' })
    if (path.endsWith('/scope')) return reply({ entries: [], include_subdomains: true })
    if (path.endsWith('/static-analysis/status')) return reply(state.status)
    if (path.endsWith('/static-analysis/settings')) {
      const data = route.request().postDataJSON(); state.settingsCalls.push(data); state.status.settings = data
      state.status.phase = data.enabled ? 'idle' : 'paused'
      return reply(state.status)
    }
    if (path.endsWith('/static-analysis/reanalyze') || path.endsWith('/static-analysis/findings') && method === 'DELETE') {
      state.status.generation = 'two'; state.items = []; state.status.observation_count = 0
      if (method === 'DELETE') { state.status.settings.enabled = false; state.status.phase = 'paused' }
      return reply(state.status)
    }
    if (path.endsWith('/static-analysis/export')) return reply({ items: state.items, passive_only: true })
    if (path.endsWith('/static-analysis/findings')) {
      state.calls++
      const category = url.searchParams.get('category'), search = url.searchParams.get('search'), status = url.searchParams.get('status')
      const items = state.items.filter(item => (!category || category === 'reflections') && (!search || JSON.stringify(item).includes(search)) && (!status || status === item.status))
      const pageNo = Number(url.searchParams.get('page') || '1')
      return reply({ items: items.slice((pageNo - 1) * 50, pageNo * 50).map(({ evidence: _evidence, ...item }) => item), total: items.length, category_counts: { reflections: state.items.length }, page: pageNo, page_size: 50 })
    }
    if (path.includes('/static-analysis/findings/')) {
      const id = path.split('/findings/')[1].split('/')[0], item = state.items.find(item => item.id === id)
      if (!item) return reply({ detail: 'Observation not found' }, 404)
      if (path.endsWith('/evidence')) { state.evidenceCalls++; return reply({ id: 'evidence-one' }, 201) }
      if (method === 'PATCH') Object.assign(item, route.request().postDataJSON())
      return reply(item)
    }
    return reply([])
  })
  return state
}
const inspector = (page: Page) => page.getByRole('complementary', { name: 'Observation details' })
const table = (page: Page) => page.locator('.analysis-table-scroll')
async function activityBaseline(page: Page) {
  await expect.poll(() => page.evaluate(() => localStorage.getItem('awe-nav-activity:v1:' + JSON.stringify(['static-analysis-fixture', 'analysis-fixture', 'static-analysis'])) !== null)).toBe(true)
}

test('navigation, evidence inspection, review, export and source links', async ({ page }, testInfo) => {
  const state = await fixture(page)
  await page.goto('/projects/analysis-fixture/static-analysis')
  await expect(page.getByRole('link', { name: 'Static analysis', exact: true })).toHaveClass('active')
  await page.getByRole('button', { name: 'Reflected input 0', exact: false }).first().click()
  await expect(inspector(page).getByRole('heading', { name: 'Reflected input 0', exact: true })).toBeVisible()
  await expect(inspector(page)).toContainText('not a confirmed vulnerability')
  await expect(inspector(page).getByRole('link', { name: 'Open captured request' })).toHaveAttribute('href', '/projects/analysis-fixture/sitemap?request=capture-0&reveal=1')
  await inspector(page).getByLabel('Review status').selectOption('reviewed')
  await inspector(page).getByLabel('Notes').fill('Checked the response context')
  await inspector(page).getByRole('button', { name: 'Save review', exact: true }).click()
  await expect(inspector(page).getByText('Review saved', { exact: true })).toBeVisible()
  expect(state.items[0].notes).toBe('Checked the response context')
  await inspector(page).getByRole('button', { name: 'Save to evidence' }).click()
  await expect.poll(() => state.evidenceCalls).toBe(1)
  await page.getByRole('combobox', { name: 'Review status', exact: true }).first().selectOption('reviewed')
  await expect(table(page).locator('tbody tr')).toHaveCount(1)
  await page.getByLabel('Static analysis options').click()
  const downloaded = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Export observations' }).click()
  expect((await downloaded).suggestedFilename()).toBe('static-analysis.json')
  await page.screenshot({ path: testInfo.outputPath('workspace.png') })
})

test('new observations and filters preserve the chosen evidence and focused notes', async ({ page }) => {
  const state = await fixture(page)
  await page.clock.install()
  await page.goto('/projects/analysis-fixture/static-analysis')
  await page.getByRole('button', { name: /^Reflected input 4 / }).click()
  const notes = inspector(page).getByLabel('Notes')
  await notes.fill('Unsaved investigation')
  await notes.focus()
  const calls = state.calls
  state.items = [observation(100), ...state.items]
  await page.clock.runFor(5500)
  await expect.poll(() => state.calls).toBeGreaterThan(calls)
  await expect(table(page)).toContainText('Reflected input 100')
  await expect(inspector(page).getByRole('heading', { name: 'Reflected input 4', exact: true })).toBeVisible()
  await expect(notes).toBeFocused()
  await expect(notes).toHaveValue('Unsaved investigation')
  await page.getByLabel('Search observations').fill('no-match')
  await expect(table(page)).toContainText('No observations match')
  await expect(inspector(page)).toContainText('Reflected input 4')
})

test('results and evidence scroll independently, paging and navigation state persist', async ({ page }) => {
  await fixture(page)
  await page.goto('/projects/analysis-fixture/static-analysis')
  await expect(table(page).locator('tbody tr')).toHaveCount(50)
  const dimensions = await page.locator('.static-analysis-page').evaluate(element => {
    const table = element.querySelector('.analysis-table-scroll')!, categories = element.querySelector('.analysis-categories')!
    return { tableScrolls: table.scrollHeight > table.clientHeight, pageScrolls: element.scrollHeight > element.clientHeight + 1, categoriesScroll: categories.scrollHeight > categories.clientHeight + 1 }
  })
  expect(dimensions).toEqual({ tableScrolls: true, pageScrolls: false, categoriesScroll: false })
  await page.getByRole('button', { name: 'Next observations' }).click()
  await expect(table(page)).toContainText('Reflected input 50')
  await expect(table(page).locator('tbody tr')).toHaveCount(25)
  await page.getByRole('button', { name: /^Reflected input 60 / }).click()
  await table(page).evaluate(element => { element.scrollTop = 450; element.dispatchEvent(new Event('scroll')) })
  await page.getByRole('link', { name: 'History', exact: true }).click()
  await page.getByRole('link', { name: 'Static analysis', exact: true }).click()
  await expect(page.getByText('Page 2 / 2', { exact: true })).toBeVisible()
  await expect(inspector(page).getByRole('heading', { name: 'Reflected input 60', exact: true })).toBeVisible()
  await expect.poll(() => table(page).evaluate(element => element.scrollTop)).toBeGreaterThan(300)
})

test('settings, pause, categories and clear controls work', async ({ page }) => {
  const state = await fixture(page)
  await page.goto('/projects/analysis-fixture/static-analysis')
  await page.getByRole('button', { name: 'Pause', exact: true }).click()
  await expect(page.getByRole('button', { name: 'Resume', exact: true })).toBeVisible()
  await page.getByRole('button', { name: 'Resume', exact: true }).click()
  await expect(page.getByRole('button', { name: 'Pause', exact: true })).toBeVisible()
  await page.getByLabel('Static analysis options').click()
  await page.getByRole('button', { name: 'Analysis settings', exact: true }).click()
  const dialog = page.getByRole('dialog', { name: 'Analysis settings' })
  await expect(dialog).toBeVisible()
  await dialog.getByLabel('Delay between captures').fill('1500')
  await dialog.getByLabel('JavaScript analysis').uncheck()
  await dialog.getByRole('button', { name: 'Save settings' }).click()
  await expect(dialog).toHaveCount(0)
  expect(state.status.settings.delay_ms).toBe(1500)
  expect(state.status.settings.disabled_rules).toEqual(['javascript'])
  await page.getByRole('navigation', { name: 'Analysis categories' }).getByRole('button', { name: /JavaScript/ }).click()
  await expect(table(page)).toContainText('No observations match')
  await page.getByLabel('Static analysis options').click()
  page.once('dialog', dialog => dialog.accept())
  await page.getByRole('button', { name: 'Clear and pause', exact: true }).click()
  await expect(page.getByRole('button', { name: 'Resume', exact: true })).toBeVisible()
  expect(state.items).toHaveLength(0)
})

test('compact screens retain scrollable results and readable observation controls', async ({ page }) => {
  await page.setViewportSize({ width: 430, height: 900 })
  await fixture(page)
  await page.goto('/projects/analysis-fixture/static-analysis')
  await expect(table(page).locator('tbody tr')).toHaveCount(50)
  await page.getByRole('button', { name: /^Reflected input 0 / }).click()
  await expect(inspector(page).getByRole('heading', { name: 'Reflected input 0', exact: true })).toBeVisible()
  const dimensions = await page.locator('.static-analysis-page').evaluate(element => ({ scrolls: element.scrollHeight > element.clientHeight + 1, tooWide: element.scrollWidth > element.clientWidth + 1 }))
  expect(dimensions).toEqual({ scrolls: false, tooWide: false })
  const color = await page.locator('.analysis-observation').first().evaluate(element => getComputedStyle(element).color)
  expect(color).not.toBe('rgb(0, 0, 0)')
})

test('the orange nav indicator updates from other pages, clears, and respects reduced motion', async ({ page }) => {
  const state = await fixture(page)
  state.status.observation_count = 0
  await page.clock.install()
  await page.goto('/projects/analysis-fixture/history')
  await activityBaseline(page)
  const link = page.getByRole('link', { name: 'Static analysis', exact: true }), dot = link.locator('.nav-activity-dot[data-feature="static-analysis"]')
  await expect(dot).toHaveCount(0)
  state.status.observation_count = 3
  await page.clock.runFor(5500)
  await expect(dot).toHaveAccessibleName('3 static analysis observations found')
  await link.scrollIntoViewIfNeeded()
  const placement = await link.evaluate(element => {
    const badge = element.querySelector('.nav-activity-dot[data-feature="static-analysis"]')!, rect = badge.getBoundingClientRect(), parent = element.getBoundingClientRect(), style = getComputedStyle(badge)
    return { x: rect.left - parent.left, y: rect.top - parent.top, color: style.backgroundColor, animation: style.animationName }
  })
  expect(placement.x).toBeLessThan(12); expect(placement.y).toBeLessThan(10)
  expect(placement.color).toBe('rgb(251, 146, 60)')
  expect(placement.animation).toBe('awe-activity-glow')
  await page.emulateMedia({ reducedMotion: 'reduce' })
  await expect(dot).toHaveCSS('animation-name', 'none')
  state.status.observation_count = 0
  await page.clock.runFor(5500)
  await expect(dot).toHaveCount(0)
})

test('the nav indicator belongs to the current project', async ({ page }) => {
  const state = await fixture(page)
  await page.clock.install()
  await page.route('**/projects/analysis-empty/static-analysis/status', route => route.fulfill({ json: { observation_count: 0 } }))
  await page.goto('/projects/analysis-fixture/history')
  await activityBaseline(page)
  state.status.observation_revision = 'revision-two'
  await page.clock.runFor(5500)
  await expect(page.locator('.nav-activity-dot[data-feature="static-analysis"]')).toHaveAccessibleName('75 static analysis observations found')
  await page.goto('/projects/analysis-empty/history')
  await expect(page.getByRole('link', { name: 'Static analysis', exact: true })).toHaveAttribute('href', '/projects/analysis-empty/static-analysis')
  await expect(page.locator('.nav-activity-dot[data-feature="static-analysis"]')).toHaveCount(0)
})

test('opening analysis acknowledges discoveries until a new observation is found', async ({ page }) => {
  const state = await fixture(page)
  await page.clock.install()
  await page.goto('/projects/analysis-fixture/history')
  await activityBaseline(page)
  const dot = page.locator('.nav-activity-dot[data-feature="static-analysis"]')
  await expect(dot).toHaveCount(0)
  state.status.observation_revision = 'revision-unseen'
  await page.clock.runFor(5500)
  await expect(dot).toHaveCount(1)
  await page.getByRole('link', { name: 'Static analysis', exact: true }).click()
  await expect(table(page).locator('tbody tr')).toHaveCount(50)
  await expect(dot).toHaveCount(0)
  await page.getByRole('link', { name: 'History', exact: true }).click()
  await page.clock.runFor(5500)
  await expect(dot).toHaveCount(0)
  await page.reload()
  await expect(dot).toHaveCount(0)
  state.status.observation_revision = 'revision-two' // A new finding can arrive even when total counts are unchanged.
  await page.clock.runFor(5500)
  await expect(dot).toHaveCount(1)
})

test('captured values remain visible in the inspector and JSON export as text', async ({ page }) => {
  const state = await fixture(page)
  const item = state.items[0], value = 'actual-token-from-capture'
  item.url = 'https://user:pass@example.test/search?token=actual-value#section'
  Object.assign(item.details, { value, cookie: 'session=actual-cookie' })
  const snippet = `<script>window.aweCapturedScriptExecuted=true</script> token=${value}`
  item.evidence[0].snippet = snippet
  await page.goto('/projects/analysis-fixture/static-analysis')
  await page.getByRole('button', { name: /^Reflected input 0 / }).click()
  await expect(inspector(page)).toContainText(item.url)
  await expect(inspector(page)).toContainText(value)
  await expect(inspector(page)).toContainText('session=actual-cookie')
  await expect(inspector(page)).toContainText(snippet)
  expect(await page.evaluate(() => 'aweCapturedScriptExecuted' in window)).toBe(false)
  await page.getByLabel('Static analysis options').click()
  const downloaded = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Export observations', exact: true }).click()
  const file = await (await downloaded).path()
  const data = JSON.parse(await readFile(file!, 'utf8'))
  expect(data.items[0].details.value).toBe(value)
  expect(data.items[0].url).toBe(item.url)
  expect(data.items[0].evidence[0].snippet).toBe(snippet)
})
