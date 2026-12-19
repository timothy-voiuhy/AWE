import { expect, test, type Page } from '@playwright/test'

test.describe.configure({ timeout: 60000 })
test.afterEach(async ({ page }) => { await page.unrouteAll({ behavior: 'ignoreErrors' }) })

async function fixture(page: Page, startup?: Promise<void>) {
  const state = { websocket: false, sse: false, unavailable: false, username: 'nav-activity-fixture', analysisCount: 0, analysisRevision: 'analysis-one', ids: { websocket: 'ws-one', sse: 'sse-one' }, polls: { websocket: 0, sse: 0, analysis: 0 }, limits: [] as string[] }
  await page.route('**/api/v1/**', async route => {
    const url = new URL(route.request().url()), path = url.pathname.replace('/api/v1', '')
    const reply = (json: unknown, status = 200) => route.fulfill({ json, status })
    if (path === '/auth/setup-status') return reply({ configured: true })
    if (path === '/auth/session') return reply({ username: state.username })
    if (path === '/projects') return reply([{ id: 'nav-one', name: 'One', target: 'example.test' }, { id: 'nav-two', name: 'Two', target: 'other.test' }])
    if (path === '/projects/nav-one' || path === '/projects/nav-two') return reply({ id: path.split('/').pop(), name: 'Project', target: 'example.test' })
    if (path.endsWith('/scope')) return reply({ entries: [], include_subdomains: true })
    if (path.endsWith('/collaborator/status')) {
      await startup
      if (state.unavailable) return reply({ detail: 'Inbox unavailable' }, 503)
      return reply({ total: 0, activity_revision: 'inbox-empty' })
    }
    if (path.endsWith('/static-analysis/status')) {
      state.polls.analysis++
      await startup
      if (state.unavailable) return reply({ detail: 'Analysis database unavailable' }, 503)
      return reply({ observation_count: path.includes('/nav-two/') ? 0 : state.analysisCount, observation_revision: state.analysisRevision,
        generation: 'one', settings: { enabled: true }, phase: 'idle', worker_running: true, last_warnings: [], processed: 1, partial: 0, skipped: 0, failed: 0 })
    }
    if (path.endsWith('/static-analysis/findings')) return reply({ items: [], total: 0, category_counts: {}, page: 1, page_size: 50 })
    if (path.endsWith('/websockets') || path.endsWith('/sse/connections')) {
      const kind = path.endsWith('/websockets') ? 'websocket' : 'sse'
      state.polls[kind]++
      state.limits.push(url.searchParams.get('limit') || '')
      await startup
      if (state.unavailable) return reply({ detail: 'Capture database unavailable' }, 503)
      return reply(!path.includes('/nav-two/') && state[kind] ? [{ id: state.ids[kind], host: 'example.test', path: '/stream', opened_at: '2026-12-01T10:00:00Z', method: 'GET', status: 'connected', source: 'proxy', frame_count: 0, event_count: 0 }] : [])
    }
    return reply([])
  })
  return state
}
const dot = (page: Page, kind: string) => page.locator(`.nav-activity-dot[data-feature="${kind}"]`)
async function baseline(page: Page, project = 'nav-one', username = 'nav-activity-fixture') {
  await expect.poll(() => page.evaluate(({ project, username }) => ['static-analysis', 'websockets', 'sse'].every(kind => localStorage.getItem('awe-nav-activity:v1:' + JSON.stringify([username, project, kind])) !== null), { project, username })).toBe(true)
}

test('WebSocket and SSE discoveries pulse independently while another page is open', async ({ page }) => {
  const state = await fixture(page)
  await page.clock.install()
  await page.goto('/projects/nav-one/history')
  await expect.poll(() => state.polls.websocket).toBeGreaterThan(0)
  await expect.poll(() => state.polls.sse).toBeGreaterThan(0)
  await baseline(page)
  await expect(page.locator('.nav-activity-dot')).toHaveCount(0)
  state.websocket = true
  await page.clock.runFor(5500)
  await expect(dot(page, 'websockets')).toHaveAccessibleName('Captured WebSocket traffic available')
  await expect(dot(page, 'sse')).toHaveCount(0)
  state.sse = true
  await page.clock.runFor(5500)
  await expect(dot(page, 'sse')).toHaveAccessibleName('Captured SSE traffic available')
  await expect(dot(page, 'websockets')).toHaveCSS('animation-name', 'awe-activity-glow')
  await expect(dot(page, 'sse')).toHaveCSS('background-color', 'rgb(251, 146, 60)')
  expect(state.limits.every(limit => limit === '1')).toBe(true)
  state.websocket = false
  await page.clock.runFor(5500)
  await expect(dot(page, 'websockets')).toHaveCount(0)
  await expect(dot(page, 'sse')).toHaveCount(1)
  await page.emulateMedia({ reducedMotion: 'reduce' })
  await expect(dot(page, 'sse')).toHaveCSS('animation-name', 'none')
})

test('traffic indicators follow project changes and clear on unavailable capture status', async ({ page }) => {
  const state = await fixture(page)
  state.websocket = state.sse = true
  await page.clock.install()
  await page.goto('/projects/nav-one/history')
  await baseline(page)
  await expect(page.locator('.nav-activity-dot')).toHaveCount(0)
  state.ids = { websocket: 'ws-two', sse: 'sse-two' }
  await page.clock.runFor(5500)
  await expect(page.locator('.nav-activity-dot')).toHaveCount(2)
  // Project navigation within the same mounted application must not reuse another project's data.
  await page.evaluate(() => { history.pushState(null, '', '/projects/nav-two/history'); dispatchEvent(new PopStateEvent('popstate')) })
  await expect(page.getByRole('link', { name: 'WebSockets', exact: true })).toHaveAttribute('href', '/projects/nav-two/websockets')
  await baseline(page, 'nav-two')
  await expect(page.locator('.nav-activity-dot')).toHaveCount(0)
  await page.evaluate(() => { history.pushState(null, '', '/projects/nav-one/history'); dispatchEvent(new PopStateEvent('popstate')) })
  await expect(page.locator('.nav-activity-dot')).toHaveCount(2)
  state.unavailable = true
  await page.clock.runFor(7500)
  await expect(page.locator('.nav-activity-dot')).toHaveCount(0)
})

test('opening a traffic page acknowledges only that feature and new connections relight it', async ({ page }) => {
  const state = await fixture(page)
  state.websocket = state.sse = true
  await page.clock.install()
  await page.goto('/projects/nav-one/history')
  await baseline(page)
  state.ids = { websocket: 'ws-new', sse: 'sse-new' }
  await page.clock.runFor(5500)
  await expect(page.locator('.nav-activity-dot')).toHaveCount(2)
  await page.getByRole('link', { name: 'WebSockets', exact: true }).click()
  await expect(page.getByRole('textbox', { name: 'WebSocket URL', exact: true })).toBeVisible()
  await expect(dot(page, 'websockets')).toHaveCount(0)
  await expect(dot(page, 'sse')).toHaveCount(1)
  await page.getByRole('link', { name: 'History', exact: true }).click()
  await page.clock.runFor(5500)
  await expect(dot(page, 'websockets')).toHaveCount(0)
  state.ids.websocket = 'ws-two'
  await page.clock.runFor(5500)
  await expect(dot(page, 'websockets')).toHaveCount(1)
  await page.getByRole('link', { name: 'SSE', exact: true }).click()
  await expect(dot(page, 'sse')).toHaveCount(0)
  await expect(dot(page, 'websockets')).toHaveCount(1)
  await page.getByRole('link', { name: 'History', exact: true }).click()
  await page.reload()
  await expect(dot(page, 'sse')).toHaveCount(0)
  state.ids.sse = 'sse-two'
  await page.clock.runFor(5500)
  await expect(dot(page, 'sse')).toHaveCount(1)
})

test('historical observations and traffic stay quiet until new discoveries arrive', async ({ page }) => {
  let release!: () => void
  const startup = new Promise<void>(resolve => { release = resolve })
  const state = await fixture(page, startup)
  state.websocket = state.sse = true; state.analysisCount = 12
  await page.clock.install()
  await page.goto('/projects/nav-one/history')
  await expect.poll(() => state.polls.analysis).toBeGreaterThan(0)
  await expect.poll(() => state.polls.websocket).toBeGreaterThan(0)
  await expect.poll(() => state.polls.sse).toBeGreaterThan(0)
  await expect(page.locator('.nav-activity-dot')).toHaveCount(0)
  expect(await page.evaluate(() => Object.keys(localStorage).filter(key => key.startsWith('awe-nav-activity:v1:')).length)).toBe(0)
  release()
  await baseline(page)
  await page.clock.runFor(5500)
  await expect(page.locator('.nav-activity-dot')).toHaveCount(0)
  state.ids = { websocket: 'ws-two', sse: 'sse-two' }; state.analysisRevision = 'analysis-two'
  await page.clock.runFor(5500)
  await expect(page.locator('.nav-activity-dot')).toHaveCount(3)
  await expect(dot(page, 'static-analysis')).toHaveAccessibleName('12 static analysis observations found')
})

test('acknowledgements survive a fresh app session while offline discoveries still notify', async ({ page, browser, baseURL }) => {
  const state = await fixture(page)
  state.websocket = state.sse = true; state.analysisCount = 12
  await page.clock.install()
  await page.goto('/projects/nav-one/history'); await baseline(page)
  state.ids = { websocket: 'ws-two', sse: 'sse-two' }; state.analysisRevision = 'analysis-two'
  await page.clock.runFor(5500)
  await expect(page.locator('.nav-activity-dot')).toHaveCount(3)
  for (const feature of ['Static analysis', 'WebSockets', 'SSE']) {
    await page.getByRole('link', { name: feature, exact: true }).click()
    await expect(page.getByRole('link', { name: feature, exact: true })).toHaveClass('active')
    await page.clock.runFor(5500)
  }
  await expect(page.locator('.nav-activity-dot')).toHaveCount(0)
  // storageState contains localStorage, never sessionStorage. A new context also
  // has a fresh JS module cache, matching a desktop/browser restart.
  const storageState = await page.context().storageState()
  const context = await browser.newContext({ storageState, baseURL })
  try {
    const restarted = await context.newPage(), restored = await fixture(restarted)
    restored.websocket = restored.sse = true; restored.analysisCount = 12
    restored.ids = { ...state.ids }; restored.analysisRevision = state.analysisRevision
    await restarted.clock.install()
    await restarted.goto('/projects/nav-one/history'); await baseline(restarted)
    await expect.poll(() => restored.polls.sse).toBeGreaterThan(0)
    await restarted.clock.runFor(5500)
    await expect(restarted.locator('.nav-activity-dot')).toHaveCount(0)
  } finally { await context.close() }
  // An unacknowledged change that occurs while the app is closed is still new.
  const offline = await browser.newContext({ storageState, baseURL })
  try {
    const reopened = await offline.newPage(), changed = await fixture(reopened)
    changed.websocket = changed.sse = true; changed.analysisCount = 12
    changed.ids = { websocket: 'ws-offline', sse: 'sse-offline' }; changed.analysisRevision = 'analysis-offline'
    await reopened.goto('/projects/nav-one/history')
    await expect(reopened.locator('.nav-activity-dot')).toHaveCount(3)
  } finally { await offline.close() }
})

test('a failed initial request cannot mark historical results as new after recovery', async ({ page }) => {
  const state = await fixture(page)
  state.websocket = state.sse = true; state.analysisCount = 5; state.unavailable = true
  await page.clock.install()
  await page.goto('/projects/nav-one/history')
  await page.clock.runFor(7500)
  await expect(page.locator('.nav-activity-dot')).toHaveCount(0)
  expect(await page.evaluate(() => Object.keys(localStorage).filter(key => key.startsWith('awe-nav-activity:v1:')).length)).toBe(0)
  state.unavailable = false
  await page.clock.runFor(5500); await baseline(page)
  await expect(page.locator('.nav-activity-dot')).toHaveCount(0)
  state.ids.websocket = 'ws-after-recovery'; state.analysisRevision = 'analysis-after-recovery'
  await page.clock.runFor(5500)
  await expect(dot(page, 'websockets')).toHaveCount(1)
  await expect(dot(page, 'static-analysis')).toHaveCount(1)
})

test('acknowledging in another browser tab clears the corresponding indicator', async ({ page }) => {
  const state = await fixture(page)
  await page.clock.install()
  await page.goto('/projects/nav-one/history'); await baseline(page)
  state.websocket = true
  await page.clock.runFor(5500)
  await expect(dot(page, 'websockets')).toHaveCount(1)
  const second = await page.context().newPage()
  try {
    const other = await fixture(second); other.websocket = true
    await second.goto('/projects/nav-one/websockets')
    await expect(second.getByRole('textbox', { name: 'WebSocket URL', exact: true })).toBeVisible()
    await expect(dot(page, 'websockets')).toHaveCount(0)
  } finally { await second.close() }
})

test('an older open page preserves a newer acknowledgement from another tab', async ({ page }) => {
  const state = await fixture(page); state.websocket = true
  await page.clock.install()
  await page.goto('/projects/nav-one/websockets'); await baseline(page)
  await expect(page.getByRole('textbox', { name: 'WebSocket URL', exact: true })).toBeVisible()
  const second = await page.context().newPage()
  try {
    const other = await fixture(second); other.websocket = true; other.ids.websocket = 'ws-newer'
    await second.goto('/projects/nav-one/websockets')
    await expect(second.getByRole('textbox', { name: 'WebSocket URL', exact: true })).toBeVisible()
    const marker = () => page.evaluate(() => JSON.parse(localStorage.getItem('awe-nav-activity:v1:' + JSON.stringify(['nav-activity-fixture', 'nav-one', 'websockets']))!))
    await expect.poll(marker).toBe('ws-newer')
    // This tab still polls an older snapshot, but has already acknowledged it.
    await page.clock.runFor(5500)
    expect(await marker()).toBe('ws-newer')
    await expect(dot(page, 'websockets')).toHaveCount(0)
  } finally { await second.close() }
})
