import { expect, test, type Page } from '@playwright/test'

async function fixture(page: Page) {
  const settings = { paused: false, capture_enabled: true, capture_patterns: ['.'], intercept_enabled: false, intercept_patterns: [] as string[], log_level: 'INFO' }
  const state = { settings, online: true, pending: [{ id: 'queued', method: 'POST', host: 'example.test', url: 'https://example.test/api', headers: [['content-type', 'application/json']], body_b64: btoa('{"original":true}') }], patches: [] as Record<string, unknown>[], project: '', detailLoads: 0, decisions: [] as Record<string, unknown>[] }
  const status = () => ({ online: state.online, settings: state.online ? state.settings : null, error: state.online ? undefined : 'AWE proxy is unavailable', stats: { active_connections: 2, observed_requests: 8, captured_requests: 6 }, listener: { host: '127.0.0.1', port: 8199 }, started_at: 1796036400 })
  const row = { id: 'capture', project_id: 'test-project', host: 'example.test', path: '/api/long/path', method: 'GET', status_code: 200, timestamp: '2026-11-30T10:00:00Z', request: { method: 'GET', url: 'https://example.test/api/long/path' }, response: {} }
  await page.route('**/api/v1/**', route => {
    const url = new URL(route.request().url()), path = url.pathname.replace('/api/v1', '')
    const json = (body: unknown) => route.fulfill({ json: body })
    if (path === '/auth/setup-status') return json({ configured: true })
    if (path === '/auth/session') return json({ username: 'fixture' })
    if (path === '/projects') return json([{ id: 'test-project', name: 'Proxy fixture', target: 'example.test' }])
    if (path === '/proxy/info') return json({ host: 'localhost', port: 8199, scheme: 'http', certificate_url: '/api/v1/proxy/certificate' })
    if (path === '/proxy/status') return json(status())
    if (path === '/proxy/settings') {
      const patch = route.request().postDataJSON()
      if (patch.capture_patterns?.includes('[')) return route.fulfill({ status: 400, json: { detail: 'Invalid host regular expression' } })
      state.patches.push(patch); Object.assign(state.settings, patch)
      if (patch.intercept_enabled === false) state.pending = []
      return json(status())
    }
    if (path === '/proxy/pending') return json(state.pending)
    if (path === '/proxy/pending/queued') { state.decisions.push(route.request().postDataJSON()); state.pending = []; return json({ resolved: true }) }
    if (path === '/proxy/activity') { state.project = url.searchParams.get('project_id') || ''; return json([row]) }
    if (path === '/proxy/activity/capture') { state.detailLoads++; return json({ ...row, request: { ...row.request, headers: { authorization: 'Bearer fixture' }, body: '' }, response: { status_code: 200, reason: 'OK', headers: { 'content-type': 'application/json' }, body: '{"hello":"world"}' } }) }
    if (path === '/proxy/logs') return json({ session_id: 'fixture-run', cursor: 2, reset: false, truncated: false, entries: url.searchParams.get('after') === '0' ? [
      { id: 1, timestamp: row.timestamp, level: 'INFO', source: 'proxy.server', message: 'Proxy listening on localhost:8199' },
      { id: 2, timestamp: row.timestamp, level: 'WARNING', source: 'proxy._traffic', message: 'Example capture queue warning' },
    ] : [] })
    return json([])
  })
  return state
}

test('top-level proxy navigation, runtime controls, interception decisions and offline recovery', async ({ page }) => {
  const state = await fixture(page)
  await page.goto('/proxy')
  await expect(page.getByRole('link', { name: 'Proxy', exact: true })).toHaveClass('active')
  await expect(page.getByRole('status').filter({ hasText: 'Listening' })).toBeVisible()
  await expect(page.getByText('http://localhost:8199', { exact: true })).toBeVisible()
  await page.getByRole('button', { name: 'Pause traffic', exact: true }).click()
  await expect(page.getByRole('button', { name: 'Resume traffic' })).toBeEnabled()
  expect(state.settings.paused).toBe(true)
  await page.getByRole('button', { name: 'Resume traffic' }).click()
  await page.getByRole('button', { name: 'Controls', exact: true }).click()
  await page.getByLabel('Store HTTP and WebSocket traffic').uncheck()
  await page.getByLabel('Capture host patterns').fill('^example\\.test$')
  await page.getByRole('button', { name: 'Apply capture settings' }).click()
  await expect.poll(() => state.settings.capture_enabled).toBe(false)
  await page.getByLabel('Capture host patterns').fill('[')
  await page.getByRole('button', { name: 'Apply capture settings' }).click()
  await expect(page.getByRole('alert')).toContainText('Invalid host regular expression')
  expect(state.settings.capture_patterns).toEqual(['^example\\.test$'])
  await page.getByLabel('Log verbosity').selectOption('DEBUG')
  await page.getByRole('button', { name: 'Apply log level' }).click()
  await expect.poll(() => state.settings.log_level).toBe('DEBUG')
  await page.getByRole('button', { name: 'Intercept queue', exact: true }).click()
  await page.getByRole('button', { name: 'Enable interception', exact: true }).click()
  await expect(page.getByRole('button', { name: 'Disable interception' })).toBeVisible()
  await page.getByRole('button', { name: 'Forward unchanged' }).click()
  await expect.poll(() => state.decisions.length).toBe(1)
  expect(state.decisions[0]).toEqual({ decision: 'forward', unchanged: true })
  await expect(page.getByText('No requests waiting for a decision.')).toBeVisible()
  state.online = false
  await expect(page.getByRole('button', { name: 'Pause traffic', exact: true })).toBeDisabled()
  await expect(page.getByRole('alert')).toContainText('unavailable')
  state.online = true
  await expect(page.getByRole('button', { name: 'Pause traffic', exact: true })).toBeEnabled()
})

test('activity filters projects, loads selected messages lazily and fills the viewport', async ({ page }) => {
  const state = await fixture(page)
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/proxy')
  await expect(page.getByRole('button', { name: '/api/long/path', exact: true })).toBeVisible()
  expect(state.detailLoads).toBe(0)
  await page.getByRole('combobox', { name: 'Project', exact: true }).selectOption('unassigned')
  await expect.poll(() => state.project).toBe('unassigned')
  await page.getByRole('button', { name: '/api/long/path', exact: true }).click()
  await expect(page.getByLabel('Proxy response viewer')).toBeVisible()
  await expect(page.locator('.proxy-inspector .cm-content').last()).toContainText('"hello": "world"')
  expect(state.detailLoads).toBe(1)
  const layout = await page.locator('.proxy-page').evaluate(element => ({ bottom: element.getBoundingClientRect().bottom, height: window.innerHeight, documentWidth: document.documentElement.scrollWidth, width: window.innerWidth }))
  expect(Math.abs(layout.bottom - layout.height)).toBeLessThan(2)
  expect(layout.documentWidth).toBeLessThanOrEqual(layout.width)
  await page.screenshot({ path: '/tmp/awe-proxy-activity.png', fullPage: true })
  await page.getByRole('button', { name: 'Close capture details' }).click()
  await expect(page.getByLabel('Capture details')).toHaveCount(0)
  await page.getByRole('button', { name: '/api/long/path', exact: true }).click()
  const content = page.getByLabel('Proxy response viewer').locator('.cm-content')
  await content.focus(); await content.press('ControlOrMeta+a')
  await content.locator('.cm-line').first().click({ button: 'right', position: { x: 24, y: 8 } })
  await page.getByRole('menuitem', { name: 'Decode', exact: true }).click()
  await expect(page).toHaveURL(/\/decoder$/)
  await expect(page.getByLabel('Decoder input', { exact: true })).toHaveValue(/"hello": "world"/)
})

test('runtime logs filter, pause, export and remain usable on narrow screens', async ({ page }) => {
  await fixture(page)
  await page.goto('/proxy?tab=logs')
  await expect(page.getByText('Proxy listening on localhost:8199')).toBeVisible()
  await page.getByRole('combobox', { name: 'Level', exact: true }).selectOption('WARNING')
  await expect(page.getByText('Proxy listening on localhost:8199')).toHaveCount(0)
  await expect(page.getByText('Example capture queue warning')).toBeVisible()
  await page.getByRole('button', { name: 'Pause log updates' }).click()
  await expect(page.getByRole('button', { name: 'Resume log updates' })).toBeVisible()
  const download = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Download logs' }).click()
  expect((await download).suggestedFilename()).toMatch(/^awe-proxy-.*\.log$/)
  await page.screenshot({ path: '/tmp/awe-proxy-logs.png', fullPage: true })
  await page.setViewportSize({ width: 390, height: 844 })
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
  await page.screenshot({ path: '/tmp/awe-proxy-mobile.png', fullPage: true })
})
