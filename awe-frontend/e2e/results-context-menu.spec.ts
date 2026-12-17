import { expect, test, type Page } from '@playwright/test'

async function fixture(page: Page, native = false, navigationFails = false, holdNavigation = false) {
  if (native) await page.addInitScript(({ holdNavigation, navigationFails }) => {
    const rows: Record<string, unknown>[] = [{ id: 'existing-tab', project_id: 'results-project', context: 'default', url: 'https://example.test/old', title: 'Existing tab', active: true }]
    const listeners = new Set<(value: unknown) => void>()
    window.aweDesktop = {
      invoke: async <T,>(operation: string, payload?: Record<string, unknown>) => {
        const calls = JSON.parse(localStorage.getItem('result-browser-calls') || '[]')
        calls.push({ operation, payload }); localStorage.setItem('result-browser-calls', JSON.stringify(calls))
        if (operation === 'create') {
          const row = { id: 'native-tab', project_id: payload?.project, context: 'default', url: 'about:blank', title: 'New tab' }
          rows.push(row); return row as T
        }
        if (operation === 'navigate') {
          const row = rows.find(item => item.id === payload?.id)!; row.url = payload?.url; row.loading = true
          listeners.forEach(listener => listener(rows.map(row => ({ ...row }))))
          if (holdNavigation) await new Promise<void>(resolve => { Object.assign(window, { finishResultNavigation: resolve }); localStorage.setItem('result-navigation-pending', 'true') })
          if (navigationFails) throw new Error('Browser navigation failed')
          row.loading = false
          return row as T
        }
        if (operation === 'list') return rows.map(row => ({ ...row })) as T
        if (operation === 'extensions') return { context: 'default', error: '', extensions: [] } as T
        return undefined as T
      }, subscribe: callback => { listeners.add(callback); return () => { listeners.delete(callback) } },
    }
  }, { holdNavigation, navigationFails })
  let reviewed = false, removed = false, closed = false, navigated = ''
  const project = { id: 'results-project', name: 'Results fixture', target: 'https://example.test' }
  const session = { id: 'browser-1', project_id: project.id, title: 'Fixture', url: 'about:blank', viewport_width: 1280, viewport_height: 720 }
  await page.route('**/api/v1/**', route => {
    const path = new URL(route.request().url()).pathname.replace('/api/v1', ''), method = route.request().method()
    const reply = (json: unknown) => route.fulfill({ json })
    if (path === '/auth/setup-status') return reply({ configured: true })
    if (path === '/auth/session') return reply({ username: 'fixture' })
    if (path === '/projects') return reply([project])
    if (path === `/projects/${project.id}`) return reply(project)
    if (path.endsWith('/results/reviewed')) { reviewed = route.request().postDataJSON().reviewed; return reply({ reviewed }) }
    if (path.endsWith('/results')) {
      if (method === 'DELETE') { removed = true; return reply({ deleted_count: 1 }) }
      return reply(removed ? [] : [{ id: 'result-1', session_id: 'session-1', tool_run_id: 'run-1', category: 'http', result_key: 'https://example.test/path', data: { url: 'https://example.test/path', status_code: 200 }, sources: ['fixture'], created_at: '2026-01-01T00:00:00Z', reviewed }])
    }
    if (path.endsWith('/browser/sessions/browser-1/navigate')) {
      if (navigationFails) return route.fulfill({ status: 503, json: { detail: 'Browser navigation failed' } })
      navigated = route.request().postDataJSON().url; session.url = navigated; return reply(session)
    }
    if (path.endsWith('/browser/sessions/browser-1') && method === 'DELETE') { closed = true; return route.fulfill({ status: 204 }) }
    if (path.endsWith('/browser/sessions')) return reply(method === 'POST' ? session : [session])
    if (path.endsWith('/scope')) return reply({ entries: [], include_subdomains: true })
    return reply([])
  })
  return { reviewed: () => reviewed, removed: () => removed, closed: () => closed, navigated: () => navigated }
}

test('web result context menu supports right-click, keyboard, review, open and removal', async ({ page }) => {
  const state = await fixture(page)
  await page.goto('/projects/results-project/results')
  const trigger = page.getByRole('button', { name: 'Actions for https://example.test/path' })
  await trigger.focus(); await trigger.press('Shift+F10')
  const menu = page.getByRole('menu', { name: 'Result actions' })
  await expect(menu).toBeVisible()
  await expect(page.getByRole('dialog', { name: 'Result actions' })).toHaveCount(0)
  await expect(menu.getByRole('menuitem', { name: 'Open in this browser' })).toBeFocused()
  await expect(menu.getByRole('menuitem', { name: 'Open in this browser' })).toHaveAttribute('target', '_blank')
  await menu.press('End')
  await expect(menu.getByRole('menuitem', { name: 'Remove result' })).toBeFocused()
  await menu.press('Escape'); await expect(trigger).toBeFocused()
  await page.getByRole('region', { name: 'Results table' }).getByText('https://example.test/path', { exact: true }).click({ button: 'right' })
  await menu.getByRole('menuitem', { name: 'Mark as reviewed' }).click()
  await expect.poll(state.reviewed).toBe(true)
  await expect(menu).not.toBeVisible()
  await trigger.click()
  await expect(menu.getByRole('menuitem', { name: 'Mark as not reviewed' })).toBeVisible()
  await menu.getByRole('menuitem', { name: 'Open in AWE Browser' }).click()
  await expect(page).toHaveURL(/\/browser\?session=browser-1$/)
  await expect.poll(state.navigated).toBe('https://example.test/path')
  await page.goto('/projects/results-project/results')
  await trigger.click()
  page.once('dialog', confirmation => confirmation.accept())
  await menu.getByRole('menuitem', { name: 'Remove result' }).click()
  await expect.poll(state.removed).toBe(true)
  await expect(page.getByText('No results match this view.')).toBeVisible()
})

test('desktop provides one Open in browser command and uses the native tab bridge', async ({ page }) => {
  await fixture(page, true)
  await page.goto('/projects/results-project/results')
  await page.getByRole('button', { name: 'Actions for https://example.test/path' }).click()
  const menu = page.getByRole('menu', { name: 'Result actions' })
  await expect(menu.getByRole('menuitem', { name: /^Open / })).toHaveCount(1)
  await expect(menu.getByText('Open in AWE Browser', { exact: true })).toHaveCount(0)
  await menu.getByRole('menuitem', { name: 'Open in browser', exact: true }).click()
  await expect(page).toHaveURL(/\/browser\?session=native-tab$/)
  await expect(page.getByLabel('Browser tabs', { exact: true })).toHaveValue('native-tab')
  const calls = await page.evaluate(() => JSON.parse(localStorage.getItem('result-browser-calls') || '[]'))
  expect(calls).toContainEqual({ operation: 'create', payload: { project: 'results-project' } })
  expect(calls).toContainEqual({ operation: 'navigate', payload: { project: 'results-project', id: 'native-tab', url: 'https://example.test/path' } })
})

test('failed navigation keeps the browser open with its error and requested address for retry', async ({ page }) => {
  const state = await fixture(page, false, true)
  await page.goto('/projects/results-project/results')
  await page.getByRole('button', { name: 'Actions for https://example.test/path' }).click()
  await page.getByRole('menuitem', { name: 'Open in AWE Browser' }).click()
  await expect(page).toHaveURL(/\/browser\?session=browser-1$/)
  await expect(page.getByRole('alert')).toHaveText('Browser navigation failed')
  expect(state.closed()).toBe(false)
  await expect(page.getByRole('menu', { name: 'Result actions' })).not.toBeVisible()
})

test('desktop shows and activates the new tab before a slow destination finishes loading', async ({ page }) => {
  await fixture(page, true, false, true)
  await page.goto('/projects/results-project/results')
  await page.getByRole('button', { name: 'Actions for https://example.test/path' }).click()
  await page.getByRole('menuitem', { name: 'Open in browser', exact: true }).click()
  await expect(page).toHaveURL(/\/browser\?session=native-tab$/)
  await expect(page.getByLabel('Browser tabs', { exact: true })).toHaveValue('native-tab')
  await expect(page.getByLabel('Browser address')).toHaveValue('https://example.test/path')
  await expect(page.getByLabel('Native browser content')).toBeVisible()
  await expect.poll(() => page.evaluate(() => JSON.parse(localStorage.getItem('result-browser-calls') || '[]').some((call: { operation: string; payload?: { id?: string; bounds?: { height: number } } }) => call.operation === 'show' && call.payload?.id === 'native-tab' && (call.payload.bounds?.height || 0) > 0))).toBe(true)
  expect(await page.evaluate(() => localStorage.getItem('result-navigation-pending'))).toBe('true')
  await page.evaluate(() => (window as unknown as { finishResultNavigation: () => void }).finishResultNavigation())
  await expect.poll(() => page.evaluate(() => JSON.parse(localStorage.getItem('result-browser-calls') || '[]').filter((call: { operation: string }) => call.operation === 'navigate').length)).toBe(1)
})

test('desktop navigation errors stay visible in the selected browser tab', async ({ page }) => {
  await fixture(page, true, true)
  await page.goto('/projects/results-project/results')
  await page.getByRole('button', { name: 'Actions for https://example.test/path' }).click()
  await page.getByRole('menuitem', { name: 'Open in browser', exact: true }).click()
  await expect(page.getByLabel('Browser tabs', { exact: true })).toHaveValue('native-tab')
  await expect(page.getByRole('alert')).toHaveText('Browser navigation failed')
  await expect(page.getByLabel('Browser address')).toHaveValue('https://example.test/path')
})

for (const width of [1440, 390]) test(`menu fits the viewport and dismisses without moving the page at width ${width}`, async ({ page }) => {
  await fixture(page)
  await page.setViewportSize({ width, height: 844 })
  await page.goto('/projects/results-project/results')
  const row = page.getByRole('region', { name: 'Results table' }).locator('tbody tr')
  await expect(row).toHaveCount(1)
  const bounds = (await row.boundingBox())!
  await page.mouse.click(width - 25, bounds.y + 15, { button: 'right' })
  const menu = page.getByRole('menu', { name: 'Result actions' })
  await expect(menu).toBeVisible()
  const position = (await menu.boundingBox())!
  expect(position.x).toBeGreaterThanOrEqual(0)
  expect(position.x + position.width).toBeLessThanOrEqual(width)
  expect(position.y + position.height).toBeLessThanOrEqual(844)
  await page.getByLabel('Search results').click()
  await expect(menu).not.toBeVisible()
  await expect(page.getByLabel('Search results')).toBeFocused()
  expect(await page.evaluate(() => window.scrollY)).toBe(0)
})
