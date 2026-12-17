import { expect, test, type Page } from '@playwright/test'

async function fixture(page: Page, enabled = false) {
  const project = { id: 'intercept-state', name: 'Intercept state', target: 'https://example.test' }
  const state = {
    online: true, rejectUpdate: false,
    settings: { paused: false, capture_enabled: true, capture_patterns: ['.'], intercept_enabled: enabled, intercept_in_scope_only: false, intercept_project_id: '', intercept_patterns: ['^example\\.test$'], log_level: 'INFO' },
    patches: [] as Record<string, unknown>[],
  }
  const status = () => ({ online: state.online, settings: state.online ? state.settings : null, stats: {}, ...(state.online ? {} : { error: 'AWE proxy is unavailable' }) })
  await page.route('**/api/v1/**', route => {
    const path = new URL(route.request().url()).pathname.replace('/api/v1', '')
    const json = (value: unknown) => route.fulfill({ json: value })
    if (path === '/auth/setup-status') return json({ configured: true })
    if (path === '/auth/session') return json({ username: 'fixture' })
    if (path === '/projects') return json([project])
    if (path === `/projects/${project.id}`) return json(project)
    if (path.endsWith('/scope')) return json({ entries: [], include_subdomains: true })
    if (path === '/proxy/status') return json(status())
    if (path === '/proxy/settings') {
      if (state.rejectUpdate) return route.fulfill({ status: 503, json: { detail: 'Proxy control unavailable' } })
      const patch = route.request().postDataJSON()
      state.patches.push(patch); Object.assign(state.settings, patch)
      return json(status())
    }
    return json([])
  })
  return state
}

const intercept = '/projects/intercept-state/intercept'

test('interception stays enabled after client navigation and reload without losing host patterns', async ({ page }) => {
  const state = await fixture(page)
  await page.goto(intercept)
  await page.getByRole('button', { name: 'Enable intercept', exact: true }).click()
  await expect(page.getByRole('button', { name: 'Disable', exact: true })).toBeEnabled()
  expect(state.patches).toEqual([{ intercept_enabled: true }])
  await page.getByRole('link', { name: 'Repeater', exact: true }).click()
  await expect(page).toHaveURL(/\/repeater$/)
  await page.getByRole('link', { name: 'Intercept', exact: true }).click()
  await expect(page.getByRole('button', { name: 'Disable', exact: true })).toBeEnabled()
  await page.reload()
  await expect(page.getByRole('button', { name: 'Disable', exact: true })).toBeEnabled()
  await page.getByLabel('Intercept options', { exact: true }).click()
  await page.getByRole('button', { name: 'Configure host patterns', exact: true }).click()
  const dialog = page.getByRole('dialog', { name: 'Host patterns', exact: true })
  await expect(dialog.getByRole('textbox', { name: 'Host patterns', exact: true })).toHaveValue('^example\\.test$')
  await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
  await page.getByRole('button', { name: 'Disable', exact: true }).click()
  await expect(page.getByRole('button', { name: 'Enable intercept', exact: true })).toBeEnabled()
  expect(state.patches).toEqual([{ intercept_enabled: true }, { intercept_enabled: false }])
  expect(state.settings.intercept_patterns).toEqual(['^example\\.test$'])
  await page.reload()
  await expect(page.getByRole('button', { name: 'Enable intercept', exact: true })).toBeEnabled()
})

test('intercept reflects external changes and saving patterns preserves the current toggle', async ({ page }) => {
  const state = await fixture(page, true)
  await page.goto(intercept)
  await expect(page.getByRole('button', { name: 'Disable', exact: true })).toBeEnabled()
  state.settings.intercept_enabled = false
  state.settings.intercept_patterns = ['external\\.test$']
  await expect(page.getByRole('button', { name: 'Enable intercept', exact: true })).toBeEnabled()
  await page.getByLabel('Intercept options', { exact: true }).click()
  await page.getByRole('button', { name: 'Configure host patterns', exact: true }).click()
  const dialog = page.getByRole('dialog', { name: 'Host patterns', exact: true })
  await expect(dialog.getByRole('textbox', { name: 'Host patterns', exact: true })).toHaveValue('external\\.test$')
  await dialog.getByRole('textbox', { name: 'Host patterns', exact: true }).fill('updated\\.test$')
  state.settings.intercept_enabled = true
  await expect(page.locator('.intercept-header-actions > button').first()).toHaveText('Disable')
  await dialog.getByRole('button', { name: 'Save patterns', exact: true }).click()
  await expect(dialog).not.toBeVisible()
  expect(state.patches).toEqual([{ intercept_patterns: ['updated\\.test$'] }])
  expect(state.settings.intercept_enabled).toBe(true)
  await expect(page.getByRole('button', { name: 'Disable', exact: true })).toBeEnabled()
})

test('failed changes and offline status never pretend interception is off', async ({ page }) => {
  const state = await fixture(page, true)
  await page.goto(intercept)
  await expect(page.getByRole('button', { name: 'Disable', exact: true })).toBeEnabled()
  state.rejectUpdate = true
  await page.getByRole('button', { name: 'Disable', exact: true }).click()
  await expect(page.getByRole('alert')).toContainText('Proxy control unavailable')
  await expect(page.getByRole('button', { name: 'Disable', exact: true })).toBeEnabled()
  expect(state.settings.intercept_enabled).toBe(true)
  state.online = false
  await expect(page.getByRole('button', { name: 'Intercept unavailable', exact: true })).toBeDisabled()
  await expect(page.getByLabel('Intercept off', { exact: true })).toHaveCount(0)
  state.online = true
  state.settings.intercept_enabled = false
  await expect(page.getByRole('button', { name: 'Enable intercept', exact: true })).toBeEnabled()
})

test('in-scope interception uses this project and survives navigation, reload and enable/disable', async ({ page }) => {
  const state = await fixture(page)
  await page.goto(intercept)
  const scope = page.getByRole('button', { name: 'In scope only', exact: true })
  await expect(scope).toHaveAttribute('aria-pressed', 'false')
  await scope.click()
  await expect(scope).toHaveAttribute('aria-pressed', 'true')
  expect(state.patches).toEqual([{ intercept_in_scope_only: true, intercept_project_id: 'intercept-state' }])
  expect(state.settings.intercept_enabled).toBe(false)
  await page.getByRole('button', { name: 'Enable intercept', exact: true }).click()
  await page.getByRole('link', { name: 'Repeater', exact: true }).click()
  await page.getByRole('link', { name: 'Intercept', exact: true }).click()
  await expect(scope).toHaveAttribute('aria-pressed', 'true')
  await page.reload()
  await expect(scope).toHaveAttribute('aria-pressed', 'true')
  await expect(page.getByRole('button', { name: 'Disable', exact: true })).toBeEnabled()
  await scope.click()
  await expect(scope).toHaveAttribute('aria-pressed', 'false')
  expect(state.settings.intercept_patterns).toEqual(['^example\\.test$'])
  expect(state.settings.intercept_enabled).toBe(true)
})

test('scope filtering does not silently change projects and failed updates keep their previous state', async ({ page }) => {
  const state = await fixture(page, true)
  state.settings.intercept_in_scope_only = true
  state.settings.intercept_project_id = 'another-project'
  await page.goto(intercept)
  await expect(page.getByText('Interception is scoped to another project.', { exact: false })).toBeVisible()
  const scope = page.getByRole('button', { name: 'In scope only', exact: true })
  await expect(scope).toHaveAttribute('aria-pressed', 'false')
  expect(state.patches).toEqual([])
  await scope.click()
  await expect(scope).toHaveAttribute('aria-pressed', 'true')
  expect(state.settings.intercept_project_id).toBe('intercept-state')
  state.rejectUpdate = true
  await scope.click()
  await expect(page.getByRole('alert')).toContainText('Proxy control unavailable')
  await expect(scope).toHaveAttribute('aria-pressed', 'true')
})
