import { test, expect } from '@playwright/test'

test('project Tor controls show failures, persist selection, and keep projects independent', async ({ page }) => {
  test.setTimeout(60_000)
  const alpha = 'aaaaaaaaaaaaaaaa', beta = 'bbbbbbbbbbbbbbbb'
  const modes: Record<string, { mode: string; state: string; message: string }> = {
    [alpha]: { mode: 'direct', state: 'ready', message: 'Testing traffic connects directly.' },
    [beta]: { mode: 'direct', state: 'ready', message: 'Testing traffic connects directly.' },
  }
  let busy = true
  await page.route('**/api/v1/**', async route => {
    const request = route.request(), path = new URL(request.url()).pathname.replace('/api/v1', '')
    const id = path.split('/')[2]
    if (path.endsWith('/routing')) {
      if (request.method() === 'PUT') {
        if (busy) { busy = false; return route.fulfill({ status: 409, json: { detail: 'Stop this project’s tool runs before changing traffic routing.' } }) }
        const { mode } = request.postDataJSON()
        modes[id] = { mode, state: 'ready', message: mode === 'tor' ? 'Testing traffic uses Tor.' : 'Testing traffic connects directly.' }
      }
      return route.fulfill({ json: modes[id] })
    }
    const json = path === '/auth/setup-status' ? { configured: true } : path === '/auth/session' ? { username: 'fixture' }
      : path === '/projects' ? Object.keys(modes).map(id => ({ id, name: id === alpha ? 'Alpha' : 'Beta' }))
      : path.endsWith('/ai/settings') ? { provider: 'openai', model: 'fixture', base_url: '', api_key: '', api_key_configured: false }
      : path.endsWith('/settings') ? { default_threads: 10, default_rate_limit: 150, default_concurrency: 25, proxy_port: 8080, upstream_proxy: '', browser_user_agent: null }
      : path === '/proxy/info' ? { host: 'localhost', port: 8080, certificate_url: '/api/v1/proxy/certificate', username: '', password_configured: false }
      : path.startsWith('/projects/') ? { id, name: id === alpha ? 'Alpha' : 'Beta', target: 'https://example.test' } : []
    return route.fulfill({ json })
  })
  await page.goto(`/projects/${alpha}/settings`)
  await expect(page.locator('.sidebar .traffic-routing-badge')).toHaveCount(0)
  const panel = page.getByRole('region', { name: 'Traffic routing', exact: true })
  await expect(panel.getByText('Direct connection', { exact: true })).toBeVisible()
  await panel.getByRole('button', { name: 'Enable Tor', exact: true }).click()
  await expect(panel.getByRole('alert')).toContainText('Stop this project')
  await panel.getByRole('button', { name: 'Enable Tor', exact: true }).click()
  await expect(panel.getByText('Tor enabled', { exact: true })).toBeVisible()
  await expect(page.locator('.sidebar .traffic-routing-badge')).toHaveCount(0)
  await page.goto(`/projects/${beta}/settings`)
  await expect(panel.getByText('Direct connection', { exact: true })).toBeVisible()
  await page.goto(`/projects/${alpha}/settings`)
  await expect(panel.getByText('Tor enabled', { exact: true })).toBeVisible()
  modes[alpha] = { mode: 'tor', state: 'blocked', message: 'Tor is unavailable. Testing traffic cannot fall back to direct connections.' }
  await panel.getByRole('button', { name: 'Check status', exact: true }).click()
  await expect(panel.getByText('Traffic blocked', { exact: true })).toBeVisible()
  await expect(panel.getByRole('button', { name: 'Reconnect Tor', exact: true })).toBeEnabled()
  await page.screenshot({ path: '/tmp/awe-tor-settings.png', fullPage: true })
  await panel.getByRole('button', { name: 'Turn off Tor', exact: true }).click()
  await expect(panel.getByText('Direct connection', { exact: true })).toBeVisible()
  expect(modes[beta].mode).toBe('direct')
})
