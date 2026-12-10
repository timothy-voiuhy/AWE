import { expect, test } from '@playwright/test'

test('MCP controls persist state, configure the server, issue scoped credentials, and revoke them', async ({ page }) => {
  const project = { id: 'aaaaaaaaaaaaaaaa', name: 'Research', target: 'https://example.test' }
  const modules = ['notebook', 'models', 'testing-flow', 'browser'].map(id => ({ id, title: id === 'testing-flow' ? 'Testing Flow' : id === 'notebook' ? 'Notes' : id === 'models' ? 'Models' : 'Browser', workflow: 'Read current state and preserve project ownership.', operations: [{ name: `awe.${id}.list` }], channels: [] }))
  let configuration = { enabled: false, allowed_hosts: ['127.0.0.1:*'], allowed_origins: ['http://127.0.0.1:*'], call_timeout_seconds: 120 }
  let revoked = false
  let policy: Record<string, unknown> | undefined
  await page.route('**/api/v1/**', async route => {
    const request = route.request(), path = new URL(request.url()).pathname.replace('/api/v1', '')
    const json = (value: unknown) => route.fulfill({ json: value })
    if (path === '/auth/setup-status') return json({ configured: true })
    if (path === '/auth/session') return json({ username: 'fixture' })
    if (path === '/projects') return json([project])
    if (path === '/integrations/mcp') return json({ available: true, enabled: configuration.enabled, configuration, endpoint: '/api/v1/mcp', catalog: { catalog_version: '1.0', modules } })
    if (path === '/integrations/mcp/configuration') { configuration = request.postDataJSON(); return json(configuration) }
    if (path === '/integrations/mcp/tokens' && request.method() === 'POST') { policy = request.postDataJSON(); return json({ id: 'credential-one', token: 'awe_mcp_fixture-once-only' }) }
    if (path === '/integrations/mcp/tokens/credential-one' && request.method() === 'DELETE') { revoked = true; return route.fulfill({ status: 204 }) }
    if (path === '/integrations/mcp/tokens') return json(policy ? [{ id: 'credential-one', name: 'Research agent', expires: 1900000000, revoked: revoked ? 1800000000 : null, last_used: null, policy }] : [])
    if (path === '/integrations/mcp/audit') return json([])
    return json([])
  })
  await page.goto('/integrations')
  await expect(page.getByRole('heading', { name: 'MCP & agents' })).toBeVisible()
  await page.getByRole('button', { name: 'Turn on MCP', exact: true }).click()
  await expect(page.getByRole('button', { name: 'Turn off MCP', exact: true })).toBeVisible()
  await page.reload()
  await expect(page.getByRole('button', { name: 'Turn off MCP', exact: true })).toBeVisible()
  await page.getByText('Server configuration', { exact: true }).click()
  await page.getByLabel('Call timeout in seconds').fill('45')
  await page.getByRole('button', { name: 'Save configuration', exact: true }).click()
  await expect.poll(() => configuration.call_timeout_seconds).toBe(45)
  await page.getByLabel('Name', { exact: true }).fill('Research agent')
  await page.getByLabel('Research', { exact: true }).check()
  await page.getByLabel('write', { exact: true }).check()
  await page.getByLabel('Browser', { exact: true }).check()
  await page.getByRole('button', { name: 'Create credential', exact: true }).click()
  await expect(page.getByLabel('New agent token')).toHaveAttribute('type', 'password')
  expect(policy?.projects).toEqual([project.id])
  expect(policy?.allow_global).toBe(false)
  expect(policy?.modules).toContain('testing-flow')
  expect(policy?.modules).toContain('browser')
  await page.getByRole('button', { name: 'Done · hide credential' }).click()
  await expect(page.getByLabel('New agent token')).toHaveCount(0)
  expect(await page.evaluate(() => JSON.stringify(localStorage))).not.toContain('awe_mcp_fixture')
  await page.getByRole('button', { name: 'Revoke', exact: true }).click()
  await expect(page.getByText('Revoked', { exact: true })).toBeVisible()
  await page.getByRole('button', { name: 'Turn off MCP', exact: true }).click()
  await expect(page.getByRole('button', { name: 'Turn on MCP', exact: true })).toBeVisible()
  await page.setViewportSize({ width: 390, height: 844 })
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
})
