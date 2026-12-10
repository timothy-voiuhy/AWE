import { expect, test } from '@playwright/test'

test('MCP controls persist state, configure the server, issue scoped credentials, and revoke them', async ({ page }) => {
  const project = { id: 'aaaaaaaaaaaaaaaa', name: 'Research', target: 'https://example.test' }
  const modules = ['notebook', 'models', 'testing-flow', 'browser'].map(id => ({ id, title: id === 'testing-flow' ? 'Testing Flow' : id === 'notebook' ? 'Notes' : id === 'models' ? 'Models' : 'Browser', workflow: 'Read current state and preserve project ownership.', operations: [{ name: `awe.${id}.list` }], channels: [] }))
  modules.push(...Array.from({ length: 31 }, (_, index) => ({ id: `module-${index}`, title: `Additional application module ${index + 1}`, workflow: 'Read current state and preserve project ownership.', operations: [{ name: `awe.module-${index}.list` }], channels: [] })))
  const projects = [project, ...Array.from({ length: 17 }, (_, index) => ({ id: `project-${index}`, name: `Project ${index + 2}`, target: 'https://example.test' }))]
  let configuration = { enabled: false, allowed_hosts: ['127.0.0.1:*'], allowed_origins: ['http://127.0.0.1:*'], call_timeout_seconds: 120 }
  let revoked = false
  let policy: Record<string, unknown> | undefined
  await page.route('**/api/v1/**', async route => {
    const request = route.request(), path = new URL(request.url()).pathname.replace('/api/v1', '')
    const json = (value: unknown) => route.fulfill({ json: value })
    if (path === '/auth/setup-status') return json({ configured: true })
    if (path === '/auth/session') return json({ username: 'fixture' })
    if (path === '/projects') return json(projects)
    if (path === '/integrations/mcp') return json({ available: true, enabled: configuration.enabled, configuration, endpoint: 'http://127.0.0.1:33153/api/v1/mcp', catalog: { catalog_version: '1.0', modules } })
    if (path === '/integrations/mcp/configuration') { configuration = request.postDataJSON(); return json(configuration) }
    if (path === '/integrations/mcp/tokens' && request.method() === 'POST') { policy = request.postDataJSON(); return json({ id: 'credential-one', token: 'awe_mcp_fixture-once-only' }) }
    if (path === '/integrations/mcp/tokens/credential-one' && request.method() === 'DELETE') { revoked = true; return route.fulfill({ status: 204 }) }
    if (path === '/integrations/mcp/tokens') return json(policy ? [{ id: 'credential-one', name: 'Research agent', expires: 1900000000, revoked: revoked ? 1800000000 : null, last_used: null, policy }] : [])
    if (path === '/integrations/mcp/audit') return json([])
    return json([])
  })
  await page.goto('/integrations')
  await expect(page.getByRole('heading', { name: 'MCP & agents' })).toBeVisible()
  await expect(page.getByLabel('MCP endpoint')).toHaveValue('http://127.0.0.1:33153/api/v1/mcp')
  await page.getByText('Client setup', { exact: true }).click()
  await expect(page.locator('pre').filter({ hasText: '[mcp_servers.awe]' })).toContainText('http://127.0.0.1:33153/api/v1/mcp')
  const layout = await page.locator('.mcp-grant').evaluate(form => {
    const bounds = (selector: string) => {
      const box = form.querySelector(selector)!.getBoundingClientRect()
      return { x: box.x, y: box.y, width: box.width, height: box.height }
    }
    const modules = form.querySelector('.mcp-module-options')!, projects = form.querySelector('.mcp-project-options')!
    return { formHeight: form.getBoundingClientRect().height, modules: bounds('.mcp-module-picker'), projects: bounds('.mcp-project-picker'), permissions: bounds('.mcp-permissions'), cards: [...form.querySelectorAll('.mcp-permission')].map(card => card.getBoundingClientRect().width), moduleHeight: modules.clientHeight, moduleScroll: modules.scrollHeight, projectHeight: projects.clientHeight, projectScroll: projects.scrollHeight }
  })
  expect(layout.formHeight).toBeLessThan(700)
  expect(layout.moduleHeight).toBeLessThan(512)
  expect(layout.moduleScroll).toBeGreaterThan(layout.moduleHeight)
  expect(layout.projectHeight).toBeLessThanOrEqual(128)
  expect(layout.projectScroll).toBeGreaterThan(layout.projectHeight)
  expect(Math.abs(layout.modules.y - layout.projects.y)).toBeLessThan(2)
  expect(layout.projects.x).toBeGreaterThan(layout.modules.x)
  expect(layout.permissions.x).toBe(layout.projects.x)
  expect(Math.abs(layout.modules.y + layout.modules.height - layout.permissions.y - layout.permissions.height)).toBeLessThan(2)
  for (const width of layout.cards) expect(width).toBeGreaterThan(layout.permissions.width * .4)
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
  await page.getByLabel('Search modules').fill('no matching module')
  await expect(page.getByText('No modules match “no matching module”.', { exact: true })).toBeVisible()
  expect((await page.locator('.mcp-module-picker').boundingBox())!.height).toBeCloseTo(layout.modules.height, 0)
  await page.getByLabel('Search modules').fill('browser')
  await expect(page.getByRole('group', { name: 'Available modules', exact: true }).getByRole('checkbox')).toHaveCount(1)
  await page.getByLabel('Browser', { exact: true }).check()
  await page.getByLabel('Search modules').clear()
  await expect(page.getByLabel('Browser', { exact: true })).toBeChecked()
  await expect(page.getByText('4 / 35 selected', { exact: true })).toBeVisible()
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
  await page.getByLabel('All current and future modules', { exact: true }).check()
  await expect(page.getByText('35 / 35 selected', { exact: true })).toBeVisible()
  await expect(page.getByLabel('Browser', { exact: true })).toBeDisabled()
  await expect(page.getByLabel('Browser', { exact: true })).toBeChecked()
  await page.route('**/api/v1/projects', route => route.fulfill({ json: [project] }))
  await page.reload()
  await expect(page.getByLabel('Research', { exact: true })).toBeVisible()
  const singleProject = await page.locator('.mcp-grant').evaluate(form => {
    const modules = form.querySelector('.mcp-module-picker')!.getBoundingClientRect(), permissions = form.querySelector('.mcp-permissions')!.getBoundingClientRect()
    return { moduleBottom: modules.bottom, permissionBottom: permissions.bottom }
  })
  expect(Math.abs(singleProject.moduleBottom - singleProject.permissionBottom)).toBeLessThan(2)
  await page.setViewportSize({ width: 1024, height: 768 })
  const tablet = await page.locator('.mcp-grant').evaluate(form => {
    const modules = form.querySelector('.mcp-module-picker')!.getBoundingClientRect(), projects = form.querySelector('.mcp-project-picker')!.getBoundingClientRect(), permissions = form.querySelector('.mcp-permissions')!.getBoundingClientRect()
    return { moduleBottom: modules.bottom, projectTop: projects.top, permissionTop: permissions.top }
  })
  expect(tablet.projectTop).toBeGreaterThan(tablet.moduleBottom)
  expect(Math.abs(tablet.permissionTop - tablet.projectTop)).toBeLessThan(2)
  await page.setViewportSize({ width: 390, height: 844 })
  await expect(page.getByLabel('Search modules')).toBeVisible()
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
})
