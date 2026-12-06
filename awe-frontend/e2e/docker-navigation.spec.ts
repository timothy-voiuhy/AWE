import { expect, test } from '@playwright/test'

test('Docker is global and tool launches explicitly select their project', async ({ page }) => {
  const unexpected: string[] = []
  const scopedRequests: string[] = []
  let projects: { id: string; name: string }[] = []
  let launched = ''
  const operation = { id: 'run-1', kind: 'tool.fixture', status: 'completed', progress_completed: 1, progress_total: 1, message: '', logs: ['Done'], result: { run_id: 'run-1', project_dir: '/workspace/beta' } }
  await page.route('**/api/v1/**', route => {
    const url = new URL(route.request().url())
    const path = url.pathname.replace('/api/v1', '')
    if (path.startsWith('/projects/')) scopedRequests.push(path)
    if (path === '/auth/setup-status') return route.fulfill({ json: { configured: true } })
    if (path === '/auth/session') return route.fulfill({ json: { username: 'fixture', csrf_token: 'fixture' } })
    if (path === '/projects') return route.fulfill({ json: projects })
    if (path.endsWith('/routing')) return route.fulfill({ json: { mode: 'direct', state: 'ready', message: '' } })
    if (path.endsWith('/routing/preferences')) return route.fulfill({ json: { mode: 'direct', state: 'ready', scopes: {}, scope_states: {}, gateway_state: 'off', message: '' } })
    if (path === '/docker/status') return route.fulfill({ json: { available: true, version: 'fixture' } })
    if (['/docker/containers', '/docker/operations', '/docker/images', '/docker/terminals'].includes(path)) return route.fulfill({ json: [] })
    if (path === '/docker/tools') return route.fulfill({ json: [{ key: 'fixture', display_name: 'Fixture', category: 'custom', image: 'awe/fixture', param_specs: [], execution_mode: 'passive', graph_enabled: false }] })
    if (path === '/docker/tools/fixture/preflight') return route.fulfill({ json: { ready: true, tools: [] } })
    if (/^\/projects\/(alpha|beta)\/investigations$/.test(path)) return route.fulfill({ json: [{ id: path.includes('alpha') ? 'investigation-alpha' : 'investigation-beta', name: 'Project investigation' }] })
    if (path === '/projects/beta/docker/tools/fixture/runs') { launched = path; return route.fulfill({ json: operation }) }
    if (path === '/docker/operations/run-1') return route.fulfill({ json: operation })
    unexpected.push(path)
    return route.fulfill({ status: 500, json: { detail: `Unexpected request: ${path}` } })
  })
  await page.goto('/docker')
  await expect(page.getByRole('tab', { name: 'Containers', exact: true })).toHaveAttribute('aria-selected', 'true')
  const nav = page.getByRole('navigation').first()
  for (const label of ['Projects', 'Vault', 'Database', 'Docker']) await expect(nav.getByRole('link', { name: label, exact: true })).toBeVisible()
  await expect(nav.getByRole('link', { name: 'Docker', exact: true })).toHaveClass('active')
  await expect(page.locator('.workspace-nav')).toHaveCount(0)
  expect(scopedRequests).toEqual([])
  await page.getByRole('tab', { name: 'Images', exact: true }).click()
  await page.getByRole('tab', { name: 'Custom tools', exact: true }).click()
  expect(scopedRequests).toEqual([])
  await page.getByRole('tab', { name: 'Launch tool', exact: true }).click()
  await expect(page.getByRole('button', { name: 'Run in Docker' })).toBeDisabled()
  await expect(page.getByRole('link', { name: 'Manage projects', exact: true })).toBeVisible()
  expect(scopedRequests).toEqual([])

  projects = [{ id: 'alpha', name: 'Alpha' }, { id: 'beta', name: 'Beta' }]
  await page.goto('/docker?tab=launch')
  await page.getByLabel('Project', { exact: true }).selectOption('alpha')
  await expect(page.getByLabel('Investigation', { exact: true })).toHaveValue('investigation-alpha')
  await page.getByLabel('Project', { exact: true }).selectOption('beta')
  await expect(page.getByLabel('Investigation', { exact: true })).toHaveValue('investigation-beta')
  await page.getByRole('button', { name: 'Run in Docker' }).click()
  await expect.poll(() => launched).toBe('/projects/beta/docker/tools/fixture/runs')
  await expect(page.getByRole('link', { name: 'Full output, artifacts, and sessions' })).toHaveAttribute('href', '/projects/beta/runs/run-1')

  await page.goto('/projects/alpha/docker?tab=images')
  await expect(page).toHaveURL(/\/docker\?tab=images&project=alpha$/)
  await expect(page.getByRole('tab', { name: 'Images', exact: true })).toHaveAttribute('aria-selected', 'true')
  await expect(page.locator('.workspace-nav a[title="Repeater"]')).toHaveAttribute('href', '/projects/alpha/repeater')
  expect(unexpected).toEqual([])
})
