import { expect, test } from '@playwright/test'

test('overview traffic KPIs and recent requests follow saved scope and target changes', async ({ page }) => {
  let target = 'https://example.test'
  let scope = { include_subdomains: true, entries: [
    { value: 'example.test', entry_type: 'domain', in_scope: true },
    { value: 'private.example.test', entry_type: 'domain', in_scope: false },
    { value: 'https://example.test/private', entry_type: 'url', in_scope: false },
  ] }
  const project = () => ({ id: 'overview', name: 'Overview fixture', target, created_at: '2026-11-30T00:00:00Z' })
  const capture = (id: string, url: string) => ({ id, host: new URL(url).host, path: new URL(url).pathname, method: 'GET', status_code: 200, timestamp: '2026-11-30T10:00:00Z', tool_source: null, request: { url }, response: {} })
  const traffic = [capture('root', 'https://example.test/api/users'), capture('duplicate', 'https://example.test/api/users'), capture('subdomain', 'https://api.example.test/v1'), capture('excluded-host', 'https://private.example.test/secret'), capture('excluded-path', 'https://example.test/private/key'), capture('external', 'https://other.test/third-party')]
  let trafficRequests = 0
  await page.route('**/api/v1/**', route => {
    const path = new URL(route.request().url()).pathname.replace('/api/v1', '')
    if (path === '/auth/setup-status') return route.fulfill({ json: { configured: true } })
    if (path === '/auth/session') return route.fulfill({ json: { username: 'fixture', csrf_token: 'fixture' } })
    if (path === '/projects') return route.fulfill({ json: [project()] })
    if (path === '/projects/overview') {
      if (route.request().method() === 'PATCH') target = route.request().postDataJSON().target
      return route.fulfill({ json: project() })
    }
    if (path.endsWith('/scope')) {
      if (route.request().method() === 'PUT') scope = route.request().postDataJSON()
      return route.fulfill({ json: scope })
    }
    if (path.endsWith('/traffic')) { trafficRequests++; return route.fulfill({ json: traffic }) }
    return route.fulfill({ json: [] })
  })
  await page.goto('/projects/overview')
  const hosts = page.locator('.target-stat').filter({ hasText: 'Hosts observed' }).locator('strong')
  const endpoints = page.locator('.target-stat').filter({ hasText: 'Endpoints' }).locator('strong')
  await expect(hosts).toHaveText('2')
  await expect(endpoints).toHaveText('2')
  await expect(page.locator('.target-capture-link')).toHaveCount(3)
  await expect(page.locator('.target-capture-link[href*="excluded"]')).toHaveCount(0)
  await expect(page.locator('.target-capture-link[href*="external"]')).toHaveCount(0)

  const tabs = page.getByRole('navigation', { name: 'Target window sections' })
  await tabs.getByRole('button', { name: /Scope$/ }).click()
  await page.getByLabel('Include subdomains').uncheck()
  await expect.poll(() => scope.include_subdomains).toBe(false)
  await tabs.getByRole('button', { name: /Target$/ }).click()
  await expect(hosts).toHaveText('1')
  await expect(endpoints).toHaveText('1')
  await expect(page.locator('.target-capture-link')).toHaveCount(2)

  await tabs.getByRole('button', { name: /Scope$/ }).click()
  await page.locator('.scope-row').filter({ hasText: 'https://example.test/private' }).getByRole('button', { name: 'Remove', exact: true }).click()
  await expect.poll(() => scope.entries.length).toBe(2)
  await tabs.getByRole('button', { name: /Target$/ }).click()
  await expect(hosts).toHaveText('1')
  await expect(endpoints).toHaveText('2')

  await tabs.getByRole('button', { name: /Scope$/ }).click()
  await page.locator('.scope-row.scope-in').getByRole('button', { name: 'Remove', exact: true }).click()
  await expect.poll(() => scope.entries.length).toBe(1)
  await tabs.getByRole('button', { name: /Target$/ }).click()
  await page.getByRole('textbox', { name: 'Target', exact: true }).fill('https://other.test')
  await expect(endpoints).toHaveText('2')
  await page.getByRole('button', { name: 'Save target', exact: true }).click()
  await expect.poll(() => target).toBe('https://other.test')
  await expect(hosts).toHaveText('1')
  await expect(endpoints).toHaveText('1')
  await expect(page.locator('.target-capture-link')).toHaveCount(1)
  await expect(page.locator('.target-capture-link')).toContainText('other.test')
  expect(trafficRequests).toBe(1)
})
