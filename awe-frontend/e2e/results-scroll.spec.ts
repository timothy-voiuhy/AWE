import { expect, test, type Page } from '@playwright/test'

async function fixture(page: Page) {
  const project = { id: 'results-project', name: 'Results fixture', target: 'https://example.test' }
  const results = ['subdomain', 'http'].flatMap(category => Array.from({ length: 180 }, (_, index) => ({
    id: `${category}-${index}`, session_id: 'session-1', tool_run_id: 'run-1', category,
    result_key: category === 'subdomain' ? `host-${index}.example.test` : `https://example.test/path/${index}`,
    data: category === 'subdomain' ? { domain: `host-${index}.example.test` } : { url: `https://example.test/path/${index}`, status_code: 200 },
    sources: ['fixture'], created_at: '2026-01-01T00:00:00Z', reviewed: false,
  })))
  await page.route('**/api/v1/**', route => {
    const path = new URL(route.request().url()).pathname.replace('/api/v1', '')
    const reply = (json: unknown) => route.fulfill({ json })
    if (path === '/auth/setup-status') return reply({ configured: true })
    if (path === '/auth/session') return reply({ username: 'fixture' })
    if (path === '/projects') return reply([project])
    if (path === `/projects/${project.id}`) return reply(project)
    if (path.endsWith('/sessions')) return reply([])
    if (path.endsWith('/results')) return reply(results)
    return reply([])
  })
}

for (const viewport of [{ width: 1440, height: 900 }, { width: 1024, height: 600 }, { width: 390, height: 844 }]) {
  test(`results scroll while categories and controls stay fixed at ${viewport.width}×${viewport.height}`, async ({ page }) => {
    await fixture(page)
    await page.setViewportSize(viewport)
    await page.goto('/projects/results-project/results')
    const table = page.getByRole('region', { name: 'Results table' })
    const categories = page.getByRole('complementary', { name: 'Result categories' })
    await expect(table.locator('tbody tr')).toHaveCount(180)
    const before = await categories.boundingBox()
    const toolbar = await page.locator('.results-toolbar').boundingBox()
    expect(await table.evaluate(element => element.scrollHeight > element.clientHeight)).toBe(true)
    expect(await categories.evaluate(element => element.scrollHeight <= element.clientHeight + 1)).toBe(true)
    for (const category of await categories.getByRole('button').all()) await expect(category).toBeInViewport()
    await table.hover()
    await page.mouse.wheel(0, 600)
    await expect.poll(() => table.evaluate(element => element.scrollTop)).toBeGreaterThan(0)
    expect((await categories.boundingBox())!.y).toBe(before!.y)
    expect((await page.locator('.results-toolbar').boundingBox())!.y).toBe(toolbar!.y)
    await categories.hover()
    await page.mouse.wheel(0, 600)
    expect(await categories.evaluate(element => element.scrollTop)).toBe(0)
    expect(await page.evaluate(() => window.scrollY)).toBe(0)
    expect(await page.evaluate(() => document.documentElement.scrollHeight <= window.innerHeight + 1)).toBe(true)
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
    await categories.getByRole('button', { name: /Live HTTP Hosts/ }).click()
    await expect(table.getByRole('columnheader', { name: 'URL', exact: true })).toBeVisible()
    await page.getByLabel('Search results').fill('/path/179')
    await expect(table.locator('tbody tr')).toHaveCount(1)
    await table.getByRole('button', { name: 'Actions for https://example.test/path/179' }).click()
    const menu = page.getByRole('menu', { name: 'Result actions' })
    await expect(menu).toBeVisible()
    await menu.press('Escape')
    await page.getByLabel('Results options').click()
    await expect(page.getByRole('button', { name: 'Export CSV', exact: true })).toBeVisible()
  })
}
