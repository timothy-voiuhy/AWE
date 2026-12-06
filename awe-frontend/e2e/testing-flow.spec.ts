import { expect, test, type Page } from '@playwright/test'

async function fixture(page: Page) {
  const project = { id: 'flow-project', name: 'Testing flow fixture', target: 'https://example.test' }
  const categories = Array.from({ length: 35 }, (_, category) => ({
    id: `category-${category}`, name: `Category ${category + 1}`, accent: '#89b4fa', icon: '◎',
    vulnerabilities: Array.from({ length: 10 }, (_, check) => ({ id: `check-${category}-${check}`, name: `Check ${category + 1}.${check + 1}`, status: 'not_tested', notes: '', description_file: '' })),
  }))
  let saved = ''
  await page.route('**/api/v1/**', route => {
    const path = new URL(route.request().url()).pathname.replace('/api/v1', '')
    const json = (value: unknown) => route.fulfill({ json: value })
    if (path === '/auth/setup-status') return json({ configured: true })
    if (path === '/auth/session') return json({ username: 'fixture' })
    if (path === '/projects') return json([project])
    if (path === '/projects/flow-project') return json(project)
    if (path.endsWith('/scope')) return json({ entries: [], include_subdomains: true })
    if (path.endsWith('/methodology')) return json(categories)
    if (path.includes('/methodology/')) {
      const id = path.split('/').pop()!
      const category = categories.find(item => item.vulnerabilities.some(check => check.id === id))!
      const check = category.vulnerabilities.find(item => item.id === id)!
      if (route.request().method() === 'PUT') saved = route.request().postDataJSON().notes
      return json({ ...check, category_id: category.id, category_name: category.name,
        description: Array.from({ length: 100 }, (_, index) => `## Guidance step ${index + 1}\n\nReview the endpoint, capture evidence and record the outcome.\n`).join('\n'),
        notes: saved || Array.from({ length: 150 }, (_, index) => `Evidence line ${index + 1}`).join('\n') })
    }
    return json([])
  })
  return { saved: () => saved }
}

for (const viewport of [{ width: 1440, height: 900 }, { width: 1024, height: 600 }, { width: 390, height: 844 }]) {
  test(`testing tree, guidance and notes scroll independently at ${viewport.width}×${viewport.height}`, async ({ page }) => {
    const state = await fixture(page)
    await page.setViewportSize(viewport)
    await page.goto('/projects/flow-project?tab=flow')
    const tree = page.locator('.methodology-checklist')
    const guidance = page.locator('.methodology-description')
    const detail = page.locator('.methodology-detail')
    await expect(guidance.getByRole('heading', { name: 'Guidance step 1', exact: true })).toBeVisible()
    for (const panel of [tree, guidance]) {
      const bounds = await panel.boundingBox()
      expect(bounds!.height).toBeGreaterThan(90)
      expect(bounds!.y + bounds!.height).toBeLessThanOrEqual(viewport.height + 1)
      expect(await panel.evaluate(element => element.scrollHeight > element.clientHeight)).toBe(true)
    }
    await tree.hover()
    await page.mouse.wheel(0, 500)
    await expect.poll(() => tree.evaluate(element => element.scrollTop)).toBeGreaterThan(0)
    expect(await guidance.evaluate(element => element.scrollTop)).toBe(0)
    const treePosition = await tree.evaluate(element => element.scrollTop)
    await guidance.hover()
    await page.mouse.wheel(0, 500)
    await expect.poll(() => guidance.evaluate(element => element.scrollTop)).toBeGreaterThan(0)
    expect(await tree.evaluate(element => element.scrollTop)).toBe(treePosition)
    await expect(detail.getByRole('navigation', { name: 'Testing check detail' })).toBeInViewport()

    await detail.getByRole('button', { name: 'Notes', exact: true }).click()
    const notes = page.getByRole('textbox', { name: 'Check notes', exact: true })
    await expect(notes).toBeVisible()
    expect(await notes.evaluate(element => element.scrollHeight > element.clientHeight)).toBe(true)
    await notes.hover()
    await page.mouse.wheel(0, 500)
    await expect.poll(() => notes.evaluate(element => element.scrollTop)).toBeGreaterThan(0)
    await expect(detail.getByRole('button', { name: 'Save check', exact: true })).toBeInViewport()
    await notes.fill('Saved evidence after scrolling')
    await detail.getByRole('button', { name: 'Save check', exact: true }).click()
    await expect.poll(state.saved).toBe('Saved evidence after scrolling')
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
    await page.screenshot({ path: `/tmp/awe-testing-flow-${viewport.width}.png` })
  })
}
