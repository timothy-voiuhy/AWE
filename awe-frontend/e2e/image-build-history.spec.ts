import { expect, test } from '@playwright/test'

test('inline image build logs retain failures and prior attempts across reloads and filters', async ({ page }) => {
  test.setTimeout(60_000)
  let installed = false
  let builds = 0
  let historyVisible = false
  let historyReads = 0
  let acknowledgeBuild: (() => void) | undefined
  const attempts: { id: string; kind: string; status: string; message: string; logs: string[]; result: Record<string, unknown> }[] = []
  const unexpected: string[] = []
  await page.route('**/api/v1/**', async route => {
    const url = new URL(route.request().url())
    const path = url.pathname.replace('/api/v1', '')
    if (path === '/auth/setup-status') return route.fulfill({ json: { configured: true } })
    if (path === '/auth/session') return route.fulfill({ json: { username: 'fixture', csrf_token: 'fixture' } })
    if (path === '/docker/status') return route.fulfill({ json: { available: true, version: 'fixture' } })
    if (path === '/docker/tools') return route.fulfill({ json: [{ key: 'prowler', display_name: 'Prowler', category: 'Cloud', description: 'Cloud security tool', image: 'awe/prowler', source: 'build', image_present: installed, update_status: 'current', param_specs: [] }] })
    if (path === '/docker/images') return route.fulfill({ json: installed ? [{ id: 'prowler-image', tags: ['awe/prowler:latest'], size_mb: 1 }] : [] })
    if (path === '/docker/containers' || path === '/vault/categories') return route.fulfill({ json: [] })
    if (path === '/docker/operations') {
      if (url.searchParams.get('kind') === 'images') historyReads += 1
      return route.fulfill({ json: url.searchParams.get('kind') === 'images' && historyVisible ? attempts.map(item => ({ ...item, logs: [] })) : [] })
    }
    if (path === '/docker/tools/prowler/image/build') {
      builds += 1
      if (builds === 3) return route.fulfill({ status: 503, json: { detail: 'Docker is unavailable for this build request' } })
      const attempt = { id: `build-${builds}`, kind: 'image.build.prowler', status: 'running', message: '', logs: ['Step 1/3 : FROM fixture', 'Installing Prowler dependencies'], result: {} }
      attempts.unshift(attempt)
      if (builds === 1) await new Promise<void>(resolve => { acknowledgeBuild = resolve })
      return route.fulfill({ json: { ...attempt, status: 'queued', logs: [] } })
    }
    if (path.startsWith('/docker/operations/')) {
      const attempt = attempts.find(item => item.id === path.split('/').pop())
      if (attempt) return route.fulfill({ json: attempt })
    }
    unexpected.push(path)
    return route.fulfill({ status: 500, json: { detail: path } })
  })
  const card = page.locator('.docker-tool-grid article')
  const logs = card.locator('details.docker-card-logs')
  const output = logs.getByLabel('Image operation logs', { exact: true })
  async function expandCategory() {
    const category = page.locator('.docker-tool-categories').getByRole('button', { name: 'Cloud 1', exact: true })
    await expect(category).toBeVisible()
    if (await category.getAttribute('aria-expanded') === 'false') await category.click()
  }
  const filters = page.getByRole('group', { name: 'Filter images' })
  await page.goto('/docker?tab=images')
  await expandCategory()
  await page.getByRole('button', { name: 'Build', exact: true }).click()
  await expect(output).toContainText('Starting build…')
  await expect(card.getByRole('button', { name: 'Starting…', exact: true })).toBeDisabled()
  await expect.poll(() => Boolean(acknowledgeBuild)).toBe(true)
  acknowledgeBuild!()
  await expect(output).toContainText('Installing Prowler dependencies')
  const readsAfterStart = historyReads
  await expect.poll(() => historyReads).toBeGreaterThanOrEqual(readsAfterStart + 2)
  await expect(output).toContainText('Installing Prowler dependencies')
  historyVisible = true
  await expect(page.locator('.docker-image-history')).toHaveCount(0)
  await expect(logs).toHaveCount(1)
  await page.reload()
  await expandCategory()
  await expect(output).toContainText('Installing Prowler dependencies')
  await expect(page.getByRole('button', { name: 'Build', exact: true })).toBeDisabled()
  await logs.locator('summary').click()
  attempts[0].status = 'failed'
  attempts[0].message = 'Dependency installation exited with code 1'
  attempts[0].logs.push('Package registry unavailable', 'ERROR: Dependency installation exited with code 1')
  await expect(logs.locator('summary')).toContainText('failed')
  await logs.locator('summary').click()
  await expect(output).toContainText('Package registry unavailable')
  await expect(logs.getByRole('alert')).toContainText('Dependency installation exited with code 1')
  await logs.getByRole('button', { name: 'Clear', exact: true }).click()
  await expect(output).toHaveText('')
  await logs.getByRole('button', { name: 'Reload', exact: true }).click()
  await expect(output).toContainText('Package registry unavailable')
  await logs.locator('summary').click()
  await expect(output).toHaveCount(0)
  await logs.locator('summary').click()
  await expect(output).toContainText('Package registry unavailable')
  await filters.getByRole('button', { name: 'Installed 0', exact: true }).click()
  await expect(card).toHaveCount(0)
  await filters.getByRole('button', { name: 'Uninstalled 1', exact: true }).click()
  await expandCategory()
  await expect(output).toContainText('Package registry unavailable')
  await page.goto('/docker?tab=containers')
  await page.getByRole('tab', { name: 'Images', exact: true }).click()
  await expandCategory()
  await expect(output).toContainText('Dependency installation exited with code 1')
  await page.reload()
  await expandCategory()
  await expect(output).toContainText('Package registry unavailable')
  await logs.locator('summary').click()
  await card.getByRole('button', { name: 'Build', exact: true }).click()
  await expect.poll(() => builds).toBe(2)
  await expect(logs.getByLabel('Build or pull attempt', { exact: true })).toHaveValue('build-2')
  await expect(output).toContainText('Installing Prowler dependencies')
  await logs.getByLabel('Build or pull attempt', { exact: true }).selectOption('build-1')
  await expect(output).toContainText('Package registry unavailable')
  await expect(logs.getByRole('button', { name: 'Retry build', exact: true })).toBeDisabled()
  await logs.getByLabel('Build or pull attempt', { exact: true }).selectOption('build-2')
  await filters.getByRole('button', { name: 'Uninstalled 1', exact: true }).click()
  attempts[0].status = 'completed'
  attempts[0].message = 'Completed—logs available'
  attempts[0].logs.push('Successfully built awe/prowler:latest')
  installed = true
  await expect(filters.getByRole('button', { name: 'Uninstalled 0', exact: true })).toBeVisible()
  await expect(card).toHaveCount(0)
  await filters.getByRole('button', { name: 'Installed 1', exact: true }).click()
  await expandCategory()
  await expect(output).toContainText('Successfully built awe/prowler:latest')
  await logs.getByLabel('Build or pull attempt', { exact: true }).selectOption('build-1')
  await expect(output).toContainText('Package registry unavailable')
  await expect(card.getByRole('button', { name: 'Rebuild', exact: true })).toBeEnabled()
  await logs.locator('summary').click()
  await page.getByRole('link', { name: 'Vault', exact: true }).click()
  await expect(page).toHaveURL(/\/vault$/)
  await page.getByRole('link', { name: 'Docker', exact: true }).click()
  await expect(filters.getByRole('button', { name: 'Installed 1', exact: true })).toHaveAttribute('aria-pressed', 'true')
  await expect(logs).not.toHaveAttribute('open', '')
  await logs.locator('summary').click()
  await expect(logs.getByLabel('Build or pull attempt', { exact: true })).toHaveValue('build-1')
  await expect(output).toContainText('Package registry unavailable')
  await page.reload()
  await expandCategory()
  await expect(logs.getByLabel('Build or pull attempt', { exact: true })).toHaveValue('build-1')
  await expect(output).toContainText('Package registry unavailable')
  await logs.locator('summary').click()
  await card.getByRole('button', { name: 'Rebuild', exact: true }).click()
  await expect(logs.getByRole('alert')).toContainText('Docker is unavailable for this build request')
  await expect(output).toContainText('Docker is unavailable for this build request')
  expect(attempts).toHaveLength(2)
  expect(unexpected).toEqual([])
})
