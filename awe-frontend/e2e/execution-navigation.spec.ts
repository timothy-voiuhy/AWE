import { test, expect, type Page } from '@playwright/test'

const projectId = 'execution'
const project = { id: projectId, name: 'Execution fixture', target: 'example.test', created_at: '2026-11-30T00:00:00Z', updated_at: '2026-11-30T00:00:00Z' }
const manifest = { id: 'custom:fixture', tool_key: 'custom:fixture', display_name: 'Fixture composite', category: 'Recon', description: 'Two stages using the shared transform executor.', input_types: ['target'], output_types: ['subdomain'], relationship_types: ['has_subdomain'], mode: 'passive', requires_approval: false, parameters: [], stages: [{ name: 'Discover', tool_keys: ['subfinder'], input_source: 'seed' }, { name: 'Probe', tool_keys: ['httpx'], input_source: 'previous' }] }
async function fixtures(page: Page) {
  const requests: string[] = []
  const started: unknown[] = []
  let job: Record<string, unknown> | null = null
  await page.route('**/api/v1/**', async route => {
    const path = new URL(route.request().url()).pathname.replace('/api/v1', '')
    requests.push(path)
    let value: unknown = []
    if (path === '/auth/setup-status') value = { configured: true }
    else if (path === '/auth/session') value = { username: 'fixture' }
    else if (path === '/projects') value = [project]
    else if (path === `/projects/${projectId}`) value = project
    else if (path.endsWith('/catalog/organization')) value = { categories: [{ id: 'recon', name: 'Recon', parent_id: null }], defaults: { Recon: 'recon' }, assignments: {} }
    else if (path.endsWith('/investigations')) value = [{ id: 'investigation', name: 'Default investigation' }]
    else if (path.endsWith('/investigations/investigation/graph')) value = { entities: [{ id: 'target', kind: 'target', value: 'example.test', label: 'example.test', provenance: [] }], relationships: [] }
    else if (path.endsWith('/transform-preflight')) value = { ready: true, tools: [] }
    else if (path.endsWith('/transforms/jobs')) value = job ? [job] : []
    else if (path.endsWith('/transforms/job')) value = job
    else if (path.endsWith('/transforms') && route.request().method() === 'POST') {
      started.push(route.request().postDataJSON())
      job = { id: 'job', project_id: projectId, investigation_id: 'investigation', transform_id: manifest.id, entity_ids: ['target'], status: 'completed', progress_completed: 2, progress_total: 2, logs: ['[Discover] complete', '[Probe] complete'], message: 'Completed and ingested typed outputs', created_at: '2026-11-30T00:00:00Z' }
      value = job
    } else if (path.endsWith('/transforms')) value = [manifest]
    else if (path.endsWith('/scope')) value = { entries: [], include_subdomains: true }
    else if (path.endsWith('/sessions')) value = [{ id: 'historical', source_key: 'quick_recon', name: 'Historical Quick Recon', target: 'example.test', status: 'completed', started_at: '2026-11-29T00:00:00Z', params: {}, in_scope: [], out_of_scope: [] }]
    else if (path.endsWith('/results')) value = [{ id: 'result', session_id: 'historical', tool_run_id: 'old-tool', category: 'subdomain', result_key: 'api.example.test', data: { domain: 'api.example.test' }, sources: ['subfinder'], reviewed: false, created_at: '2026-11-29T00:00:00Z' }]
    return route.fulfill({ json: value })
  })
  return { requests, started }
}

test('Transforms replaces Pipeline in navigation and old links redirect on desktop and mobile', async ({ page }) => {
  const { requests } = await fixtures(page)
  for (const viewport of [{ width: 1440, height: 900 }, { width: 390, height: 844 }]) {
    await page.setViewportSize(viewport)
    await page.goto(`/projects/${projectId}/pipeline`)
    await expect(page).toHaveURL(new RegExp(`/projects/${projectId}/transforms$`))
    await expect(page.getByLabel('Transform catalogs')).toBeVisible()
    const nav = page.locator('.workspace-nav')
    await expect(nav.getByRole('link', { name: 'Pipeline', exact: true })).toHaveCount(0)
    const link = nav.getByRole('link', { name: 'Transforms', exact: true })
    await expect(link).toHaveCount(1)
    await expect(link).toHaveClass('active')
    await expect(nav.getByRole('link', { name: 'Network', exact: true })).not.toHaveClass('active')
    await expect(link.locator('..')).not.toHaveClass('nav-children')
    expect(await page.locator('main').evaluate(element => element.scrollWidth - element.clientWidth)).toBeLessThanOrEqual(1)
  }
  await page.goto(`/projects/${projectId}/network/transforms?find=Fixture#catalog`)
  await expect(page).toHaveURL(new RegExp(`/projects/${projectId}/transforms\\?find=Fixture#catalog$`))
  await expect(page.getByLabel('Search transforms catalog')).toHaveValue('Fixture')
  await page.goto(`/projects/${projectId}/graph-tools`)
  await expect(page).toHaveURL(new RegExp(`/projects/${projectId}/transforms\\?view=tools$`))
  expect(requests.some(path => path.includes('pipeline'))).toBe(false)
})

test('composite transforms still run with graph inputs and expose their execution output', async ({ page }) => {
  const { started, requests } = await fixtures(page)
  await page.goto(`/projects/${projectId}/transforms?find=Fixture`)
  await page.getByRole('button', { name: 'Run', exact: true }).click()
  const dialog = page.getByRole('dialog', { name: 'Run Fixture composite', exact: true })
  await expect(dialog.getByLabel('Transform input source')).toHaveValue('entity:target')
  await dialog.getByRole('button', { name: 'Run with 1 input', exact: true }).click()
  await expect(dialog.locator('.graph-tool-status')).toContainText('[Probe] complete')
  expect(started).toEqual([{ transform_id: manifest.id, entity_ids: ['target'], source_job_id: '', parameters: {}, investigation_id: 'investigation', approved: false }])
  await dialog.getByRole('button', { name: 'Close run dialog' }).click()
  await page.getByLabel('Transform options').click()
  await page.getByRole('button', { name: 'View running transforms', exact: true }).click()
  await expect(page.getByRole('dialog', { name: 'Transform runs', exact: true })).toContainText('Fixture composite')
  expect(requests.some(path => path.includes('pipeline'))).toBe(false)
})

test('Results keeps historical session names and records accessible after Pipeline removal', async ({ page }) => {
  await fixtures(page)
  await page.goto(`/projects/${projectId}/results`)
  const sessions = page.getByLabel('Result session', { exact: true })
  await expect(sessions.locator('option[value="historical"]')).toContainText('Historical Quick Recon')
  await sessions.selectOption('historical')
  await page.getByRole('button', { name: /Subdomain Enum/ }).click()
  await expect(page.locator('.result-data-table')).toContainText('api.example.test')
})
