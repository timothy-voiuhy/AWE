import { test, expect } from '@playwright/test'

for (const knownUrls of [false, true]) test(`403 bypasser selects all upstream ${knownUrls ? 'already-probed subdomains without requiring httpx' : 'raw subdomains'} and preserves multiline parameters`, async ({ page }) => {
  const projectId = 'batch-project', investigationId = 'batch-investigation', now = new Date().toISOString()
  const project = { id: projectId, name: 'Batch fixture', target: 'https://lab.test' }
  const investigation = { id: investigationId, project_id: projectId, name: 'Batch', entity_ids: ['one', 'two'], relationship_ids: [], revision: 1, created_at: now, updated_at: now }
  const entity = (id: string, value: string) => ({ id, value, label: value, kind: 'subdomain', source: 'transform', data: knownUrls ? { live: true, urls: [`http://${value}:8080/private`, `https://${value}:8443/private`] } : {}, provenance: [{ transform_job_id: 'enumeration', tool_key: knownUrls ? 'httpx' : 'subfinder' }] })
  const previous = { id: 'enumeration', project_id: projectId, investigation_id: investigationId, transform_id: 'enumerate', status: 'completed', entity_ids: [], operation_id: 'enum-op', parameters: {}, created_at: now, completed_at: now, outputs_ingested: true, logs: [] }
  const manifest = { id: knownUrls ? 'composite:probe_403_bypass' : 'docker:awe_403_bypass', tool_key: knownUrls ? 'composite:probe_403_bypass' : 'awe_403_bypass', display_name: knownUrls ? '403 bypasser workflow' : '403 bypasser', category: 'vuln', description: 'Batch denied resource checks', input_types: ['url', 'endpoint', 'domain', 'subdomain'], output_types: ['vuln'], relationship_types: ['has_finding'], mode: 'active', requires_approval: true, stages: knownUrls ? [{ name: 'Adaptive discovery', tool_keys: ['httpx'], input_source: 'seed', input_mode: 'hosts_without_urls', parameters: {} }, { name: 'Bypass', tool_keys: ['awe_403_bypass'], input_source: 'previous', parameters: {} }] : [], parameters: [{ key: 'targets', label: 'Target URLs / hostnames, one per line', type: 'text', sensitive: true, multiline: true, default: '' }] }
  let submitted: Record<string, unknown> | undefined
  let preflightInput = ''
  await page.route('**/api/v1/**', route => {
    const path = new URL(route.request().url()).pathname
    const reply = (json: unknown) => route.fulfill({ json })
    if (path.endsWith('/auth/setup-status')) return reply({ configured: true })
    if (path.endsWith('/auth/session')) return reply({ username: 'fixture' })
    if (path === '/api/v1/projects') return reply([project])
    if (path === `/api/v1/projects/${projectId}`) return reply(project)
    if (path.endsWith('/catalog/organization')) return reply({ categories: [{ id: 'vuln', name: 'Vulnerabilities', parent_id: null }], assignments: {}, defaults: { vuln: 'vuln' } })
    if (path.endsWith('/investigations')) return reply([investigation])
    if (path.endsWith('/graph')) return reply({ investigation, entities: [entity('one', 'one.lab.test'), entity('two', 'two.lab.test')], relationships: [], revision: 1 })
    if (path.endsWith('/transforms/jobs')) return reply([previous])
    if (path.endsWith('/transform-preflight')) {
      preflightInput = new URL(route.request().url()).searchParams.get('input_selection') || ''
      return reply({ ready: true, tools: [{ tool_key: 'awe_403_bypass', ready: true, issues: [] }] })
    }
    if (path.endsWith('/transforms/batch-job')) return reply({ ...previous, id: 'batch-job', status: 'queued', logs: [] })
    if (path.endsWith('/transforms')) {
      if (route.request().method() === 'GET') return reply([manifest])
      submitted = route.request().postDataJSON()
      return route.fulfill({ status: 202, json: { ...previous, id: 'batch-job', status: 'queued', logs: [] } })
    }
    return reply([])
  })
  page.on('dialog', dialog => dialog.accept())
  await page.goto(`/projects/${projectId}/network/transforms`)
  await page.getByRole('button', { name: /Vulnerabilities/ }).click()
  await page.getByRole('button', { name: 'Run', exact: true }).click()
  const dialog = page.getByRole('dialog', { name: 'Run ' + manifest.display_name, exact: true })
  await expect(dialog.getByLabel('Transform input source')).toHaveValue('job:enumeration')
  await expect(dialog.getByLabel('Transform input source').locator('option:checked')).toContainText('2 compatible entities')
  const targets = dialog.getByLabel('Target URLs / hostnames, one per line')
  await expect(targets).toHaveJSProperty('tagName', 'TEXTAREA')
  await targets.fill('https://one.lab.test/private\nhttps://two.lab.test/private')
  await dialog.getByRole('button', { name: 'Run with 2 inputs' }).click()
  await expect.poll(() => submitted).toBeTruthy()
  expect(submitted).toMatchObject({ transform_id: manifest.id, source_job_id: 'enumeration', entity_ids: ['one', 'two'], approved: true,
    parameters: { targets: 'https://one.lab.test/private\nhttps://two.lab.test/private' } })
  expect(preflightInput).toBe('job:enumeration')
  if (knownUrls) await expect(dialog.getByRole('region', { name: 'Execution prerequisites' }).locator('code')).toHaveText(['awe_403_bypass'])
})
