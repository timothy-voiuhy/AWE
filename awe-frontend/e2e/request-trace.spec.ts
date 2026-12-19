import { test, expect, type Page } from '@playwright/test'

test.setTimeout(90_000)

const projectId = 'trace-project', runId = 'trace-run'
const now = '2026-12-19T10:00:00Z'
const reportArtifact = { id: 'report', name: '403-bypass-report.json', size: 2048, mime_type: 'application/json', sha256: 'hash' }
const records = Array.from({ length: 53 }, (_, index) => ({
  id: `target-1/request-${index + 1}`, target_id: 'target-1', probe_id: 'baseline', purpose: 'baseline',
  method: 'GET', http_version: '1.1', url: `https://lab.test/ordinary-${index + 1}`,
  status: 403, elapsed_ms: index + 1, response_bytes: 10,
  request_header_names: ['Host', 'X-Custom'], request_body_sha256: 'hash',
  request_trace: { request_line: `GET /ordinary-${index + 1} HTTP/1.1`,
    headers: [['Host', 'lab.test'], ['X-Custom', '[redacted]']],
    body_bytes: 0, state: 'sent', started_at: now, redacted: true },
}))
const requests = [...records, {
  ...records[0], id: 'failed-connect', url: 'https://lab.test/connection-error', status: undefined,
  error: 'HTTP transport failed', request_trace: { ...records[0].request_trace, headers: [], state: 'not_sent' },
}, { ...records[0], id: 'legacy-request', url: 'https://lab.test/legacy', request_trace: undefined }]

async function fixture(page: Page, initiallyCollected = true) {
  let collected = initiallyCollected
  const project = { id: projectId, name: 'Trace fixture', target: 'https://lab.test' }
  const run = { id: runId, kind: 'tool.awe_403_bypass', tool_key: 'awe_403_bypass', status: 'completed',
    created_at: now, output_channels: ['logs', 'structured', 'artifacts'] }
  await page.route('**/api/v1/**', route => {
    const path = new URL(route.request().url()).pathname
    const reply = (json: unknown) => route.fulfill({ json })
    if (path.endsWith('/auth/setup-status')) return reply({ configured: true })
    if (path.endsWith('/auth/session')) return reply({ username: 'fixture' })
    if (path === '/api/v1/projects') return reply([project])
    if (path === `/api/v1/projects/${projectId}`) return reply(project)
    if (path === '/api/v1/docker/tools') return reply([{ key: 'awe_403_bypass', display_name: '403 bypasser' }])
    if (path.endsWith('/runs')) return reply([run])
    if (path.endsWith(`/runs/${runId}`)) return reply(run)
    if (path.endsWith('/artifacts/refresh')) { collected = true; return reply([reportArtifact]) }
    if (path.endsWith('/artifacts')) return reply(collected ? [reportArtifact,
      { ...reportArtifact, id: 'target-report', name: 'targets/target-1/403-bypass-report.json' }] : [])
    if (path.endsWith('/artifacts/report')) return reply({ requests })
    return reply([])
  })
  await page.goto(`/projects/${projectId}/runs/${runId}`)
  await page.getByRole('tab', { name: 'Requests', exact: true }).click()
}

test('requests display recorded details, failures, pagination, and legacy metadata', async ({ page }) => {
  await fixture(page)
  const trace = page.getByRole('region', { name: 'Request trace' })
  await expect(trace.getByRole('status')).toHaveText('55 of 55 requests · showing 1–50')
  await expect(trace.locator('.run-request')).toHaveCount(50)
  await trace.locator('summary').first().click()
  const first = trace.locator('.run-request').first()
  await expect(first).toContainText('Sent')
  await expect(first.locator('pre')).toContainText('GET /ordinary-1 HTTP/1.1')
  await expect(first.locator('pre')).toContainText('X-Custom: [redacted]')
  await expect(trace.getByRole('link', { name: 'Download request report' })).toHaveAttribute('href', `/api/v1/projects/${projectId}/runs/${runId}/artifacts/report`)
  await trace.getByRole('button', { name: 'Next requests' }).click()
  await expect(trace.locator('.run-request')).toHaveCount(5)
  await expect(trace.getByRole('status')).toContainText('showing 51–55')
  await trace.getByLabel('Search requests').fill('failed')
  await expect(trace.locator('.run-request')).toHaveCount(1)
  await trace.locator('summary').click()
  await expect(trace).toContainText('Not sent')
  await expect(trace).toContainText('HTTP transport failed')
  await trace.getByLabel('Search requests').fill('legacy')
  await trace.locator('summary').click()
  await expect(trace).toContainText('predates request tracing')
  await trace.getByLabel('Search requests').fill('absent')
  await expect(trace).toContainText('No matching requests')
  await trace.getByLabel('Search requests').fill('ordinary-1')
  await page.setViewportSize({ width: 390, height: 844 })
  await trace.locator('summary').first().click()
  await expect(trace.locator('pre').first()).toBeVisible()
  expect(await page.locator('main').evaluate(element => element.scrollWidth - element.clientWidth)).toBeLessThanOrEqual(1)
})

test('request reports can be collected after a run completes', async ({ page }) => {
  await fixture(page, false)
  const trace = page.getByRole('region', { name: 'Request trace' })
  await expect(trace).toContainText('No request report collected')
  await trace.getByRole('button', { name: 'Refresh requests' }).click()
  await expect(trace.getByRole('status')).toHaveText('55 of 55 requests · showing 1–50')
})
