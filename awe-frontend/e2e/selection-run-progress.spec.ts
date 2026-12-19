import { expect, test, type Page } from '@playwright/test'
import type { TransformJob } from '../src/api/client'

const project = { id: 'run-progress', name: 'Run progress fixture', target: 'https://example.test' }
const started = Date.now() - 124000
const initialJob: TransformJob = { id: 'fixture-job', operation_id: 'fixture-record', project_id: project.id, investigation_id: '', transform_id: 'fixture:record', status: 'queued', entity_ids: [], parameters: {}, message: '', created_at: new Date(started).toISOString(), completed_at: null }
const dialog = (page: Page) => page.getByRole('dialog', { name: 'Fixture tool', exact: true })
const output = (page: Page) => dialog(page).getByLabel('Run output', { exact: true })

async function fixture(page: Page, patch: Partial<TransformJob> = {}) {
  let current = { ...initialJob, ...patch }, readError = false
  const calls = { launches: 0, reads: 0, cancels: 0 }
  await page.route('**/api/v1/**', route => {
    const path = new URL(route.request().url()).pathname.replace('/api/v1', '')
    const reply = (json: unknown) => route.fulfill({ json })
    if (path === '/auth/setup-status') return reply({ configured: true })
    if (path === '/auth/session') return reply({ username: 'run-progress-fixture' })
    if (path === '/projects') return reply([project])
    if (path === `/projects/${project.id}`) return reply(project)
    if (path.endsWith('/results')) return reply(['one', 'two'].map(name => ({ id: name, category: 'http', result_key: `https://example.test/${name}`, session_id: 'fixture', sources: ['fixture'], data: { url: `https://example.test/${name}` } })))
    if (path === '/docker/tools') return reply([{ key: 'fixture', display_name: 'Fixture tool', param_specs: [], source_metadata: { selection_actions: [{ id: 'fixture', label: 'Fixture tool…', transform_id: 'fixture:record', kinds: ['url'], multiple: true, featured: true }] } }])
    if (path.endsWith('/selection/preflight')) return reply({ ready: true, tools: [] })
    if (path.endsWith('/selection/transforms') && route.request().method() === 'POST') { calls.launches++; return reply(initialJob) }
    if (path.endsWith('/transforms/fixture-job/cancel')) { calls.cancels++; current = { ...current, status: 'cancelled', completed_at: new Date().toISOString(), message: 'Run cancelled by user' }; return reply(current) }
    if (path.endsWith('/transforms/fixture-job')) { calls.reads++; return readError ? route.fulfill({ status: 503, json: { detail: 'Status temporarily unavailable' } }) : reply(current) }
    if (path.endsWith('/transforms')) return reply([{ id: 'fixture:record', parameters: [], requires_approval: false }])
    return reply([])
  })
  await page.goto(`/projects/${project.id}/results`)
  await page.getByLabel('Select all listed items').check()
  await page.getByRole('button', { name: 'Actions for selected' }).click()
  await page.getByRole('menuitem', { name: 'Fixture tool…', exact: true }).click()
  await expect(dialog(page).getByRole('button', { name: 'Run tool', exact: true })).toBeEnabled()
  await dialog(page).getByRole('button', { name: 'Run tool', exact: true }).click()
  await expect(dialog(page).getByRole('region', { name: 'Run progress', exact: true })).toBeVisible()
  return { calls, setJob: (value: Partial<TransformJob>) => { current = { ...current, ...value } }, setReadError: (value: boolean) => { readError = value } }
}

test('queued, active and completed runs display real progress and stop polling when finished', async ({ page }) => {
  const state = await fixture(page, { progress_total: 4 })
  const meter = dialog(page).getByRole('progressbar', { name: 'Run progress' })
  await expect(dialog(page).getByRole('heading', { name: 'Waiting to start' })).toBeVisible()
  await expect(meter).not.toHaveAttribute('aria-valuenow')
  await expect(dialog(page).locator('.selection-run-facts')).toContainText('Targets2')
  await expect(dialog(page).getByRole('link', { name: 'View run', exact: true })).toHaveAttribute('href', `/projects/${project.id}/runs/fixture-record`)
  state.setJob({ status: 'running', progress_completed: 1, progress_total: 4, message: 'Processing fixture output', logs: ['First output line', '<script>window.untrustedLogExecuted=true</script>'] })
  await expect(dialog(page).getByRole('heading', { name: 'Run in progress' })).toBeVisible()
  await expect(meter).toHaveAttribute('aria-valuenow', '25')
  await expect(output(page)).toContainText('<script>window.untrustedLogExecuted=true</script>')
  expect(await page.evaluate(() => 'untrustedLogExecuted' in window)).toBe(false)
  state.setJob({ status: 'completed', progress_completed: 4, completed_at: new Date(started + 65000).toISOString(), outputs_ingested: true, message: 'Fixture output saved', logs: ['Completed fixture output'] })
  await expect(dialog(page).getByRole('heading', { name: 'Run completed' })).toBeVisible()
  await expect(meter).toHaveAttribute('aria-valuenow', '100')
  await expect(dialog(page).locator('.selection-run-facts')).toContainText('1m 5s')
  await expect(dialog(page).getByText('Outputs saved', { exact: true })).toBeVisible()
  await expect(dialog(page).getByRole('button', { name: 'Cancel run', exact: true })).toHaveCount(0)
  const reads = state.calls.reads
  await page.waitForTimeout(1300)
  expect(state.calls.reads).toBe(reads)
  expect(state.calls.launches).toBe(1)
})

for (const status of ['failed', 'cancelled'] as const) test(`${status} runs keep their last output without showing successful completion`, async ({ page }) => {
  await fixture(page, { status, message: status === 'failed' ? 'Fixture process exited with an error' : 'Fixture was cancelled', progress_completed: 1, progress_total: 3, completed_at: new Date(started + 45000).toISOString(), logs: status === 'failed' ? ['Last output before failure'] : [] })
  await expect(dialog(page).getByRole('heading', { name: status === 'failed' ? 'Run failed' : 'Run cancelled' })).toBeVisible()
  await expect(dialog(page).getByRole('progressbar')).toHaveAttribute('aria-valuenow', '33')
  await expect(dialog(page).getByRole('button', { name: 'Cancel run', exact: true })).toHaveCount(0)
  await expect(output(page)).toContainText(status === 'failed' ? 'Last output before failure' : 'No recent output is available.')
})

test('cancel remains available for an active run and preserves its recorded output', async ({ page }) => {
  const state = await fixture(page, { status: 'running', logs: ['Output already recorded'] })
  await expect(dialog(page).getByRole('heading', { name: 'Run in progress' })).toBeVisible()
  await dialog(page).getByRole('button', { name: 'Cancel run', exact: true }).click()
  await expect(dialog(page).getByRole('heading', { name: 'Run cancelled' })).toBeVisible()
  await expect(output(page)).toContainText('Output already recorded')
  expect(state.calls.cancels).toBe(1)
  expect(state.calls.launches).toBe(1)
})

test('a status read failure keeps the last snapshot and refresh never starts another run', async ({ page }) => {
  const state = await fixture(page, { status: 'running', message: 'Run is active', logs: ['Retained output'] })
  await expect(output(page)).toContainText('Retained output')
  state.setReadError(true)
  await expect(dialog(page).getByRole('alert')).toContainText('Status could not be refreshed')
  await expect(dialog(page).getByRole('heading', { name: 'Run in progress' })).toBeVisible()
  await expect(output(page)).toContainText('Retained output')
  state.setReadError(false)
  await dialog(page).getByRole('button', { name: 'Refresh status', exact: true }).click()
  await expect(dialog(page).getByRole('alert')).toHaveCount(0)
  expect(state.calls.launches).toBe(1)
  await dialog(page).getByRole('button', { name: 'Close run progress', exact: true }).click()
  await expect(dialog(page)).toHaveCount(0)
  expect(state.calls.cancels).toBe(0)
})

test('the bounded output preview follows new lines and pauses when the user scrolls up', async ({ page }) => {
  const logs = Array.from({ length: 400 }, (_, index) => `Fixture log line ${index}`)
  const state = await fixture(page, { status: 'running', logs })
  await expect(output(page)).toContainText('Fixture log line 399')
  await expect(output(page)).not.toContainText('Fixture log line 0\n')
  await expect(dialog(page).getByText('Preview · full output in run record')).toBeVisible()
  await expect.poll(() => output(page).evaluate(node => node.scrollTop)).toBeGreaterThan(100)
  await output(page).evaluate(node => { node.scrollTop = 100; node.dispatchEvent(new Event('scroll')) })
  await expect(dialog(page).getByRole('button', { name: 'Follow output', exact: true })).toHaveAttribute('aria-pressed', 'false')
  state.setJob({ logs: [...logs, 'Newest fixture output'] })
  await expect(output(page)).toContainText('Newest fixture output')
  expect(await output(page).evaluate(node => node.scrollTop)).toBe(100)
  await dialog(page).getByRole('button', { name: 'Follow output', exact: true }).click()
  await expect.poll(() => output(page).evaluate(node => node.scrollTop)).toBeGreaterThan(100)
})

for (const width of [1440, 390, 320]) test(`run monitor stays inside the viewport at ${width}px`, async ({ page }) => {
  await page.setViewportSize({ width, height: 844 })
  await fixture(page, { status: 'running', progress_completed: 2, progress_total: 5, message: 'A status message with a long value: ' + 'fixture'.repeat(80), logs: ['A long output line: ' + 'data'.repeat(300)] })
  await expect(output(page)).toContainText('A long output line:')
  const box = (await dialog(page).boundingBox())!
  expect(box.x).toBeGreaterThanOrEqual(0)
  expect(box.y).toBeGreaterThanOrEqual(0)
  expect(box.x + box.width).toBeLessThanOrEqual(width)
  expect(box.y + box.height).toBeLessThanOrEqual(844)
  expect(await dialog(page).evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true)
  await dialog(page).getByRole('link', { name: 'View run', exact: true }).scrollIntoViewIfNeeded()
  await expect(dialog(page).getByRole('link', { name: 'View run', exact: true })).toBeInViewport()
  await page.screenshot({ path: `/tmp/awe-selection-run-${width}.png` })
})
