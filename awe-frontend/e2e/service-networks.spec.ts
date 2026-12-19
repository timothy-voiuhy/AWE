import { expect, test, type Page } from '@playwright/test'
import { spawn, type ChildProcess } from 'node:child_process'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { resolve } from 'node:path'
import { createServer } from 'node:net'
import type { Core } from 'cytoscape'

test.use({ trace: 'off', video: 'off' })
let backend: ChildProcess, apiUrl = '', workspace = '', output = ''

async function api<T = Record<string, unknown>>(path: string, body?: unknown, method = body === undefined ? 'GET' : 'POST'): Promise<T> {
  const response = await fetch(apiUrl + '/api/v1' + path, { method, headers: { 'Content-Type': 'application/json' }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) })
  if (!response.ok) throw new Error(`${response.status}: ${await response.text()}`)
  return response.status === 204 ? undefined as T : response.json()
}

test.beforeAll(async () => {
  test.setTimeout(120000)
  workspace = await mkdtemp(resolve(tmpdir(), 'awe-service-e2e-'))
  const port = await new Promise<number>(resolvePort => {
    const server = createServer(); server.listen(0, '127.0.0.1', () => { const address = server.address(); const port = typeof address === 'object' && address ? address.port : 0; server.close(() => resolvePort(port)) })
  })
  apiUrl = `http://127.0.0.1:${port}`
  const localPython = resolve(process.cwd(), '../awe-backend/.venv/bin/python')
  backend = spawn(process.env.AWE_PYTHON || (existsSync(localPython) ? localPython : 'python3'), [resolve(process.cwd(), 'e2e/fixtures/service_network_server.py'), '--port', String(port), '--workspace', workspace], { stdio: ['ignore', 'pipe', 'pipe'] })
  backend.stdout?.on('data', data => { output += String(data) }); backend.stderr?.on('data', data => { output += String(data) })
  await expect.poll(async () => {
    if (backend.exitCode !== null) throw new Error(output)
    try { return (await fetch(apiUrl + '/api/v1/projects')).ok } catch { return false }
  }, { timeout: 90000 }).toBe(true)
})
test.afterAll(async () => { backend?.kill('SIGTERM'); if (workspace) await rm(workspace, { recursive: true, force: true }) })
test.afterEach(async ({ page }) => { await page.unrouteAll({ behavior: 'ignoreErrors' }) })

async function setup(page: Page) {
  const project = await api<{ id: string }>('/projects', { name: 'Service browser fixture', target: 'example.test' })
  const projectId = project.id
  const traffic = ['login', 'billing'].map((name, i) => ({ id: `capture-${i}`, timestamp: '2026-12-15T10:00:00Z', method: 'GET', host: `${name}.example.test`, path: '/', status_code: 200, in_scope: true, request: { url: `https://${name}.example.test/`, headers: {}, body: '' }, response: { status_code: 200, headers: {}, body: '' } }))
  await page.route('**/api/v1/**', async route => {
    const url = new URL(route.request().url()), path = url.pathname.replace('/api/v1', ''), method = route.request().method()
    const reply = (json: unknown) => route.fulfill({ json })
    if (path === '/auth/setup-status') return reply({ configured: true })
    if (path === '/auth/session') return reply({ username: 'service-test' })
    if (path === '/projects' || path === `/projects/${projectId}` || path.includes('/service-networks') || path.includes('/investigations') || path.includes('/static-analysis')) {
      const response = await route.fetch({ url: apiUrl + url.pathname + url.search })
      return route.fulfill({ response })
    }
    if (path.endsWith('/scope')) return reply({ entries: [], include_subdomains: true })
    if (path.endsWith('/results')) return reply(traffic.map((item, i) => ({ id: `result-${i}`, session_id: 'fixture', category: 'http', result_key: item.request.url, data: { url: item.request.url, status_code: 200 }, sources: ['fixture'], reviewed: false })))
    if (path.endsWith('/traffic')) return reply(traffic)
    if (path.includes('/traffic/')) return reply(traffic.find(item => path.endsWith(item.id)))
    if (path === '/docker/tools') return reply([{ key: 'fixture-analysis', display_name: 'Fixture analysis', image: 'local-fixture', param_specs: [], source_metadata: { selection_actions: [{ id: 'fixture', label: 'Fixture analysis…', transform_id: 'fixture:analysis', kinds: ['url'], multiple: true, featured: true }] } }])
    if (path.endsWith('/selection/preflight')) return reply({ ready: true, transform_id: 'fixture:analysis', issues: [], tools: [], approval_required: false })
    if (path.endsWith('/selection/transforms') && method === 'POST') {
      const body = route.request().postDataJSON()
      await api(`/projects/${projectId}/service-networks/${body.investigation_id}/ingest`, { source: 'fixture-analysis', source_id: 'fixture-job', entities: [{ external_id: 'engine', kind: 'tech', label: 'Fixture engine' }] })
      return reply({ id: 'fixture-job', investigation_id: body.investigation_id, project_id: projectId, transform_id: 'fixture:analysis', status: 'completed', operation_id: '', entity_ids: [], parameters: {}, message: 'Local analysis saved' })
    }
    if (path.endsWith('/transforms/fixture-job')) return reply({ id: 'fixture-job', status: 'completed', message: 'Local analysis saved' })
    if (path.endsWith('/transforms')) return reply([{ id: 'fixture:analysis', tool_key: 'fixture-analysis', display_name: 'Fixture analysis', parameters: [], input_types: ['url'], output_types: ['tech'], requires_approval: false, mode: 'passive' }])
    return reply([])
  })
  return projectId
}

async function ready(page: Page) {
  const host = page.locator('.cytoscape-host')
  await expect(host).toHaveAttribute('data-graph-ready', 'true', { timeout: 20000 })
  await expect(page.getByLabel('Investigation', { exact: true })).not.toHaveValue('')
  const id = await page.getByLabel('Investigation', { exact: true }).inputValue()
  await expect(host).toHaveAttribute('data-investigation-id', id, { timeout: 20000 })
  await expect(host).toHaveAttribute('data-layout-state', /refined|retained|kept|fallback/, { timeout: 10000 })
}
async function entities(page: Page) { return page.locator('.cytoscape-host').evaluate(element => (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy.nodes().map(node => ({ id: node.id(), label: node.data('label'), kind: node.data('kind') }))) }
async function pickNode(page: Page, id: string) {
  const point = await page.locator('.cytoscape-host').evaluate((element, id) => { const cy = (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy, position = cy.$id(id).renderedPosition(), bounds = element.getBoundingClientRect(); return { x: bounds.x + position.x, y: bounds.y + position.y } }, id)
  await page.mouse.click(point.x, point.y)
}

async function seedCaptures(project: string, captures: Array<{ url: string; referer?: string; body?: string; headers?: Record<string, string> }>, analyze = true, backlog = false) {
  const response = await fetch(`${apiUrl}/__fixture/${project}/captures`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ captures, analyze, analyze_backlog: backlog }) })
  if (!response.ok) throw new Error(await response.text())
}
async function completeEntryPoint(page: Page, name: string) {
  const picker = page.getByRole('dialog', { name: 'Mark service entry point', exact: true })
  await picker.getByLabel('Network name', { exact: true }).fill(name)
  await picker.getByRole('button', { name: 'Mark entry point', exact: true }).click()
  await picker.getByRole('link', { name: 'Open service network', exact: true }).click()
  await ready(page)
  return new URL(page.url()).searchParams.get('investigation')!
}

test('live service graph keeps its canvas, viewport and selection across refreshed and growing evidence', async ({ page }) => {
  test.setTimeout(90000)
  const project = await setup(page)
  await seedCaptures(project, [{ url: 'https://login.example.test/start' }, { url: 'https://identity-api.example.test/token', referer: 'https://login.example.test/start' }])
  const network = await api<{ id: string }>(`/projects/${project}/service-networks`, { name: 'Stable service', membership: { entry_points: ['https://login.example.test/start'], auto_discover: true } })
  let polls = 0
  await page.route(`**/api/v1/projects/${project}/investigations/${network.id}/graph*`, async route => {
    const url = new URL(route.request().url())
    const response = await route.fetch({ url: apiUrl + url.pathname + url.search })
    if (!response.ok()) return route.fulfill({ response })
    const graph = await response.json()
    polls++
    // Activity can reorder observations and change metadata without changing
    // the drawing. Exercise that independently of real topology changes below.
    graph.entities = graph.entities.map((entity: { data: object }) => ({ ...entity, data: { ...entity.data, refreshed_at: polls } }))
    if (polls % 2 === 0) { graph.entities.reverse(); graph.relationships.reverse() }
    return route.fulfill({ json: graph })
  })
  await page.clock.install()
  await page.goto(`/projects/${project}/network?investigation=${network.id}`)
  await ready(page)
  const host = page.locator('.cytoscape-host')
  const pinned = (await entities(page)).find(node => node.label === 'https://login.example.test/start')!.id
  await pickNode(page, pinned)
  const snapshot = await host.evaluate(element => {
    const cy = (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy
    Object.assign(window, { serviceRefreshCore: cy })
    cy.viewport({ zoom: .87, pan: { x: 54, y: 69 } })
    return { positions: Object.fromEntries(cy.nodes().map(node => [node.id(), { ...node.position() }])), zoom: cy.zoom(), pan: { ...cy.pan() } }
  })
  const stable = async () => {
    await expect(host).toHaveAttribute('data-graph-ready', 'true')
    const state = await host.evaluate(element => {
      const cy = (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy
      return { same: cy === (window as unknown as { serviceRefreshCore: Core }).serviceRefreshCore,
        positions: Object.fromEntries(cy.nodes().map(node => [node.id(), { ...node.position() }])), zoom: cy.zoom(), pan: { ...cy.pan() }, selected: cy.nodes(':selected').map(node => node.id()) }
    })
    expect(state.same).toBe(true)
    expect(state.zoom).toBe(snapshot.zoom); expect(state.pan).toEqual(snapshot.pan)
    expect(state.selected).toContain(pinned)
    for (const [id, position] of Object.entries(snapshot.positions)) expect(state.positions[id]).toEqual(position)
  }
  const refresh = async () => {
    const before = polls
    await page.clock.runFor(5500)
    await expect.poll(() => polls).toBeGreaterThan(before)
    await stable()
  }
  await refresh(); await refresh(); await refresh()
  await seedCaptures(project, [{ url: 'https://new-api.example.test/live', referer: 'https://login.example.test/start' }])
  const updated = await api<{ entities: Array<{ id: string; value: string }> }>(`/projects/${project}/investigations/${network.id}/graph`)
  const added = updated.entities.find(node => node.value === 'https://new-api.example.test/live')!.id
  await refresh()
  await expect.poll(() => entities(page).then(rows => rows.some(row => row.id === added))).toBe(true)
  const row = await api<{ revision: number }>(`/projects/${project}/service-networks/${network.id}`)
  await api(`/projects/${project}/service-networks/${network.id}`, { name: 'Renamed service', expected_revision: row.revision }, 'PUT')
  await refresh()
  await expect.poll(() => entities(page).then(rows => rows.some(row => row.label === 'Renamed service'))).toBe(true)
})

for (const surface of ['results', 'history', 'sitemap']) test(`${surface}: marking an entry point builds its network from saved relationships`, async ({ page }) => {
  test.setTimeout(90000)
  const project = await setup(page)
  await seedCaptures(project, [{ url: 'https://login.example.test/' }, { url: 'https://identity-api.example.test/token', referer: 'https://login.example.test/' },
    { url: 'https://billing.example.test/' }, { url: 'https://billing-api.example.test/pay', referer: 'https://billing.example.test/' }], false)
  await page.goto(`/projects/${project}/${surface}`)
  if (surface === 'sitemap') {
    await page.getByLabel('Host login.example.test', { exact: true }).click()
    await page.getByLabel('Path login.example.test/', { exact: true }).click()
  }
  if (surface === 'results') await page.getByRole('checkbox', { name: 'Select https://login.example.test/', exact: true }).check()
  else await page.getByRole('checkbox', { name: 'Select GET login.example.test/', exact: true }).check()
  await page.getByRole('group', { name: `${surface} selection` }).getByRole('button', { name: 'Actions for selected' }).click()
  await page.getByRole('menuitem', { name: 'Mark as service entry point…', exact: true }).click()
  const id = await completeEntryPoint(page, `Automatic ${surface}`)
  const labels = (await entities(page)).map(item => item.label)
  expect(labels).toContain('https://identity-api.example.test/token')
  expect(labels).not.toContain('https://billing-api.example.test/pay')
  const row = await api<{ membership: { entry_points: string[]; auto_discover: boolean } }>(`/projects/${project}/service-networks/${id}`)
  expect(row.membership.entry_points).toEqual(['https://login.example.test/'])
  expect(row.membership.auto_discover).toBe(true)
})

test('automatic service graphs follow later captures and merge multiple technology providers', async ({ page }) => {
  test.setTimeout(90000)
  const project = await setup(page)
  await seedCaptures(project, [{ url: 'https://login.example.test/', body: '<script src="https://static.example.test/ui.js"></script>', headers: { Server: 'nginx/1.24.0' } }])
  await page.goto(`/projects/${project}/network/services`)
  await page.getByRole('button', { name: 'New service network', exact: true }).click()
  const editor = page.getByRole('dialog', { name: 'New service network', exact: true })
  await editor.getByLabel('Name', { exact: true }).fill('Identity service')
  await editor.getByLabel('Entry points', { exact: true }).fill('https://login.example.test/')
  await editor.getByRole('button', { name: 'Create network', exact: true }).click()
  await ready(page)
  const id = new URL(page.url()).searchParams.get('investigation')!
  expect((await entities(page)).map(item => item.label)).toContain('nginx 1.24.0')
  expect((await entities(page)).map(item => item.label)).toContain('https://static.example.test/ui.js')
  await expect(page.getByText(/1 entry points · 1 observed endpoints · 1 unobserved references/)).toBeVisible()
  await seedCaptures(project, [{ url: 'https://identity-api.example.test/session', referer: 'https://login.example.test/', headers: { 'X-Powered-By': 'Express' } }])
  await expect.poll(async () => (await entities(page)).map(item => item.label), { timeout: 15000 }).toContain('https://identity-api.example.test/session')
  await api(`/projects/${project}/static-analysis/technology-outputs`, { source: 'custom-fixture', source_id: 'job-one', observations: [{ name: 'nginx', version: '1.24.0', url: 'https://login.example.test/', confidence: .9 }] })
  await page.reload(); await ready(page)
  const bundle = await api<{ entities: Array<{ label: string; data: { providers?: string[] } }> }>(`/projects/${project}/investigations/${id}/graph`)
  const nodes = bundle.entities.filter(item => item.label === 'nginx 1.24.0')
  expect(nodes).toHaveLength(1); expect(nodes[0].data.providers).toContain('custom-fixture')
  await page.getByRole('link', { name: 'Static analysis', exact: true }).click()
  await page.getByRole('navigation', { name: 'Analysis categories' }).getByRole('button', { name: /Technologies/ }).click()
  await expect(page.locator('.analysis-table-scroll')).toContainText('nginx 1.24.0')
  await page.getByLabel('Static analysis options').click()
  await page.getByRole('button', { name: 'Technology providers', exact: true }).click()
  const providers = page.getByRole('dialog', { name: 'Technology providers', exact: true })
  await expect(providers).toContainText('Passive analyzer')
  await expect(providers).toContainText('custom-fixture')
  await expect(providers).toContainText('nginx 1.24.0')
})

test('Repeater can mark its current endpoint without sending a request', async ({ page }) => {
  test.setTimeout(90000)
  const project = await setup(page)
  await page.goto(`/projects/${project}/repeater`)
  await page.getByPlaceholder('https://target.example/api', { exact: true }).fill('https://login.example.test/entry')
  await page.getByLabel('Tab options', { exact: true }).click()
  await page.getByRole('button', { name: 'Mark as service entry point…', exact: true }).click()
  const id = await completeEntryPoint(page, 'Repeater entry')
  const row = await api<{ membership: { entry_points: string[] } }>(`/projects/${project}/service-networks/${id}`)
  expect(row.membership.entry_points).toEqual(['https://login.example.test/entry'])
})

test('custom technology results render their product version and endpoint', async ({ page }) => {
  const project = await setup(page)
  await page.route(`**/api/v1/projects/${project}/results`, route => route.fulfill({ json: [{ id: 'custom-tech', session_id: 'fixture', category: 'technology', result_key: 'https://login.example.test/|nginx|1.24.0',
    data: { name: 'nginx', version: '1.24.0', url: 'https://login.example.test/', categories: ['Web servers'], confidence: .9 }, sources: ['custom-provider'], reviewed: false }] }))
  await page.goto(`/projects/${project}/results`)
  await page.getByRole('button', { name: /Technologies/ }).click()
  await expect(page.getByRole('cell', { name: 'nginx', exact: true })).toBeVisible()
  await expect(page.getByRole('cell', { name: '1.24.0', exact: true })).toBeVisible()
  await expect(page.getByRole('cell', { name: 'https://login.example.test/', exact: true })).toBeVisible()
})

for (const native of [false, true]) test(`${native ? 'desktop' : 'managed'} browser marks the loaded endpoint instead of an edited address`, async ({ page }) => {
  test.setTimeout(90000)
  const project = await setup(page)
  const session = { id: 'service-tab', project_id: project, context: 'default', url: 'https://login.example.test/loaded', title: 'Identity', viewport_width: 1280, viewport_height: 800 }
  if (native) await page.addInitScript(({ project, session }) => {
    const tab = { ...session, project_id: project, active: true }
    window.aweDesktop = { invoke: async <T,>(operation: string) => (operation === 'list' ? [tab] : operation === 'extensions' ? { extensions: [], context: 'default', error: '' } : undefined) as T, subscribe: () => () => {} }
  }, { project, session })
  else await page.route('**/browser/sessions', route => route.fulfill({ json: [session] }))
  await page.goto(`/projects/${project}/browser?session=service-tab`)
  await page.getByRole('textbox', { name: 'Browser address', exact: true }).fill('unfinished search')
  await page.getByLabel('Browser options', { exact: true }).click()
  await page.getByRole('button', { name: 'Mark as service entry point…', exact: true }).click()
  const id = await completeEntryPoint(page, 'Browser entry')
  const row = await api<{ membership: { entry_points: string[] } }>(`/projects/${project}/service-networks/${id}`)
  expect(row.membership.entry_points).toEqual(['https://login.example.test/loaded'])
})

test('multiple service networks have separate graphs, portable copies and project-safe deletion', async ({ page }, testInfo) => {
  test.setTimeout(120000)
  const project = await setup(page)
  await page.goto(`/projects/${project}/network/services`)
  await page.getByRole('button', { name: 'New service network', exact: true }).click()
  let editor = page.getByRole('dialog', { name: 'New service network', exact: true })
  await editor.getByLabel('Name', { exact: true }).fill('Identity')
  await editor.getByLabel('Hosts', { exact: true }).fill('https://login.example.test/oauth')
  await editor.getByLabel('Tags', { exact: true }).fill('customer, identity')
  await editor.getByRole('button', { name: 'Create network', exact: true }).click()
  await ready(page)
  const identityId = new URL(page.url()).searchParams.get('investigation')!
  expect((await entities(page)).map(item => item.label)).toContain('nginx')
  expect((await entities(page)).map(item => item.label)).not.toContain('billing.example.test')
  await page.getByRole('link', { name: 'All service networks', exact: true }).click()
  await page.getByRole('button', { name: 'New service network', exact: true }).click()
  editor = page.getByRole('dialog', { name: 'New service network', exact: true })
  await editor.getByLabel('Name', { exact: true }).fill('Billing')
  await editor.getByLabel('Hosts', { exact: true }).fill('billing.example.test')
  await editor.getByRole('button', { name: 'Create network', exact: true }).click()
  await ready(page)
  expect((await entities(page)).map(item => item.label)).toContain('PostgreSQL')
  expect((await entities(page)).map(item => item.label)).not.toContain('login.example.test')
  await page.getByLabel('Investigation', { exact: true }).selectOption(identityId)
  await ready(page)
  expect((await entities(page)).map(item => item.label)).toContain('Identity')
  expect((await entities(page)).map(item => item.label)).not.toContain('PostgreSQL')
  await page.getByRole('button', { name: 'Edit membership', exact: true }).click()
  editor = page.getByRole('dialog', { name: 'Edit service network', exact: true })
  await editor.getByLabel('Name', { exact: true }).fill('Identity access')
  await editor.getByLabel('Hosts', { exact: true }).fill('login.example.test\nsso.example.test')
  await editor.getByRole('button', { name: 'Save network', exact: true }).click()
  await ready(page)
  await expect.poll(() => entities(page)).toContainEqual(expect.objectContaining({ label: 'sso.example.test' }))
  await page.getByRole('link', { name: 'All service networks', exact: true }).click()
  await expect(page.locator('.service-network-card')).toHaveCount(2)
  await page.getByLabel('Actions for Identity access').click()
  const downloading = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Export', exact: true }).click()
  const download = await downloading
  const document = JSON.parse(await readFile((await download.path())!, 'utf8'))
  expect(document.format).toBe('awe-service-network')
  await page.locator('input[type="file"]').setInputFiles({ name: 'identity.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(document)) })
  await ready(page)
  expect(new URL(page.url()).searchParams.get('investigation')).not.toBe(identityId)
  await page.getByRole('link', { name: 'All service networks', exact: true }).click()
  await expect(page.locator('.service-network-card')).toHaveCount(3)
  const original = page.locator('.service-network-card').filter({ has: page.locator(`a[href$="investigation=${identityId}"]`) })
  await original.getByLabel('Actions for Identity access').click()
  await page.getByRole('button', { name: 'Duplicate', exact: true }).click()
  await ready(page)
  expect((await entities(page)).map(item => item.label)).toContain('Identity access (copy)')
  await page.getByRole('link', { name: 'All service networks', exact: true }).click()
  await page.getByLabel('Actions for Identity access (copy)').click()
  page.once('dialog', dialog => void dialog.accept())
  await page.getByRole('button', { name: 'Delete', exact: true }).click()
  await expect(page.locator('.service-network-card')).toHaveCount(3)
  await page.screenshot({ path: testInfo.outputPath('service-networks.png') })
  const originalRow = await api(`/projects/${project}/service-networks/${identityId}`)
  expect(originalRow.name).toBe('Identity access')
})

for (const surface of ['results', 'history', 'sitemap']) test(`${surface}: selected records populate a service network through the shared action`, async ({ page }) => {
  test.setTimeout(90000)
  const project = await setup(page)
  await page.goto(`/projects/${project}/${surface}`)
  const group = page.getByRole('group', { name: `${surface} selection` })
  await group.getByLabel('Select all listed items').check()
  await group.getByRole('button', { name: 'Actions for selected' }).click()
  await page.getByRole('menuitem', { name: 'Add to service network…', exact: true }).click()
  const picker = page.getByRole('dialog', { name: 'Add to service network', exact: true })
  await picker.getByLabel('Network name', { exact: true }).fill(`Selected ${surface}`)
  await picker.getByRole('button', { name: 'Add selected items', exact: true }).click()
  await expect(picker).toContainText('Added 2 selected items')
  await picker.getByRole('link', { name: 'Open service network', exact: true }).click()
  await ready(page)
  const network = new URL(page.url()).searchParams.get('investigation')!
  const data = await api<{ entities: Array<{ provenance: Array<{ surface?: string }> }> }>(`/projects/${project}/investigations/${network}/graph`)
  expect(data.entities.filter(item => item.provenance.some(source => source.surface === surface))).toHaveLength(2)
})

test('graph selections keep their evidence and can be excluded and restored independently', async ({ page }) => {
  test.setTimeout(90000)
  const project = await setup(page)
  const destination = await api<{ id: string }>(`/projects/${project}/service-networks`, { name: 'Curated identity', membership: { follow_discovery: false } })
  await page.goto(`/projects/${project}/network`)
  await ready(page)
  expect(await page.getByLabel('Investigation', { exact: true }).inputValue()).not.toBe(destination.id)
  await pickNode(page, 'subdomain:login.example.test')
  await page.getByLabel('Network options').click()
  await page.getByRole('button', { name: 'Add selected to service network…', exact: true }).click()
  const picker = page.getByRole('dialog', { name: 'Add to service network', exact: true })
  await expect(picker).toBeVisible()
  await picker.getByLabel('Service network', { exact: true }).selectOption(destination.id)
  await picker.getByRole('button', { name: 'Add selected items', exact: true }).click()
  await picker.getByRole('link', { name: 'Open service network', exact: true }).click()
  await ready(page)
  expect((await entities(page)).map(item => item.label)).toEqual(expect.arrayContaining(['login.example.test', 'nginx']))
  expect((await entities(page)).map(item => item.label)).not.toContain('billing.example.test')
  await pickNode(page, 'subdomain:login.example.test')
  await page.getByLabel('Network options').click()
  await page.getByRole('button', { name: 'Remove selected from this service', exact: true }).click()
  await expect.poll(async () => (await entities(page)).map(item => item.label)).not.toContain('login.example.test')
  await page.getByLabel('Network options').click()
  await page.getByRole('button', { name: 'Restore excluded service items', exact: true }).click()
  await expect.poll(async () => (await entities(page)).map(item => item.label)).toContain('login.example.test')
  await page.reload(); await ready(page)
  expect((await entities(page)).map(item => item.label)).toContain('nginx')
})

test('service networks restore independent layout and magnifier preferences', async ({ page }) => {
  test.setTimeout(90000)
  const project = await setup(page)
  const first = await api<{ id: string }>(`/projects/${project}/service-networks`, { name: 'Identity view', membership: { hosts: ['login.example.test'] } })
  const second = await api<{ id: string }>(`/projects/${project}/service-networks`, { name: 'Billing view', membership: { hosts: ['billing.example.test'] } })
  await page.goto(`/projects/${project}/network?investigation=${first.id}`)
  await ready(page)
  const controls = async () => {
    if (!await page.getByLabel('Graph layout', { exact: true }).isVisible()) {
      await page.getByLabel('Network options').click()
      await page.getByRole('button', { name: 'Display & relationships', exact: true }).click()
    }
  }
  await controls()
  await page.getByLabel('Graph layout', { exact: true }).selectOption('radial')
  await page.getByLabel('Cursor magnifier', { exact: true }).check()
  await page.getByLabel('Magnifier zoom', { exact: true }).selectOption('4')
  await expect.poll(async () => (await api<{ preferences: { view?: { magnifierScale: number } } }>(`/projects/${project}/service-networks/${first.id}`)).preferences.view?.magnifierScale).toBe(4)
  await page.getByLabel('Investigation', { exact: true }).selectOption(second.id)
  await ready(page); await controls()
  await expect(page.getByLabel('Graph layout', { exact: true })).toHaveValue('force')
  await expect(page.getByLabel('Cursor magnifier', { exact: true })).not.toBeChecked()
  await page.getByLabel('Graph layout', { exact: true }).selectOption('hierarchy')
  await expect.poll(async () => (await api<{ preferences: { view?: { layoutMode: string } } }>(`/projects/${project}/service-networks/${second.id}`)).preferences.view?.layoutMode).toBe('hierarchy')
  await page.getByLabel('Investigation', { exact: true }).selectOption(first.id)
  await ready(page); await controls()
  await expect(page.getByLabel('Graph layout', { exact: true })).toHaveValue('radial')
  await expect(page.getByLabel('Cursor magnifier', { exact: true })).toBeChecked()
  await expect(page.getByLabel('Magnifier zoom', { exact: true })).toHaveValue('4')
  await page.reload(); await ready(page); await controls()
  await expect(page.getByLabel('Graph layout', { exact: true })).toHaveValue('radial')
  await expect(page.getByLabel('Magnifier zoom', { exact: true })).toHaveValue('4')
})

test('selection tools can send their outputs to the chosen service network', async ({ page }) => {
  test.setTimeout(90000)
  const project = await setup(page)
  const destination = await api<{ id: string }>(`/projects/${project}/service-networks`, { name: 'Analysis destination' })
  const other = await api<{ id: string }>(`/projects/${project}/service-networks`, { name: 'Other service' })
  await page.goto(`/projects/${project}/results`)
  const group = page.getByRole('group', { name: 'results selection' })
  await group.getByLabel('Select all listed items').check()
  await group.getByRole('button', { name: 'Actions for selected' }).click()
  await page.getByRole('menuitem', { name: 'Fixture analysis…', exact: true }).click()
  const dialog = page.getByRole('dialog', { name: 'Fixture analysis', exact: true })
  await dialog.getByLabel('Destination network', { exact: true }).selectOption(destination.id)
  await dialog.getByRole('button', { name: 'Run tool', exact: true }).click()
  await expect(dialog).toContainText('Local analysis saved')
  const data = await api<{ entities: Array<{ label: string }> }>(`/projects/${project}/investigations/${destination.id}/graph`)
  expect(data.entities.map(item => item.label)).toContain('Fixture engine')
  const unrelated = await api<{ entities: Array<{ label: string }> }>(`/projects/${project}/investigations/${other.id}/graph`)
  expect(unrelated.entities.map(item => item.label)).not.toContain('Fixture engine')
})
