import { expect, test, type Page } from '@playwright/test'
import { readFile, writeFile } from 'node:fs/promises'
import type { Core } from 'cytoscape'

// DOM tracing/video capture add substantial main-thread work themselves and
// would measure the test recorder rather than graph responsiveness.
test.use({ trace: 'off', video: 'off' })
type Probe = { active: boolean; last: number; maxGap: number; ticks: number; slow: Array<{ gap: number; nodes?: string; edges?: string; phase?: string }> }
type ProbeWindow = Window & { graphProbe: Probe; graphRebuilds: number; layoutWorkers: Array<{ terminated: boolean }> }

function fixtureGraph(size = 919, dense = false) {
  const entities = Array.from({ length: size }, (_, i) => ({ id: `node-${i}`, kind: i === 0 ? 'target' : i < 432 ? 'subdomain' : i < 862 ? 'port' : 'tech',
    label: i === 0 ? 'example.test' : `entity-${i}.example.test`, value: `entity-${i}.example.test`, data: {}, source: 'derived', confidence: 1, provenance: [], x: 0, y: 0 }))
  const relationships: Array<{ id: string; source_id: string; target_id: string; kind: string; source: string; label: string }> = []
  const add = (a: number, b: number) => relationships.push({ id: `edge-${relationships.length}`, source_id: `node-${a}`, target_id: `node-${b}`, kind: 'linked_to', source: 'derived', label: '' })
  for (let i = 1; i < size; i++) add(i < 432 ? 0 : 1 + (i % 431), i)
  if (dense) { for (let a = 0; a < 350; a++) for (let b = 0; b < 350; b++) if (a !== b) add(a, b) }
  else for (let i = 0; i < 434; i++) add(1 + i % 431, 432 + i % 430)
  return { entities, relationships, investigation: { id: 'perf-investigation', project_id: 'graph-perf', name: 'Performance fixture', revision: 1,
    root_ids: [entities[0].id], entity_ids: [], relationship_ids: [], preferences: {} as Record<string, unknown>, created_at: '2026-12-01T10:00:00Z', updated_at: '2026-12-01T10:00:00Z' }, revision: 1 }
}

async function setup(page: Page, graph = fixtureGraph(), stalled = false, beforeGraph?: () => Promise<void>) {
  await page.addInitScript(({ stalled }) => {
    const state = window as unknown as ProbeWindow
    state.graphProbe = { active: false, last: performance.now(), maxGap: 0, ticks: 0, slow: [] }
    setInterval(() => {
      const probe = state.graphProbe, now = performance.now()
      if (probe.active) {
        const gap = now - probe.last
        probe.maxGap = Math.max(probe.maxGap, gap); probe.ticks++
        if (gap > 200 && probe.slow.length < 20) {
          const host = document.querySelector<HTMLElement>('.cytoscape-host')
          probe.slow.push({ gap, nodes: host?.dataset.nodeCount, edges: host?.dataset.edgeCount, phase: host?.dataset.layoutState })
        }
      }
      probe.last = now
    }, 25)
    if (stalled) {
      state.layoutWorkers = []
      Object.defineProperty(window, 'Worker', { configurable: true, value: class {
        terminated = false
        onmessage = null; onerror = null; onmessageerror = null
        constructor() { state.layoutWorkers.push(this) }
        postMessage() {}
        terminate() { this.terminated = true }
      } })
    }
  }, { stalled })
  graph.investigation.id = 'perf-investigation'; graph.investigation.project_id = 'graph-perf'
  let graphFetches = 0, positionSaves = 0
  await page.route('**/api/v1/**', async route => {
    const path = new URL(route.request().url()).pathname.replace('/api/v1', '')
    const reply = (json: unknown) => route.fulfill({ json })
    if (path === '/auth/setup-status') return reply({ configured: true })
    if (path === '/auth/session') return reply({ username: 'graph-performance' })
    if (path === '/projects') return reply([{ id: 'graph-perf', name: 'Graph', target: 'example.test' }])
    if (path === '/projects/graph-perf') return reply({ id: 'graph-perf', name: 'Graph', target: 'example.test' })
    if (path.endsWith('/scope')) return reply({ entries: [], include_subdomains: true })
    if (path.endsWith('/static-analysis/status')) return reply({ observation_count: 0 })
    if (path.endsWith('/investigations')) return reply([graph.investigation])
    if (path.endsWith('/graph')) {
      graphFetches++
      if (graphFetches === 1) await beforeGraph?.()
      await page.evaluate(() => { const probe = (window as unknown as ProbeWindow).graphProbe; if (!probe.active) { probe.active = true; probe.last = performance.now() } })
      return reply(graph)
    }
    if (path.endsWith('/preferences')) {
      const payload = route.request().postDataJSON()
      if (payload.preferences?.positions) positionSaves++
      graph.investigation.preferences = { ...graph.investigation.preferences, ...payload.preferences }
      graph.investigation.revision++
      return reply(graph.investigation)
    }
    return reply([])
  })
  return { graph, get fetches() { return graphFetches }, get positionSaves() { return positionSaves } }
}
const host = (page: Page) => page.locator('.cytoscape-host')

async function displayControls(page: Page) {
  await page.getByLabel('Network options').click()
  await page.getByRole('button', { name: 'Display & relationships', exact: true }).click()
}

async function overlapReport(page: Page) {
  return host(page).evaluate(element => {
    const cy = (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy
    type Box = { x1: number; y1: number; x2: number; y2: number }
    // Culled offscreen labels can report a zero-area box at the origin. That
    // sentinel cannot overlap a visible node, even when the node spans (0, 0).
    const intersects = (a: Box, b: Box) => a.x1 < a.x2 && a.y1 < a.y2 && b.x1 < b.x2 && b.y1 < b.y2
      && a.x1 < b.x2 && a.x2 > b.x1 && a.y1 < b.y2 && a.y2 > b.y1
    const bodies = cy.nodes().map(node => ({ id: node.id(), box: { ...node.boundingBox({ includeLabels: false, includeOverlays: false, useCache: false }) } }))
    const labels = cy.nodes().filter(node => Boolean(node.style('label'))).map(node => ({ id: node.id(), box: { ...node.boundingBox({ includeNodes: false, includeEdges: false, includeLabels: true, includeOverlays: false, useCache: false }) } }))
    const collisions: string[] = []
    for (let i = 0; i < bodies.length; i++) for (let j = i + 1; j < bodies.length; j++) if (intersects(bodies[i].box, bodies[j].box)) collisions.push(`nodes: ${bodies[i].id}, ${bodies[j].id}`)
    for (let i = 0; i < labels.length; i++) for (let j = i + 1; j < labels.length; j++) if (intersects(labels[i].box, labels[j].box)) collisions.push(`labels: ${labels[i].id}, ${labels[j].id}`)
    for (const label of labels) for (const body of bodies) if (label.id !== body.id && intersects(label.box, body.box)) collisions.push(`label/node: ${JSON.stringify(label)}, ${JSON.stringify(body)}`)
    return { labels: labels.length, collisions: collisions.slice(0, 10) }
  })
}

test('919-entity overview paints while force refinement runs outside the UI thread', async ({ page }, testInfo) => {
  test.setTimeout(60000)
  const graph = process.env.AWE_GRAPH_FIXTURE_FILE ? JSON.parse(await readFile(process.env.AWE_GRAPH_FIXTURE_FILE, 'utf8')) : fixtureGraph()
  const cdp = await page.context().newCDPSession(page)
  await setup(page, graph, false, async () => { await cdp.send('Emulation.setCPUThrottlingRate', { rate: 4 }) })
  if (process.env.AWE_GRAPH_PROFILE) { await cdp.send('Profiler.enable'); await cdp.send('Profiler.start') }
  await page.goto('/projects/graph-perf/network')
  await expect(host(page)).toHaveAttribute('data-graph-ready', 'true', { timeout: 20000 })
  await expect(host(page)).toHaveAttribute('data-node-count', '350', { timeout: 20000 })
  await expect(host(page)).toHaveAttribute('data-layout-state', 'refined', { timeout: 10000 })
  // Measure loading before automation's accessibility scans/snapshots add work.
  await page.waitForTimeout(300)
  const probe = await page.evaluate(() => { const probe = (window as unknown as ProbeWindow).graphProbe; probe.active = false; return probe })
  await writeFile(testInfo.outputPath('responsiveness.json'), JSON.stringify(probe))
  if (process.env.AWE_GRAPH_PROFILE) { const profile = await cdp.send('Profiler.stop'); await writeFile(testInfo.outputPath('cpu-profile.json'), JSON.stringify(profile)) }
  const diagnostics = await host(page).evaluate(element => {
    const cy = (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy
    return { initMs: element.dataset.graphInitMs, coreMs: element.dataset.graphCoreMs, bounds: element.getBoundingClientRect().toJSON(), width: cy.width(), height: cy.height(), zoom: cy.zoom(), pan: cy.pan(), nodes: cy.nodes().slice(0, 3).map(n => ({ position: n.position(), rendered: n.renderedPosition(), width: n.width() })), canvases: [...element.querySelectorAll('canvas')].map(c => ({ width: c.width, height: c.height })) }
  })
  await writeFile(testInfo.outputPath('diagnostics.json'), JSON.stringify(diagnostics))
  await expect(page.locator('.graph-limit-notice')).toContainText('919')
  await page.getByLabel('Network options').click()
  await expect(page.getByRole('button', { name: 'Fit graph', exact: true })).toBeVisible()
  await page.getByRole('button', { name: 'Fit graph', exact: true }).click()
  await page.waitForTimeout(300)
  expect(diagnostics.bounds.height).toBeLessThanOrEqual(page.viewportSize()!.height)
  expect(diagnostics.bounds.bottom).toBeLessThanOrEqual(page.viewportSize()!.height + 1)
  expect(probe.ticks).toBeGreaterThan(2)
  // This includes browser style/paint work under a simulated 4× CPU slowdown;
  // the old synchronous construction/layout blocks exceeded eight seconds.
  expect(probe.maxGap).toBeLessThan(2000)
  const positions = await host(page).evaluate(element => {
    const cy = (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy
    return cy.nodes().map(node => node.position()).every(p => Number.isFinite(p.x) && Number.isFinite(p.y))
  })
  expect(positions).toBe(true)
  await page.getByLabel('Network options').click()
  await page.getByLabel('Graph labels', { exact: true }).selectOption('all')
  await expect(host(page)).toHaveAttribute('data-graph-ready', 'true', { timeout: 20000 })
  expect(await overlapReport(page)).toEqual({ labels: 350, collisions: [] })
  await page.getByLabel('Network options').click()
  await page.screenshot({ path: testInfo.outputPath('large-graph.png') })
  await testInfo.attach('responsiveness', { body: JSON.stringify(probe), contentType: 'application/json' })
})

test('dense 10k-node input has bounded links and inspector rows and remains searchable', async ({ page }) => {
  test.setTimeout(45000)
  await setup(page, fixtureGraph(10000, true), true)
  await page.goto('/projects/graph-perf/network')
  await expect(host(page)).toHaveAttribute('data-node-count', '350', { timeout: 20000 })
  await expect(host(page)).toHaveAttribute('data-edge-count', '1200')
  expect(await page.locator('.graph-relationships > span').count()).toBeLessThanOrEqual(100)
  await expect(page.getByText(/Showing 1200 of/)).toBeVisible()
  await page.getByPlaceholder('Search entities…').fill('entity-9999.')
  await expect(host(page)).toHaveAttribute('data-node-count', '1')
  const focusedVisible = await host(page).evaluate(element => {
    const cy = (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy, point = cy.nodes()[0].renderedPosition()
    return point.x >= 0 && point.x <= cy.width() && point.y >= 0 && point.y <= cy.height() && cy.zoom() <= 1.6
  })
  expect(focusedVisible).toBe(true)
  await page.getByRole('link', { name: 'History', exact: true }).click()
  await expect(page.locator('.history-page')).toBeVisible()
  expect(await page.evaluate(() => (window as unknown as ProbeWindow).layoutWorkers.every(worker => worker.terminated))).toBe(true)
})

test('a stalled or unavailable layout leaves a working preview with stop and timeout recovery', async ({ page }) => {
  await setup(page, fixtureGraph(), true)
  await page.clock.install()
  await page.goto('/projects/graph-perf/network')
  await expect(host(page)).toHaveAttribute('data-graph-ready', 'true')
  await expect(page.getByRole('button', { name: 'Stop layout', exact: true })).toBeVisible()
  await page.clock.runFor(5500)
  await expect(page.getByText('Fast layout kept.', { exact: false })).toBeVisible()
  await expect(host(page)).toHaveAttribute('data-node-count', '350')
  await page.getByLabel('Network options').click()
  await page.getByRole('button', { name: 'Auto layout', exact: true }).click()
  await page.getByRole('button', { name: 'Stop layout', exact: true }).click()
  await expect(page.getByRole('button', { name: 'Stop layout', exact: true })).toHaveCount(0)
  expect(await page.evaluate(() => (window as unknown as ProbeWindow).layoutWorkers.every(worker => worker.terminated))).toBe(true)
})

test('dragging cancels refinement, persists positions and does not rebuild on refresh', async ({ page }) => {
  test.setTimeout(45000)
  const fixture = await setup(page, fixtureGraph(), true)
  await page.clock.install()
  await page.goto('/projects/graph-perf/network')
  await expect(host(page)).toHaveAttribute('data-graph-ready', 'true')
  const point = await host(page).evaluate(element => {
    const cy = (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy, point = cy.nodes()[Math.floor(cy.nodes().length / 2)].renderedPosition(), bounds = element.getBoundingClientRect()
    const state = window as unknown as ProbeWindow
    state.graphRebuilds = 0
    new MutationObserver(records => { state.graphRebuilds += records.filter(r => r.target === element).length }).observe(element, { childList: true })
    return { x: bounds.left + point.x, y: bounds.top + point.y }
  })
  await page.mouse.move(point.x, point.y); await page.mouse.down()
  await page.mouse.move(point.x + 30, point.y + 25, { steps: 10 }); await page.mouse.up()
  await expect.poll(() => fixture.positionSaves).toBeGreaterThan(0)
  await expect(page.getByRole('button', { name: 'Stop layout', exact: true })).toHaveCount(0)
  const before = await host(page).evaluate(element => {
    const cy = (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy
    return cy.nodes().map(n => ({ id: n.id(), ...n.position() }))
  })
  await page.clock.runFor(15500)
  await expect.poll(() => fixture.fetches).toBeGreaterThan(1)
  expect(await page.evaluate(() => (window as unknown as ProbeWindow).graphRebuilds)).toBe(0)
  const after = await host(page).evaluate(element => (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy.nodes().map(n => ({ id: n.id(), ...n.position() })))
  expect(after).toEqual(before)
})

test('activity reordering keeps the large graph window, renderer and viewport stable', async ({ page }) => {
  test.setTimeout(60000)
  const fixture = await setup(page, fixtureGraph(), true)
  await page.clock.install()
  await page.goto('/projects/graph-perf/network')
  await expect(host(page)).toHaveAttribute('data-graph-ready', 'true')
  await page.getByRole('button', { name: 'Stop layout', exact: true }).click()
  const before = await host(page).evaluate(element => {
    const cy = (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy
    Object.assign(window, { stableWindowCore: cy })
    cy.viewport({ zoom: .9, pan: { x: 45, y: 73 } })
    return { nodes: cy.nodes().map(node => node.id()).sort(), edges: cy.edges().map(edge => edge.id()).sort(),
      positions: Object.fromEntries(cy.nodes().map(node => [node.id(), { ...node.position() }])), zoom: cy.zoom(), pan: { ...cy.pan() } }
  })
  for (let poll = 0; poll < 3; poll++) {
    fixture.graph.entities.reverse(); fixture.graph.relationships.reverse()
    fixture.graph.investigation.revision++
    const fetches = fixture.fetches
    await page.clock.runFor(15500)
    await expect.poll(() => fixture.fetches).toBeGreaterThan(fetches)
    const after = await host(page).evaluate(element => {
      const cy = (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy
      return { same: cy === (window as unknown as { stableWindowCore: Core }).stableWindowCore,
        nodes: cy.nodes().map(node => node.id()).sort(), edges: cy.edges().map(edge => edge.id()).sort(),
        positions: Object.fromEntries(cy.nodes().map(node => [node.id(), { ...node.position() }])), zoom: cy.zoom(), pan: { ...cy.pan() } }
    })
    expect(after.same).toBe(true)
    expect(after.nodes).toEqual(before.nodes); expect(after.edges).toEqual(before.edges)
    expect(after.positions).toEqual(before.positions); expect(after.zoom).toBe(before.zoom); expect(after.pan).toEqual(before.pan)
  }
})

test('live topology changes update nodes and links without moving retained nodes', async ({ page }) => {
  const fixture = await setup(page, fixtureGraph(8), true)
  await page.clock.install()
  await page.goto('/projects/graph-perf/network')
  await expect(host(page)).toHaveAttribute('data-graph-ready', 'true')
  await page.getByRole('button', { name: 'Stop layout', exact: true }).click()
  const before = await host(page).evaluate(element => {
    const cy = (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy
    Object.assign(window, { stableLiveCore: cy })
    cy.viewport({ zoom: .88, pan: { x: 38, y: 52 } })
    return { positions: Object.fromEntries(cy.nodes().map(node => [node.id(), { ...node.position() }])), zoom: cy.zoom(), pan: { ...cy.pan() } }
  })
  const added = { ...fixture.graph.entities[1], id: 'new-endpoint', kind: 'endpoint', label: 'New API', value: 'https://new-api.example.test/' }
  fixture.graph.entities.push(added)
  fixture.graph.relationships[0].target_id = added.id
  fixture.graph.relationships.push({ ...fixture.graph.relationships[0], id: 'new-link', source_id: 'node-2' })
  const refresh = async () => {
    const response = page.waitForResponse(response => new URL(response.url()).pathname.endsWith('/graph'))
    await page.clock.runFor(5500)
    await response
    await page.clock.runFor(500)
    await expect(host(page)).toHaveAttribute('data-graph-ready', 'true')
  }
  await refresh()
  fixture.graph.entities = fixture.graph.entities.filter(node => node.id !== 'node-1')
  fixture.graph.relationships = fixture.graph.relationships.filter(edge => edge.source_id !== 'node-1' && edge.target_id !== 'node-1')
  await refresh()
  const after = await host(page).evaluate(element => {
    const cy = (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy
    return { same: cy === (window as unknown as { stableLiveCore: Core }).stableLiveCore,
      positions: Object.fromEntries(cy.nodes().map(node => [node.id(), { ...node.position() }])), zoom: cy.zoom(), pan: { ...cy.pan() }, target: cy.$id('edge-0').data('target') }
  })
  expect(after.same).toBe(true); expect(after.zoom).toBe(before.zoom); expect(after.pan).toEqual(before.pan)
  expect(after.positions['new-endpoint']).toBeDefined(); expect(after.positions['node-1']).toBeUndefined()
  expect(after.target).toBe('new-endpoint')
  for (const [id, position] of Object.entries(before.positions)) if (id !== 'node-1') expect(after.positions[id]).toEqual(position)
})

test('all layout modes and rotated graphs separate long labels and nodes', async ({ page }) => {
  test.setTimeout(45000)
  const graph = fixtureGraph(32)
  for (const entity of graph.entities) entity.label = `very-long-hostname-${entity.id}.example.test\nsecond line`
  graph.investigation.preferences = { view: { labelPolicy: 'all' } }
  await setup(page, graph)
  await page.goto('/projects/graph-perf/network')
  await expect(host(page)).toHaveAttribute('data-layout-state', 'refined', { timeout: 20000 })
  await page.getByLabel('Network options').click()
  await page.getByRole('button', { name: 'Display & relationships', exact: true }).click()
  const layout = page.locator('.graph-display-popover').getByLabel('Graph layout', { exact: true })
  for (const mode of ['hierarchy', 'radial', 'concentric', 'timeline', 'force']) {
    await layout.selectOption(mode)
    await expect(host(page)).toHaveAttribute('data-layout-state', 'refined', { timeout: 10000 })
    expect(await overlapReport(page)).toEqual({ labels: 32, collisions: [] })
  }
  await page.getByLabel('Network options').click()
  await page.getByRole('button', { name: 'Rotate to landscape', exact: true }).click()
  await expect(host(page)).toHaveAttribute('data-layout-state', 'refined')
  expect(await overlapReport(page)).toEqual({ labels: 32, collisions: [] })
  await page.getByLabel('Network options').click()
  await page.getByLabel('Graph labels', { exact: true }).selectOption('none')
  await expect(host(page)).toHaveAttribute('data-graph-ready', 'true')
  expect(await overlapReport(page)).toEqual({ labels: 0, collisions: [] })
  await page.getByRole('button', { name: 'Auto layout', exact: true }).click()
  await expect(host(page)).toHaveAttribute('data-layout-state', 'refined')
  const hiddenPositions = await host(page).evaluate(element => (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy.nodes().map(node => node.position()))
  await page.getByLabel('Network options').click()
  await page.getByLabel('Graph labels', { exact: true }).selectOption('all')
  await expect(host(page)).toHaveAttribute('data-graph-ready', 'true')
  expect(await overlapReport(page)).toEqual({ labels: 32, collisions: [] })
  expect(await host(page).evaluate(element => (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy.nodes().map(node => node.position()))).toEqual(hiddenPositions)
  await page.getByLabel('Network options').click()
  const before = await host(page).evaluate(element => (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy.width())
  await page.setViewportSize({ width: 1450, height: 900 })
  await expect.poll(() => host(page).evaluate(element => (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy.width())).not.toBe(before)
})

test('the fast preview reserves label space before a worker responds', async ({ page }) => {
  const graph = fixtureGraph()
  graph.investigation.preferences = { view: { labelPolicy: 'all' } }
  await setup(page, graph, true)
  await page.goto('/projects/graph-perf/network')
  await expect(host(page)).toHaveAttribute('data-graph-ready', 'true', { timeout: 20000 })
  expect(await overlapReport(page)).toEqual({ labels: 350, collisions: [] })
})

test('smart labels avoid collisions after zoom, hover and selection without changing saved positions', async ({ page }) => {
  const graph = fixtureGraph(80)
  const positions = Object.fromEntries(graph.entities.map((entity, index) => [entity.id, { x: index % 10 * 90, y: Math.floor(index / 10) * 50 }]))
  graph.investigation.preferences = { positions }
  await setup(page, graph, true)
  await page.goto('/projects/graph-perf/network')
  await expect(host(page)).toHaveAttribute('data-graph-ready', 'true', { timeout: 20000 })
  await host(page).evaluate(element => {
    const cy = (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy
    cy.zoom(1.5); cy.pan({ x: 60, y: 60 }); cy.$id('node-12').select(); cy.$id('node-13').emit('mouseover')
  })
  await expect.poll(async () => (await overlapReport(page)).labels).toBeGreaterThan(1)
  await expect.poll(async () => (await overlapReport(page)).collisions).toEqual([])
  await host(page).evaluate(element => {
    const cy = (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy
    cy.$id('node-13').emit('mouseout'); cy.zoom(2); cy.pan({ x: -150, y: -80 })
  })
  await expect.poll(async () => (await overlapReport(page)).collisions).toEqual([])
  const actual = await host(page).evaluate(element => {
    const cy = (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy
    return Object.fromEntries(cy.nodes().map(node => [node.id(), node.position()]))
  })
  expect(actual).toEqual(positions)
  expect(await page.evaluate(() => (window as unknown as ProbeWindow).layoutWorkers)).toEqual([])
})

test('saved analyst positions load directly without starting a layout worker', async ({ page }) => {
  const graph = fixtureGraph(8)
  const positions = Object.fromEntries(graph.entities.map((entity, index) => [entity.id, { x: index * 70, y: index % 2 * 100 }]))
  graph.investigation.preferences = { positions }
  await setup(page, graph, true)
  await page.goto('/projects/graph-perf/network')
  await expect(host(page)).toHaveAttribute('data-layout-state', 'retained')
  await expect(host(page)).toHaveAttribute('data-node-count', '8')
  expect(await page.evaluate(() => (window as unknown as ProbeWindow).layoutWorkers)).toEqual([])
  const actual = await host(page).evaluate(element => {
    const cy = (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy
    return Object.fromEntries(cy.nodes().map(node => [node.id(), node.position()]))
  })
  expect(actual).toEqual(positions)
})

test('duplicate candidates stay paginated when many ports share the same value', async ({ page }) => {
  const graph = fixtureGraph(1000)
  for (const entity of graph.entities.slice(1)) { entity.kind = 'port'; entity.label = '443'; entity.value = '443' }
  await setup(page, graph, true)
  await page.goto('/projects/graph-perf/network')
  await expect(host(page)).toHaveAttribute('data-graph-ready', 'true')
  const point = await host(page).evaluate(element => {
    const cy = (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy, point = cy.nodes()[175].renderedPosition(), bounds = element.getBoundingClientRect()
    return { x: bounds.left + point.x, y: bounds.top + point.y }
  })
  await page.mouse.click(point.x, point.y)
  await expect(page.locator('.graph-selected-card > header b')).toHaveText('443')
  await expect(page.locator('.graph-identity-candidates > div:not(.graph-relationship-pages)')).toHaveCount(50)
  await page.getByRole('button', { name: 'Next duplicate candidates', exact: true }).click()
  await expect(page.locator('.graph-identity-candidates .graph-relationship-pages small')).toContainText('2 /')
  expect(await host(page).evaluate(element => element.getBoundingClientRect().height)).toBeLessThanOrEqual(page.viewportSize()!.height)
})

test('cursor magnifier follows the pointer, preserves the viewport and persists its controls', async ({ page }, testInfo) => {
  test.setTimeout(90000)
  const errors: string[] = []
  page.on('pageerror', error => errors.push(error.message))
  const graph = fixtureGraph(8)
  graph.investigation.preferences = { positions: Object.fromEntries(graph.entities.map((entity, i) => [entity.id, { x: i % 4 * 160, y: Math.floor(i / 4) * 120 }])) }
  const fixture = await setup(page, graph, true)
  await page.goto('/projects/graph-perf/network')
  await expect(host(page)).toHaveAttribute('data-graph-ready', 'true', { timeout: 20000 })
  await expect(page.locator('.graph-magnifier')).toBeHidden()
  const initial = await host(page).evaluate(element => {
    const cy = (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy
    cy.scratch('magnifier-test', true)
    return { positions: cy.nodes().map(n => ({ ...n.position() })), zoom: cy.zoom(), pan: { ...cy.pan() } }
  })
  await displayControls(page)
  const toggle = page.getByRole('checkbox', { name: 'Cursor magnifier', exact: true })
  await expect(toggle).not.toBeChecked()
  await expect(page.getByLabel('Magnifier zoom')).toBeDisabled()
  await toggle.check()
  await page.getByLabel('Magnifier zoom').selectOption('4')
  await page.getByRole('button', { name: 'Close display controls', exact: true }).click()
  const point = await host(page).evaluate(element => {
    const cy = (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy, node = cy.$id('node-5'), p = node.renderedPosition(), bounds = element.getBoundingClientRect()
    return { x: bounds.x + p.x * bounds.width / element.clientWidth, y: bounds.y + p.y * bounds.height / element.clientHeight, world: { ...node.position() } }
  })
  await page.mouse.move(point.x, point.y)
  const lens = page.locator('.graph-magnifier')
  await expect(lens).toBeVisible()
  await expect.poll(async () => Number(await lens.getAttribute('data-center-x'))).toBeCloseTo(point.world.x, 0)
  await expect.poll(async () => Number(await lens.getAttribute('data-center-y'))).toBeCloseTo(point.world.y, 0)
  await expect.poll(async () => Number(await lens.getAttribute('data-labels'))).toBeGreaterThan(0)
  expect(Number(await lens.getAttribute('data-zoom'))).toBeCloseTo(initial.zoom * 4)
  const centerPixel = await lens.locator('canvas').evaluate(canvas => {
    const data = canvas.getContext('2d')!.getImageData(Math.floor(canvas.width / 2), Math.floor(canvas.height / 2), 1, 1).data
    return [...data]
  })
  expect(centerPixel).toEqual([116, 199, 236, 255])
  await page.mouse.click(point.x, point.y)
  await expect(page.locator('.graph-selected-card > header b')).toHaveText('entity-5.example.test')
  const viewport = await host(page).boundingBox()
  for (const [x, y] of [[8, 8], [viewport!.width - 8, 8], [8, viewport!.height - 8], [viewport!.width - 8, viewport!.height - 8]]) {
    await page.mouse.move(viewport!.x + x, viewport!.y + y)
    await expect(lens).toBeVisible()
    await expect.poll(async () => {
      const bounds = await lens.boundingBox()
      return Boolean(bounds && bounds.x >= viewport!.x && bounds.y >= viewport!.y && bounds.x + bounds.width <= viewport!.x + viewport!.width + 1 && bounds.y + bounds.height <= viewport!.y + viewport!.height + 1)
    }).toBe(true)
  }
  await page.mouse.move(point.x, point.y)
  await expect(lens).toBeVisible()
  await page.screenshot({ path: testInfo.outputPath('cursor-magnifier.png') })
  const after = await host(page).evaluate(element => {
    const cy = (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy
    return { positions: cy.nodes().map(n => ({ ...n.position() })), zoom: cy.zoom(), pan: { ...cy.pan() }, sameCore: cy.scratch('magnifier-test') }
  })
  expect(after).toEqual({ ...initial, sameCore: true })
  await host(page).evaluate(element => {
    const cy = (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy
    cy.zoom({ level: cy.zoom() * 1.2, renderedPosition: cy.$id('node-5').renderedPosition() })
  })
  await expect.poll(async () => Number(await lens.getAttribute('data-zoom'))).toBeCloseTo(initial.zoom * 1.2 * 4)
  await host(page).evaluate((element, viewport) => (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy.viewport(viewport), { zoom: initial.zoom, pan: initial.pan })
  await expect.poll(async () => Number(await lens.getAttribute('data-zoom'))).toBeCloseTo(initial.zoom * 4)
  await page.mouse.down(); await page.mouse.move(point.x + 25, point.y + 20, { steps: 4 }); await page.mouse.up()
  await expect.poll(() => host(page).evaluate(element => (element as unknown as { _cyreg: { cy: Core } })._cyreg.cy.$id('node-5').position('x'))).toBeGreaterThan(point.world.x)
  await expect.poll(() => (fixture.graph.investigation.preferences.view as Record<string, unknown>)?.magnifierScale).toBe(4)
  await page.reload()
  await expect(host(page)).toHaveAttribute('data-graph-ready', 'true', { timeout: 20000 })
  await displayControls(page)
  await expect(toggle).toBeChecked()
  await expect(page.getByLabel('Magnifier zoom')).toHaveValue('4')
  await toggle.uncheck()
  await page.getByRole('button', { name: 'Close display controls', exact: true }).click()
  await page.mouse.move(point.x, point.y)
  await expect(lens).toBeHidden()
  await expect(page.locator('.graph-magnifier-source')).toBeHidden()
  await expect.poll(() => (fixture.graph.investigation.preferences.view as Record<string, unknown>)?.magnifierEnabled).toBe(false)
  expect(errors).toEqual([])
})

test('cursor magnifier stays bounded and responsive with 350 nodes and 1200 links', async ({ page }, testInfo) => {
  test.setTimeout(90000)
  const errors: string[] = []
  page.on('pageerror', error => errors.push(error.message))
  const graph = fixtureGraph(919, true)
  // Exercise the full displayed topology. Huge hidden API inventories are
  // covered separately by the 10k-input test rather than timing their parsing.
  const visible = new Set(graph.entities.slice(0, 350).map(entity => entity.id))
  graph.relationships = graph.relationships.filter(edge => visible.has(edge.source_id) && visible.has(edge.target_id)).slice(0, 1200)
  graph.investigation.preferences = { view: { magnifierEnabled: true, magnifierScale: 3 } }
  await setup(page, graph, true)
  await page.goto('/projects/graph-perf/network')
  await expect(host(page)).toHaveAttribute('data-graph-ready', 'true', { timeout: 20000 })
  await expect(host(page)).toHaveAttribute('data-edge-count', '1200')
  await page.getByRole('button', { name: 'Stop layout', exact: true }).click()
  await expect(page.getByRole('button', { name: 'Stop layout', exact: true })).toHaveCount(0)
  await page.evaluate(() => new Promise<void>(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))))
  const cdp = await page.context().newCDPSession(page)
  await cdp.send('Emulation.setCPUThrottlingRate', { rate: 4 })
  await page.evaluate(() => {
    const probe = (window as unknown as ProbeWindow).graphProbe
    probe.active = true; probe.last = performance.now(); probe.maxGap = 0; probe.ticks = 0; probe.slow = []
  })
  const bounds = (await host(page).boundingBox())!
  const lens = page.locator('.graph-magnifier')
  await lens.evaluate(element => {
    const values: number[] = []
    ;(window as unknown as { lensDrawTimes: number[] }).lensDrawTimes = values
    new MutationObserver(() => values.push(Number((element as HTMLElement).dataset.drawMs))).observe(element, { attributes: true, attributeFilter: ['data-draw-ms'] })
  })
  if (process.env.AWE_MAGNIFIER_PROFILE) { await cdp.send('Profiler.enable'); await cdp.send('Profiler.start') }
  for (const [x, y] of [[.5, .5], [.2, .2], [.7, .3], [.3, .7], [.65, .65], [.4, .4]]) {
    await page.mouse.move(bounds.x + bounds.width * x, bounds.y + bounds.height * y, { steps: 6 })
    await expect(lens).toBeVisible()
  }
  await expect.poll(async () => Number(await lens.getAttribute('data-frames'))).toBeGreaterThan(5)
  const probe = await page.evaluate(() => { const probe = (window as unknown as ProbeWindow).graphProbe; probe.active = false; return probe })
  const drawTimes = await page.evaluate(() => (window as unknown as { lensDrawTimes: number[] }).lensDrawTimes)
  if (process.env.AWE_MAGNIFIER_PROFILE) { const profile = await cdp.send('Profiler.stop'); await writeFile(testInfo.outputPath('magnifier-profile.json'), JSON.stringify(profile)) }
  await writeFile(testInfo.outputPath('magnifier-responsiveness.json'), JSON.stringify(probe))
  await writeFile(testInfo.outputPath('magnifier-draw-times.json'), JSON.stringify(drawTimes))
  // Match the page's existing 4x-CPU budget, including native hit-testing and
  // canvas painting. Check the magnifier's own frame cost separately.
  expect(probe.maxGap).toBeLessThan(2000)
  expect(Math.max(...drawTimes)).toBeLessThan(500)
  expect(Math.max(...drawTimes.slice(1))).toBeLessThan(150)
  const size = await lens.locator('canvas').evaluate(canvas => ({ width: canvas.width, height: canvas.height }))
  expect(size.width).toBeLessThanOrEqual(600); expect(size.height).toBeLessThanOrEqual(380)
  await expect(page.locator('.cytoscape-host')).toHaveCount(1)
  await page.mouse.move(bounds.x + bounds.width + 20, bounds.y + 150)
  await expect(lens).toBeHidden()
  const frames = await lens.getAttribute('data-frames')
  await page.waitForTimeout(150)
  expect(await lens.getAttribute('data-frames')).toBe(frames)
  expect(errors).toEqual([])
})
