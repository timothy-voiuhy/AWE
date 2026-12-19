import { afterEach, describe, expect, it, vi } from 'vitest'
import { boundedRelationships, graphRenderSignatures, LAYOUT_TIMEOUT_MS, MAX_RENDER_EDGES, previewPositions, stableNodeWindow, validPosition, type LayoutRequest, type LayoutResult } from '../src/features/network/graphPerformance'
import { startGraphLayout } from '../src/features/network/graphLayout'
import type { GraphEntity, GraphRelationship } from '../src/api/client'

function edge(id: number, source: number, target: number): GraphRelationship {
  return { id: `e${id}`, source_id: `n${source}`, target_id: `n${target}`, kind: 'linked', label: '', data: {}, source: 'derived', confidence: 1, provenance: [] }
}
describe('bounded graph views', () => {
  it('retains connecting links after dense parallel edges, plus preferred paths', () => {
    const nodes = new Set(Array.from({ length: 350 }, (_, index) => `n${index}`))
    const edges = Array.from({ length: 10000 }, (_, index) => edge(index, 0, 1))
    for (let i = 2; i < 350; i++) edges.push(edge(edges.length, 0, i))
    const path = edges[5000]
    const view = boundedRelationships(edges, nodes, [path.id])
    expect(view.edges).toHaveLength(MAX_RENDER_EDGES)
    expect(view.edges[0]).toBe(path)
    expect(view.total).toBe(edges.length)
    expect(new Set(view.edges.flatMap(e => [e.source_id, e.target_id])).size).toBe(350)
    expect(new Set(view.edges.map(e => e.id)).size).toBe(MAX_RENDER_EDGES)
  })
  it('excludes dangling edges and supports empty or disconnected views', () => {
    expect(boundedRelationships([edge(0, 0, 1)], new Set(['n0'])).total).toBe(0)
    expect(boundedRelationships([], new Set()).edges).toEqual([])
    expect(boundedRelationships([edge(0, 0, 0)], new Set(['n0'])).edges).toHaveLength(1)
  })
  it('keeps the rendered window and bounded links through activity reordering', () => {
    const nodes = Array.from({ length: 500 }, (_, i) => ({ id: `n${i}`, kind: i ? 'observation' : 'service', label: `Node ${i}` } as GraphEntity))
    const initial = stableNodeWindow(nodes, [])
    const reordered = stableNodeWindow([...nodes].reverse(), initial.map(node => node.id))
    expect(new Set(reordered.map(node => node.id))).toEqual(new Set(initial.map(node => node.id)))
    const selected = stableNodeWindow(nodes, reordered.map(node => node.id), 'n499')
    expect(selected).toHaveLength(350)
    expect(selected.map(node => node.id)).toEqual(expect.arrayContaining(['n0', 'n499']))
    const edges = Array.from({ length: 3000 }, (_, i) => edge(i, 0, i % 20 + 1))
    const ids = new Set(nodes.map(node => node.id)), first = boundedRelationships(edges, ids)
    const next = boundedRelationships([...edges].reverse(), ids, [], MAX_RENDER_EDGES, first.edges.map(edge => edge.id))
    expect(new Set(next.edges.map(edge => edge.id))).toEqual(new Set(first.edges.map(edge => edge.id)))
    const extra = edge(3001, 0, 499)
    expect(boundedRelationships([extra, ...edges], ids, [], MAX_RENDER_EDGES, first.edges.map(edge => edge.id)).edges).toContain(extra)
  })
  it('ignores metadata and order while detecting changes to displayed fields', () => {
    const nodes = [{ id: 'n0', kind: 'service', label: 'Service', source: 'derived', data: {} }, { id: 'n1', kind: 'endpoint', label: '/a|b:c', source: 'derived', data: {} }] as GraphEntity[]
    const links = [edge(1, 0, 1), edge(2, 1, 0)]
    const before = graphRenderSignatures(nodes, links)
    expect(graphRenderSignatures([...nodes].reverse().map(node => ({ ...node, data: { last_seen: 'new' } })), [...links].reverse())).toEqual(before)
    expect(graphRenderSignatures([nodes[0], { ...nodes[1], label: '/changed' }], links).nodes).not.toBe(before.nodes)
    expect(graphRenderSignatures(nodes, [{ ...links[0], target_id: 'n0' }, links[1]]).edges).not.toBe(before.edges)
  })
  it('uses deterministic finite positions without overlapping 10,000 nodes', () => {
    const nodes = Array.from({ length: 10000 }, (_, i) => ({ id: `n${i}`, kind: 'subdomain' }))
    const positions = previewPositions(nodes, 'force', 'portrait')
    expect(new Set(Object.values(positions).map(p => `${p.x},${p.y}`)).size).toBe(nodes.length)
    expect(Object.values(positions).every(validPosition)).toBe(true)
    expect(previewPositions(nodes, 'force', 'portrait')).toEqual(positions)
    expect(previewPositions([], 'force', 'portrait')).toEqual({})
    expect(validPosition({ x: NaN, y: 0 })).toBe(false)
    expect(validPosition({ x: Infinity, y: 0 })).toBe(false)
    expect(validPosition({ x: 0, y: 2e10 })).toBe(false)
  })
})

class FakeWorker {
  static instances: FakeWorker[] = []
  onmessage?: (event: MessageEvent<LayoutResult>) => void
  onerror?: () => void
  onmessageerror?: () => void
  terminate = vi.fn()
  postMessage = vi.fn()
  constructor() { FakeWorker.instances.push(this) }
}
const request: LayoutRequest = { nodes: [{ id: 'root', kind: 'target', x: 0, y: 0 }], edges: [], mode: 'force', orientation: 'portrait' }
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); FakeWorker.instances = [] })
describe('layout worker lifecycle', () => {
  it('terminates stalled work at a hard deadline and ignores late results', () => {
    vi.useFakeTimers(); vi.stubGlobal('Worker', FakeWorker)
    const done = vi.fn(), fallback = vi.fn()
    startGraphLayout(request, done, fallback)
    const worker = FakeWorker.instances[0]
    vi.advanceTimersByTime(LAYOUT_TIMEOUT_MS)
    expect(worker.terminate).toHaveBeenCalledOnce()
    expect(fallback).toHaveBeenCalledOnce()
    worker.onmessage?.({ data: { positions: {} } } as MessageEvent<LayoutResult>)
    expect(done).not.toHaveBeenCalled()
  })
  it('cancels obsolete jobs and keeps successful results from triggering timeout', () => {
    vi.useFakeTimers(); vi.stubGlobal('Worker', FakeWorker)
    const done = vi.fn(), fallback = vi.fn(), cancel = startGraphLayout(request, done, fallback)
    cancel()
    FakeWorker.instances[0].onmessage?.({ data: { positions: {} } } as MessageEvent<LayoutResult>)
    vi.advanceTimersByTime(LAYOUT_TIMEOUT_MS)
    expect(done).not.toHaveBeenCalled(); expect(fallback).not.toHaveBeenCalled()
    startGraphLayout(request, done, fallback)
    FakeWorker.instances[1].onmessage?.({ data: { positions: { root: { x: 0, y: 1 } } } } as MessageEvent<LayoutResult>)
    vi.advanceTimersByTime(LAYOUT_TIMEOUT_MS)
    expect(done).toHaveBeenCalledOnce(); expect(fallback).not.toHaveBeenCalled()
  })
  it('keeps the preview if worker creation is unavailable', () => {
    vi.stubGlobal('Worker', class { constructor() { throw Error('Unavailable') } })
    const fallback = vi.fn()
    startGraphLayout(request, vi.fn(), fallback)
    expect(fallback).toHaveBeenCalledOnce()
  })
})
