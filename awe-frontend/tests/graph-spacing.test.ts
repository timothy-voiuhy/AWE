import { describe, expect, it } from 'vitest'
import { previewPositions, validPosition, type LayoutNode, type Position } from '../src/features/network/graphPerformance'
import { collisionFreeLabels, intersects, labelRectangle, nodeFootprint, separateNodes, type LabelCandidate } from '../src/features/network/graphSpacing'

const nodes = (count: number): LayoutNode[] => Array.from({ length: count }, (_, i) => ({ id: `n${i}`, kind: i ? 'subdomain' : 'target' }))
const viewport = { x1: -10000, y1: -10000, x2: 10000, y2: 10000 }

function expectSeparated(positions: Record<string, Position>) {
  const { width, height, offsetY } = nodeFootprint()
  const boxes = Object.values(positions).map(p => ({ x1: p.x - width / 2, x2: p.x + width / 2, y1: p.y + offsetY - height / 2, y2: p.y + offsetY + height / 2 }))
  expect(Object.values(positions).every(validPosition)).toBe(true)
  let overlaps = 0
  for (let i = 0; i < boxes.length; i++) for (let j = i + 1; j < boxes.length; j++) if (intersects(boxes[i], boxes[j])) overlaps++
  expect(overlaps).toBe(0)
}

describe('node and label spacing', () => {
  it('reserves label boxes in every preview mode and orientation', () => {
    for (const mode of ['force', 'hierarchy', 'radial', 'concentric', 'timeline'] as const) for (const orientation of ['portrait', 'landscape'] as const) {
      expectSeparated(previewPositions(nodes(350), mode, orientation))
    }
  })
  it('separates 350 coincident nodes and labels deterministically without mutating input', () => {
    const graph = nodes(350), input = Object.fromEntries(graph.map(n => [n.id, { x: -230, y: 140 }]))
    const before = structuredClone(input), result = separateNodes(graph, input)
    expectSeparated(result)
    expect(separateNodes(graph, input)).toEqual(result)
    expect(input).toEqual(before)
  })
  it('resolves dense irregular clusters and preserves already separated positions', () => {
    const graph = nodes(350)
    const positions = Object.fromEntries(graph.map((n, i) => [n.id, { x: Math.sin(i * 13) * 800, y: Math.cos(i * 17) * 300 }]))
    expectSeparated(separateNodes(graph, positions))
    const preview = previewPositions(graph, 'force', 'portrait')
    expect(separateNodes(graph, preview)).toEqual(preview)
    expect(separateNodes([], {})).toEqual({})
    expect(separateNodes(graph.slice(0, 1), { n0: { x: 12, y: 34 } })).toEqual({ n0: { x: 12, y: 34 } })
  })
})

function candidate(id: string, x: number, y: number, priority = 0): LabelCandidate {
  return { id, x, y, kind: 'subdomain', priority, eligible: true }
}

describe('smart label placement', () => {
  it('gives hover/selection priority and tries another side when the bottom is blocked', () => {
    const graph = [candidate('ordinary', 100, 0), candidate('hovered', 0, 0, 3), { ...candidate('blocker', 0, 45), eligible: false }]
    const result = collisionFreeLabels(graph, 2, viewport)
    expect(result.get('hovered')).toBe('top')
    expect(result.get('ordinary')).not.toBe('top')
    const labels = [...result].map(([id, side]) => labelRectangle(graph.find(n => n.id === id)!, side))
    for (let i = 0; i < labels.length; i++) for (let j = i + 1; j < labels.length; j++) expect(intersects(labels[i], labels[j], 1)).toBe(false)
    expect(collisionFreeLabels(graph.slice(0, 2), 2, viewport).get('hovered')).toBe('bottom')
    expect(collisionFreeLabels(graph.slice(0, 2), 2, viewport).get('ordinary')).toBe('top')
  })
  it('avoids every other node body and label in a manually arranged dense graph', () => {
    const graph = nodes(350).map((n, i) => ({ ...n, x: i % 25 * 38, y: Math.floor(i / 25) * 43, priority: i % 3, eligible: true }))
    const result = collisionFreeLabels(graph, 1.5, viewport)
    expect(result.size).toBeGreaterThan(0)
    expect(result.size).toBeLessThan(graph.length)
    const labels = [...result].map(([id, side]) => ({ id, ...labelRectangle(graph.find(n => n.id === id)!, side) }))
    for (const label of labels) for (const node of graph) if (label.id !== node.id) expect(intersects(label, { x1: node.x - 16, x2: node.x + 16, y1: node.y - 16, y2: node.y + 16 })).toBe(false)
    for (let i = 0; i < labels.length; i++) for (let j = i + 1; j < labels.length; j++) expect(intersects(labels[i], labels[j])).toBe(false)
  })
  it('skips ineligible and offscreen labels and uses pixel gaps when zoomed out', () => {
    expect(collisionFreeLabels([{ ...candidate('hidden', 0, 0), eligible: false }, candidate('outside', 20000, 0)], .2, viewport).size).toBe(0)
    const graph = [candidate('a', 0, 0), candidate('b', 140, 0)]
    const result = collisionFreeLabels(graph, .2, viewport)
    expect(result.get('a')).toBe('bottom')
    expect(result.get('b')).toBe('top')
  })
})
