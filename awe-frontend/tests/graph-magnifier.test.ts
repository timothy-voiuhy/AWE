import { describe, expect, it } from 'vitest'
import { magnifierPlacement, magnifierProjection, placeMagnifierLabels } from '../src/features/network/magnifierGeometry'
import { intersects } from '../src/features/network/graphSpacing'

describe('graph magnifier', () => {
  it('centres the world point under the cursor after pan and zoom at every magnification', () => {
    const world = { x: -235, y: 187 }, pan = { x: 725, y: -82 }
    for (const zoom of [.05, .8, 1.5, 4]) for (const scale of [2, 3, 4, 6]) {
      const pointer = { x: world.x * zoom + pan.x, y: world.y * zoom + pan.y }
      const view = magnifierProjection(pointer, pan, zoom, scale, 300, 190)
      expect(view.center.x).toBeCloseTo(world.x)
      expect(view.center.y).toBeCloseTo(world.y)
      expect(view.project(world).x).toBeCloseTo(150)
      expect(view.project(world).y).toBeCloseTo(95)
      expect(view.project({ x: view.bounds.x1, y: view.bounds.y1 }).x).toBeCloseTo(0)
      expect(view.project({ x: view.bounds.x2, y: view.bounds.y2 }).y).toBeCloseTo(190)
      expect(view.project({ x: world.x + 1, y: world.y }).x - 150).toBeCloseTo(zoom * scale)
    }
  })
  it('flips the rectangle at each edge and keeps it inside narrow hosts', () => {
    for (const [hostWidth, hostHeight, width, height] of [[728, 711, 302, 216], [320, 440, 302, 216], [180, 150, 168, 138]]) {
      for (const x of [1, hostWidth / 2, hostWidth - 1]) for (const y of [1, hostHeight / 2, hostHeight - 1]) {
        const position = magnifierPlacement({ x, y }, hostWidth, hostHeight, width, height)
        expect(position.x).toBeGreaterThanOrEqual(4)
        expect(position.y).toBeGreaterThanOrEqual(4)
        expect(position.x + width).toBeLessThanOrEqual(hostWidth - 4)
        expect(position.y + height).toBeLessThanOrEqual(hostHeight - 4)
      }
    }
  })
  it('keeps readable labels clear of nodes, other labels and the rectangle edges', () => {
    const nodes = Array.from({ length: 24 }, (_, i) => ({ id: String(i), x: 25 + (i % 6) * 50, y: 20 + Math.floor(i / 6) * 50, radiusX: 8, radiusY: 8, text: `host-${i}`, textWidth: 72, priority: i === 20 ? 2 : 1 }))
    const labels = placeMagnifierLabels(nodes, 300, 190)
    expect(labels.length).toBeGreaterThan(0)
    for (const label of labels) {
      expect(label.box.x1).toBeGreaterThanOrEqual(2)
      expect(label.box.x2).toBeLessThanOrEqual(298)
      expect(label.box.y1).toBeGreaterThanOrEqual(2)
      expect(label.box.y2).toBeLessThanOrEqual(188)
      for (const other of labels) if (label.id !== other.id) expect(intersects(label.box, other.box)).toBe(false)
      for (const node of nodes) if (label.id !== node.id) expect(intersects(label.box, { x1: node.x - 8, x2: node.x + 8, y1: node.y - 8, y2: node.y + 8 })).toBe(false)
    }
    expect(placeMagnifierLabels([{ ...nodes[0], text: '' }], 300, 190)).toEqual([])
  })
})
