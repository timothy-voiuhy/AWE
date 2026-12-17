import type { LayoutNode, Position } from './graphPerformance'

export type LabelSide = 'bottom' | 'top' | 'right' | 'left'
export type Rectangle = { x1: number; y1: number; x2: number; y2: number }
export const NODE_GAP = 12

// Reserve the full 120px ellipsis box, its border/padding and the selected-node
// border. This stays safe across fonts without measuring text on every frame.
export function nodeFootprint() {
  return { width: 136, height: 64, offsetY: 16 }
}

export function intersects(a: Rectangle, b: Rectangle, gap = 0) {
  return a.x1 < b.x2 + gap && a.x2 + gap > b.x1 && a.y1 < b.y2 + gap && a.y2 + gap > b.y1
}

/** Bounded numeric work, run in the layout worker. Relax collisions locally,
 * then finish with a deterministic sweep so even coincident points separate. */
export function separateNodes(nodes: LayoutNode[], positions: Record<string, Position>): Record<string, Position> {
  const { width, height, offsetY } = nodeFootprint()
  const w = width + NODE_GAP, h = height + NODE_GAP
  const points = nodes.map(node => ({ id: node.id, x: positions[node.id].x, y: positions[node.id].y + offsetY }))
  for (let pass = 0; pass < 24; pass++) {
    let collisions = 0
    for (let i = 0; i < points.length; i++) for (let j = i + 1; j < points.length; j++) {
      const a = points[i], b = points[j], dx = b.x - a.x, dy = b.y - a.y
      const overlapX = w - Math.abs(dx), overlapY = h - Math.abs(dy)
      if (overlapX <= 0 || overlapY <= 0) continue
      collisions++
      if (overlapX < overlapY) {
        const move = (overlapX + .01) / 2 * (dx < 0 ? -1 : 1)
        a.x -= move; b.x += move
      } else {
        const move = (overlapY + .01) / 2 * (dy < 0 ? -1 : 1)
        a.y -= move; b.y += move
      }
    }
    if (!collisions) break
  }
  // Ascending right/bottom boundaries make each sweep monotonic: shifting past
  // an obstacle cannot introduce a collision with an already passed obstacle.
  const byRight: typeof points = [], byBottom: typeof points = []
  for (const point of points) {
    let x = point.x, y = point.y
    for (const other of byRight) if (Math.abs(point.y - other.y) < h && Math.abs(x - other.x) < w) x = other.x + w + .01
    for (const other of byBottom) if (Math.abs(point.x - other.x) < w && Math.abs(y - other.y) < h) y = other.y + h + .01
    if (x - point.x < y - point.y) point.x = x
    else point.y = y
    byRight.push(point); byRight.sort((a, b) => a.x - b.x)
    byBottom.push(point); byBottom.sort((a, b) => a.y - b.y)
  }
  return Object.fromEntries(points.map(point => [point.id, { x: point.x, y: point.y - offsetY }]))
}

export function labelRectangle(node: LayoutNode & Position, side: LabelSide): Rectangle {
  const radius = node.kind === 'target' || node.kind === 'service' ? 12 : 10
  const start = radius + 2
  if (side === 'bottom') return { x1: node.x - 68, x2: node.x + 68, y1: node.y + start, y2: node.y + start + 28 }
  if (side === 'top') return { x1: node.x - 68, x2: node.x + 68, y1: node.y - start - 28, y2: node.y - start }
  if (side === 'right') return { x1: node.x + start, x2: node.x + start + 136, y1: node.y - 14, y2: node.y + 14 }
  return { x1: node.x - start - 136, x2: node.x - start, y1: node.y - 14, y2: node.y + 14 }
}

export type LabelCandidate = LayoutNode & Position & { priority: number; eligible: boolean }

/** Smart labels try four sides, prioritising hover, selection and the root.
 * Manual positions are never changed. Hidden labels remain in the inspector. */
export function collisionFreeLabels(nodes: LabelCandidate[], zoom: number, viewport: Rectangle): Map<string, LabelSide> {
  const gap = 2 / Math.max(zoom, .01)
  const bodies = nodes.map(node => ({ id: node.id, x1: node.x - 16, x2: node.x + 16, y1: node.y - 16, y2: node.y + 16 }))
  const placed: Rectangle[] = [], visible = new Map<string, LabelSide>()
  for (const node of nodes.filter(node => node.eligible).sort((a, b) => b.priority - a.priority)) {
    for (const side of ['bottom', 'top', 'right', 'left'] as const) {
      const box = labelRectangle(node, side)
      if (!intersects(box, viewport)) continue
      if (bodies.some(body => body.id !== node.id && intersects(box, body, gap))) continue
      if (placed.some(other => intersects(box, other, gap))) continue
      visible.set(node.id, side); placed.push(box); break
    }
  }
  return visible
}
