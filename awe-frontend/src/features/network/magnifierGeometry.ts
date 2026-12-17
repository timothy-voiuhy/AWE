import type { Position } from './graphPerformance'
import { intersects, type Rectangle } from './graphSpacing'

export const MAGNIFIER_SCALES = [2, 3, 4, 6] as const

export function magnifierProjection(pointer: Position, pan: Position, zoom: number, scale: number, width: number, height: number) {
  const center = { x: (pointer.x - pan.x) / zoom, y: (pointer.y - pan.y) / zoom }
  const lensZoom = zoom * scale
  const project = (point: Position) => ({ x: width / 2 + (point.x - center.x) * lensZoom, y: height / 2 + (point.y - center.y) * lensZoom })
  return { center, zoom: lensZoom, project, bounds: { x1: center.x - width / (2 * lensZoom), x2: center.x + width / (2 * lensZoom), y1: center.y - height / (2 * lensZoom), y2: center.y + height / (2 * lensZoom) } }
}

/** Prefer an offset rectangle, flip at the edges, then keep it inside the host. */
export function magnifierPlacement(pointer: Position, hostWidth: number, hostHeight: number, width: number, height: number) {
  return {
    x: Math.max(4, Math.min(hostWidth - width - 4, pointer.x + 20 + width <= hostWidth - 4 ? pointer.x + 20 : pointer.x - width - 20)),
    y: Math.max(4, Math.min(hostHeight - height - 4, pointer.y + 20 + height <= hostHeight - 4 ? pointer.y + 20 : pointer.y - height - 20)),
  }
}

export type MagnifierLabel = Position & { id: string; radiusX: number; radiusY: number; priority: number; text: string; textWidth: number }
export type PlacedMagnifierLabel = MagnifierLabel & { box: Rectangle }

/** Screen-space labels stay readable even when the overview is zoomed out. */
export function placeMagnifierLabels(nodes: MagnifierLabel[], width: number, height: number): PlacedMagnifierLabel[] {
  const viewport = { x1: 2, y1: 2, x2: width - 2, y2: height - 2 }
  const bodies = nodes.map(node => ({ id: node.id, x1: node.x - node.radiusX - 2, x2: node.x + node.radiusX + 2, y1: node.y - node.radiusY - 2, y2: node.y + node.radiusY + 2 }))
  const placed: PlacedMagnifierLabel[] = []
  const ordered = [...nodes].sort((a, b) => b.priority - a.priority || Math.hypot(a.x - width / 2, a.y - height / 2) - Math.hypot(b.x - width / 2, b.y - height / 2))
  for (const node of ordered) {
    if (!node.text) continue
    const w = node.textWidth + 8, h = 20, dx = node.radiusX + 5, dy = node.radiusY + 5
    const candidates: Rectangle[] = [
      { x1: node.x - w / 2, x2: node.x + w / 2, y1: node.y + dy, y2: node.y + dy + h },
      { x1: node.x - w / 2, x2: node.x + w / 2, y1: node.y - dy - h, y2: node.y - dy },
      { x1: node.x + dx, x2: node.x + dx + w, y1: node.y - h / 2, y2: node.y + h / 2 },
      { x1: node.x - dx - w, x2: node.x - dx, y1: node.y - h / 2, y2: node.y + h / 2 },
    ]
    const box = candidates.find(box => box.x1 >= viewport.x1 && box.x2 <= viewport.x2 && box.y1 >= viewport.y1 && box.y2 <= viewport.y2
      && !bodies.some(body => body.id !== node.id && intersects(box, body, 2)) && !placed.some(other => intersects(box, other.box, 2)))
    if (box) placed.push({ ...node, box })
  }
  return placed
}
