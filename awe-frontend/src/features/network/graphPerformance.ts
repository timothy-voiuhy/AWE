import type { GraphEntity, GraphRelationship } from '../../api/client'
import { nodeFootprint, NODE_GAP } from './graphSpacing'

export const MAX_RENDER_NODES = 350
export const MAX_RENDER_EDGES = 1200
export const LAYOUT_TIMEOUT_MS = 5000
export type LayoutMode = 'force' | 'hierarchy' | 'radial' | 'concentric' | 'timeline'
export type Position = { x: number; y: number }
export interface LayoutNode { id: string; kind: string; x?: number; y?: number }
export interface LayoutEdge { id: string; source: string; target: string }
export interface LayoutRequest {
  nodes: Array<LayoutNode & Position>
  edges: LayoutEdge[]
  mode: LayoutMode
  orientation: 'portrait' | 'landscape'
}
export interface LayoutResult { positions: Record<string, Position>; error?: string }

/** Keep a spanning forest before filling the edge budget, so dense pairs cannot
 * crowd all the connecting edges out of an otherwise disconnected overview. */
export function boundedRelationships(edges: GraphRelationship[], nodeIds: Set<string>, preferredIds: string[] = [], limit = MAX_RENDER_EDGES, retainedIds: string[] = []) {
  const preferred = new Set(preferredIds), parent = new Map([...nodeIds].map(id => [id, id]))
  const find = (id: string): string => {
    let root = id
    while (parent.get(root) !== root) root = parent.get(root)!
    while (id !== root) { const next = parent.get(id)!; parent.set(id, root); id = next }
    return root
  }
  const selected: GraphRelationship[] = [], extras: GraphRelationship[] = [], used = new Set<string>()
  const eligible = (edge: GraphRelationship) => nodeIds.has(edge.source_id) && nodeIds.has(edge.target_id)
  const add = (edge: GraphRelationship) => {
    if (selected.length >= limit || used.has(edge.id)) return
    used.add(edge.id); selected.push(edge)
    const a = find(edge.source_id), b = find(edge.target_id)
    if (a !== b) parent.set(a, b)
  }
  const byId = new Map<string, GraphRelationship>()
  if (retainedIds.length) {
    const wanted = new Set(retainedIds)
    for (const edge of edges) if (wanted.has(edge.id)) byId.set(edge.id, edge)
  }
  const retained = retainedIds.map(id => byId.get(id)).filter((edge): edge is GraphRelationship => !!edge && eligible(edge))
  for (const edge of edges) if (preferred.has(edge.id) && eligible(edge)) add(edge)
  // Keep the previous forest and links when the server only changes row order.
  // New nodes still get connecting edges before old redundant links fill the cap.
  for (const edge of retained) if (find(edge.source_id) !== find(edge.target_id)) add(edge)
  let total = 0
  for (const edge of edges) {
    if (!eligible(edge)) continue
    total++
    if (used.has(edge.id)) continue
    if (find(edge.source_id) !== find(edge.target_id)) add(edge)
    else if (extras.length < limit) extras.push(edge)
  }
  for (const edge of retained) add(edge)
  for (const edge of extras) add(edge)
  return { edges: selected, total, omitted: total - selected.length }
}

/** A live overview retains its window instead of replacing nodes when activity
 * reorders the inventory. Explicit selection can bring another node into view. */
export function stableNodeWindow(nodes: GraphEntity[], previousIds: string[], selectedId = '', limit = MAX_RENDER_NODES): GraphEntity[] {
  if (nodes.length <= limit) return nodes
  const byId = new Map(nodes.map(node => [node.id, node]))
  const root = nodes.find(node => node.kind === 'target' || node.kind === 'service')
  const ids = new Set<string>()
  for (const id of [root?.id, selectedId, ...previousIds]) if (id && byId.has(id) && ids.size < limit) ids.add(id)
  for (const node of nodes) { if (ids.size >= limit) break; ids.add(node.id) }
  return nodes.filter(node => ids.has(node.id))
}

export const nodeRenderData = (entity: GraphEntity) => ({ id: entity.id, label: entity.label.slice(0, 300).replace(/\s+/g, ' '), kind: entity.kind, source: entity.source })
export const edgeRenderData = (edge: GraphRelationship) => ({ id: edge.id, source: edge.source_id, target: edge.target_id, label: (edge.label || edge.kind).slice(0, 200), kind: edge.kind })

/** Only visible fields affect the canvas; IDs make signatures independent of
 * activity ordering. JSON tuples avoid collisions from separators in labels. */
export function graphRenderSignatures(nodes: GraphEntity[], edges: GraphRelationship[]) {
  const byId = (a: { id: string }, b: { id: string }) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0
  return {
    nodes: JSON.stringify(nodes.map(nodeRenderData).sort(byId)),
    edges: JSON.stringify(edges.map(edgeRenderData).sort(byId)),
  }
}

/** Linear-time, non-overlapping first paint. No physics or DOM measurements. */
export function previewPositions(nodes: LayoutNode[], mode: LayoutMode, orientation: 'portrait' | 'landscape'): Record<string, Position> {
  const positions: Record<string, Position> = Object.create(null)
  const columns = Math.max(1, Math.ceil(Math.sqrt(nodes.length * (orientation === 'landscape' ? 1.7 : .75))))
  const footprint = nodeFootprint(), stepX = footprint.width + NODE_GAP, stepY = footprint.height + NODE_GAP
  nodes.forEach((node, index) => {
    positions[node.id] = mode === 'timeline' ? { x: index * stepX, y: 0 }
      : { x: (index % columns) * stepX, y: Math.floor(index / columns) * stepY }
  })
  return positions
}

export function validPosition(value: unknown): value is Position {
  if (!value || typeof value !== 'object') return false
  const point = value as Position
  return Number.isFinite(point.x) && Number.isFinite(point.y) && Math.abs(point.x) < 1e9 && Math.abs(point.y) < 1e9
}
