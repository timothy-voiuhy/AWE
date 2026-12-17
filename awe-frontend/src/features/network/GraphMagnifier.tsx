import { useEffect, useRef, type RefObject } from 'react'
import type { Core, EdgeSingular, EventObject, NodeSingular } from 'cytoscape'
import { validPosition, type Position } from './graphPerformance'
import { intersects, type Rectangle } from './graphSpacing'
import { magnifierPlacement, magnifierProjection, placeMagnifierLabels, type MagnifierLabel } from './magnifierGeometry'

type LensNode = Position & { id: string; kind: string; label: string; color: string; border: string; borderWidth: number; width: number; height: number; selected: boolean }
type LensEdge = { id: string; points: Position[]; curved: boolean; color: string; width: number; opacity: number; arrow: boolean; bounds: Rectangle }
type Scene = { nodes: Map<string, LensNode>; edges: Map<string, LensEdge>; background: string; text: string; accent: string }

function readNode(node: NodeSingular): LensNode {
  return {
    id: node.id(), kind: String(node.data('kind')), ...node.position(), label: String(node.data('label') || ''),
    color: String(node.style('background-color')), border: String(node.style('border-color')), borderWidth: Number(node.style('border-width').replace('px', '')) || 0,
    width: node.width(), height: node.height(), selected: node.selected(),
  }
}

function readEdge(edge: EdgeSingular): LensEdge {
    const curve = String(edge.style('curve-style'))
    const curved = curve.includes('bezier')
    const bends = curved ? edge.controlPoints() : ['segments', 'taxi'].includes(curve) ? edge.segmentPoints() : []
    const start = curve === 'haystack' ? edge.source().position() : edge.sourceEndpoint(), end = curve === 'haystack' ? edge.target().position() : edge.targetEndpoint()
    const points = [validPosition(start) ? start : { ...edge.source().position() }, ...(bends || []).filter(validPosition), validPosition(end) ? end : { ...edge.target().position() }]
    return { id: edge.id(), points, curved, color: String(edge.style('line-color')), width: Number(edge.style('width').replace('px', '')) || 1,
      opacity: Number(edge.style('opacity')), arrow: edge.style('target-arrow-shape') !== 'none',
      bounds: { x1: Math.min(...points.map(p => p.x)), x2: Math.max(...points.map(p => p.x)), y1: Math.min(...points.map(p => p.y)), y2: Math.max(...points.map(p => p.y)) } }
}

function readScene(graph: Core): Scene {
  const theme = getComputedStyle(document.documentElement)
  const nodes = new Map(graph.nodes().filter(node => node.visible()).nodes().map(node => [node.id(), readNode(node)] as const))
  const edges = new Map(graph.edges().filter(edge => edge.visible()).edges().map(edge => [edge.id(), readEdge(edge)] as const))
  return { nodes, edges, background: theme.getPropertyValue('--awe-bg').trim() || '#11111b', text: theme.getPropertyValue('--awe-text').trim() || '#cdd6f4', accent: theme.getPropertyValue('--awe-accent').trim() || '#89b4fa' }
}

function drawEdge(context: CanvasRenderingContext2D, edge: LensEdge, project: (point: Position) => Position, zoom: number) {
  const points = edge.points.map(project), start = points[0], end = points[points.length - 1]
  context.beginPath(); context.moveTo(start.x, start.y)
  if (edge.curved && points.length > 2) {
    for (let i = 1; i < points.length - 1; i++) {
      const control = points[i], next = points[i + 1]
      const target = i === points.length - 2 ? end : { x: (control.x + next.x) / 2, y: (control.y + next.y) / 2 }
      context.quadraticCurveTo(control.x, control.y, target.x, target.y)
    }
  } else for (const point of points.slice(1)) context.lineTo(point.x, point.y)
  context.strokeStyle = edge.color; context.lineWidth = Math.max(.5, edge.width * zoom); context.globalAlpha = edge.opacity; context.stroke()
  if (edge.arrow) {
    const before = points[points.length - 2], angle = Math.atan2(end.y - before.y, end.x - before.x), size = Math.max(4, Math.min(12, 5 * zoom))
    context.beginPath(); context.moveTo(end.x, end.y)
    context.lineTo(end.x - size * Math.cos(angle - .45), end.y - size * Math.sin(angle - .45))
    context.lineTo(end.x - size * Math.cos(angle + .45), end.y - size * Math.sin(angle + .45))
    context.closePath(); context.fillStyle = edge.color; context.fill()
  }
  context.globalAlpha = 1
}

/** A small independent vector canvas; pointer movement never rebuilds the graph,
 * changes its viewport/styles or creates a second Cytoscape instance. */
export function GraphMagnifier({ enabled, scale, graph, hostRef, fontFamily, hideLabels }: {
  enabled: boolean; scale: number; graph: Core | null; hostRef: RefObject<HTMLDivElement | null>; fontFamily: string; hideLabels: boolean
}) {
  const lensRef = useRef<HTMLDivElement>(null), canvasRef = useRef<HTMLCanvasElement>(null), sourceRef = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const host = hostRef.current, lens = lensRef.current, canvas = canvasRef.current, source = sourceRef.current
    if (!enabled || !graph || graph.destroyed() || !host || !lens || !canvas || !source) return
    const context = canvas.getContext('2d')
    if (!context) return
    let pointer: Position | null = null, frame = 0, timer = 0, lastDraw = 0, interval = 1000 / 30, dirty = true, scene: Scene | undefined
    const changedStyles = new Set<string>()
    const textCache = new Map<string, { text: string; width: number }>()
    const hide = () => { pointer = null; lens.hidden = true; source.hidden = true; cancelAnimationFrame(frame); frame = 0; window.clearTimeout(timer); timer = 0 }
    const text = (value: string) => {
      const cached = textCache.get(value)
      if (cached) return cached
      let shortened = value
      if (context.measureText(value).width > 140) {
        let lo = 0, hi = value.length
        while (lo < hi) {
          const mid = Math.ceil((lo + hi) / 2)
          if (context.measureText(value.slice(0, mid) + '…').width <= 140) lo = mid
          else hi = mid - 1
        }
        shortened = value.slice(0, lo) + '…'
      }
      const result = { text: shortened, width: context.measureText(shortened).width }
      textCache.set(value, result); return result
    }
    const draw = () => {
      frame = 0
      if (!pointer || graph.destroyed() || host.dataset.graphReady !== 'true') return
      if (!graph.nodes().length) { hide(); return }
      const started = performance.now(), rect = host.getBoundingClientRect(), hostWidth = host.clientWidth, hostHeight = host.clientHeight
      const point = { x: (pointer.x - rect.left) * hostWidth / rect.width, y: (pointer.y - rect.top) * hostHeight / rect.height }
      if (!rect.width || !rect.height || hostWidth < 160 || hostHeight < 140 || point.x < 0 || point.y < 0 || point.x > hostWidth || point.y > hostHeight) { hide(); return }
      const width = Math.min(300, hostWidth - 12), height = Math.min(190, hostHeight - 38), dpr = Math.min(window.devicePixelRatio || 1, 2)
      const placement = magnifierPlacement(point, hostWidth, hostHeight, width + 2, height + 26)
      const view = magnifierProjection(point, graph.pan(), graph.zoom(), scale, width, height)
      if (dirty || !scene) { scene = readScene(graph); dirty = false; changedStyles.clear(); textCache.clear() }
      else if (changedStyles.size) {
        const theme = getComputedStyle(document.documentElement)
        scene.background = theme.getPropertyValue('--awe-bg').trim() || '#11111b'
        scene.text = theme.getPropertyValue('--awe-text').trim() || '#cdd6f4'
        scene.accent = theme.getPropertyValue('--awe-accent').trim() || '#89b4fa'
        // Hover normally changes one edge or node. Re-reading the entire graph
        // on every hover defeats caching even though no geometry moved.
        for (const id of changedStyles) {
          const element = graph.$id(id) as NodeSingular | EdgeSingular
          if (element.isNode()) {
            if (element.visible()) scene.nodes.set(id, readNode(element.nodes()[0]))
            else scene.nodes.delete(id)
          } else if (element.isEdge()) {
            if (element.visible()) scene.edges.set(id, readEdge(element.edges()[0]))
            else scene.edges.delete(id)
          }
        }
        changedStyles.clear()
      }
      if (canvas.width !== Math.round(width * dpr) || canvas.height !== Math.round(height * dpr)) { canvas.width = Math.round(width * dpr); canvas.height = Math.round(height * dpr) }
      lens.style.transform = `translate(${placement.x}px, ${placement.y}px)`; lens.style.width = `${width + 2}px`
      canvas.style.width = `${width}px`; canvas.style.height = `${height}px`
      source.style.width = `${width / scale}px`; source.style.height = `${height / scale}px`
      source.style.transform = `translate(${point.x - width / (2 * scale)}px, ${point.y - height / (2 * scale)}px)`
      context.setTransform(dpr, 0, 0, dpr, 0, 0); context.clearRect(0, 0, width, height)
      context.fillStyle = scene.background; context.fillRect(0, 0, width, height)
      const padded = { x1: view.bounds.x1 - 2, x2: view.bounds.x2 + 2, y1: view.bounds.y1 - 2, y2: view.bounds.y2 + 2 }
      for (const edge of scene.edges.values()) if (intersects(edge.bounds, padded)) drawEdge(context, edge, view.project, view.zoom)
      const candidates: MagnifierLabel[] = []
      for (const node of scene.nodes.values()) {
        const center = view.project(node), rx = node.width / 2 * view.zoom, ry = node.height / 2 * view.zoom
        if (center.x + rx < -150 || center.x - rx > width + 150 || center.y + ry < -30 || center.y - ry > height + 30) continue
        context.beginPath(); context.ellipse(center.x, center.y, rx, ry, 0, 0, Math.PI * 2)
        context.fillStyle = node.color; context.fill(); context.strokeStyle = node.border; context.lineWidth = Math.max(.5, node.borderWidth * view.zoom); context.stroke()
        context.font = `12px ${fontFamily}`
        const label = text(hideLabels ? '' : node.label)
        candidates.push({ ...center, id: node.id, radiusX: rx + node.borderWidth * view.zoom / 2, radiusY: ry + node.borderWidth * view.zoom / 2, text: label.text, textWidth: label.width, priority: node.selected ? 2 : 1 })
      }
      const labels = placeMagnifierLabels(candidates, width, height)
      context.font = `12px ${fontFamily}`; context.textBaseline = 'middle'
      for (const label of labels) {
        context.fillStyle = scene.background; context.fillRect(label.box.x1, label.box.y1, label.box.x2 - label.box.x1, label.box.y2 - label.box.y1)
        context.fillStyle = scene.text; context.fillText(label.text, label.box.x1 + 4, label.box.y1 + 10)
      }
      context.strokeStyle = scene.accent; context.lineWidth = 1; context.globalAlpha = .65; context.beginPath()
      context.moveTo(width / 2 - 10, height / 2); context.lineTo(width / 2 - 4, height / 2)
      context.moveTo(width / 2 + 4, height / 2); context.lineTo(width / 2 + 10, height / 2)
      context.moveTo(width / 2, height / 2 - 10); context.lineTo(width / 2, height / 2 - 4)
      context.moveTo(width / 2, height / 2 + 4); context.lineTo(width / 2, height / 2 + 10); context.stroke(); context.globalAlpha = 1
      lens.hidden = false; source.hidden = false
      lens.dataset.centerX = String(view.center.x); lens.dataset.centerY = String(view.center.y); lens.dataset.zoom = String(view.zoom)
      lens.dataset.labels = String(labels.length); lens.dataset.nodes = String(candidates.length)
      lens.dataset.frames = String(Number(lens.dataset.frames || 0) + 1)
      lens.dataset.drawMs = (performance.now() - started).toFixed(1)
      lastDraw = performance.now(); interval = Math.max(1000 / 30, Math.min(200, (lastDraw - started) * 2))
    }
    const schedule = () => {
      if (!pointer || frame || timer) return
      const delay = Math.max(0, interval - (performance.now() - lastDraw))
      if (delay > 1) timer = window.setTimeout(() => { timer = 0; frame = requestAnimationFrame(draw) }, delay)
      else frame = requestAnimationFrame(draw)
    }
    const move = (event: PointerEvent) => {
      if (event.pointerType === 'touch') { hide(); return }
      pointer = { x: event.clientX, y: event.clientY }; schedule()
    }
    const changed = () => { dirty = true; textCache.clear(); schedule() }
    const styleChanged = (event: EventObject) => {
      if (event.target === graph) dirty = true
      else changedStyles.add(event.target.id())
      schedule()
    }
    const resized = new ResizeObserver(schedule)
    resized.observe(host)
    host.addEventListener('pointermove', move); host.addEventListener('pointerleave', hide); host.addEventListener('pointercancel', hide)
    window.addEventListener('blur', hide); window.addEventListener('scroll', hide, true)
    graph.on('render pan zoom', schedule)
    graph.on('position data add remove', changed)
    graph.on('style select unselect', styleChanged)
    return () => {
      hide(); resized.disconnect()
      host.removeEventListener('pointermove', move); host.removeEventListener('pointerleave', hide); host.removeEventListener('pointercancel', hide)
      window.removeEventListener('blur', hide); window.removeEventListener('scroll', hide, true)
      graph.removeListener('render pan zoom', schedule)
      graph.removeListener('position data add remove', changed)
      graph.removeListener('style select unselect', styleChanged)
    }
  }, [enabled, scale, graph, hostRef, fontFamily, hideLabels])
  return <><div ref={sourceRef} className="graph-magnifier-source" hidden aria-hidden="true" /><div ref={lensRef} className="graph-magnifier" hidden aria-hidden="true"><div className="graph-magnifier-heading"><span>Magnifier</span><span>{scale}×</span></div><canvas ref={canvasRef} /></div></>
}
