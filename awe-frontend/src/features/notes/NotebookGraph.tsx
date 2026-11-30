import { useEffect, useRef } from 'react'
import cytoscape, { type Core } from 'cytoscape'
import type { NoteSummary } from './client'

export function NotebookGraph({ notes, onOpen }: { notes: NoteSummary[]; onOpen: (id: string) => void }) {
  const host = useRef<HTMLDivElement>(null), graph = useRef<Core>()
  const open = useRef(onOpen); open.current = onOpen
  const visible = notes.filter(note => !note.deleted_at).slice(0, 250)
  const ids = new Set(visible.map(note => note.id))
  const links = visible.flatMap(note => note.links.filter(link => link.target_id && ids.has(link.target_id)).map(link => ({ source: note.id, target: link.target_id! })))
  const signature = JSON.stringify({ nodes: visible.map(note => ({ id: note.id, label: note.title, degree: note.backlinks.length })), edges: links })
  useEffect(() => {
    const data = JSON.parse(signature) as { nodes: Array<{ id: string; label: string; degree: number }>; edges: Array<{ source: string; target: string }> }
    const instance = cytoscape({ container: host.current!, elements: [...data.nodes.map(node => ({ data: node })), ...data.edges.map((edge, index) => ({ data: { id: `edge-${index}`, ...edge } }))], layout: { name: data.nodes.length > 1 ? 'cose' : 'grid', animate: false, padding: 45 }, style: [
      { selector: 'node', style: { label: 'data(label)', color: '#cdd6f4', 'background-color': '#b4a1ef', 'font-size': 11, 'text-valign': 'bottom', 'text-margin-y': 8, width: 14, height: 14, 'text-max-width': '110px', 'text-wrap': 'ellipsis' } },
      { selector: 'edge', style: { width: 1.3, 'line-color': '#4e4567', 'target-arrow-shape': 'triangle', 'target-arrow-color': '#4e4567', 'curve-style': 'bezier', opacity: 0.8 } },
      { selector: 'node:selected', style: { 'background-color': '#89dceb', 'border-color': '#89dceb', 'border-width': 4 } },
    ], minZoom: 0.2, maxZoom: 3, wheelSensitivity: 0.2 })
    graph.current = instance
    instance.on('tap', 'node', event => open.current(event.target.id()))
    const resize = new ResizeObserver(() => instance.resize()); resize.observe(host.current!)
    return () => { resize.disconnect(); instance.destroy(); graph.current = undefined }
  }, [signature])
  return <section className="notebook-graph" aria-label="Note graph"><header><div><h2>Connections</h2><span>{visible.length} notes · {links.length} links{notes.length > 250 ? ' · showing the first 250 matching notes' : ''}</span></div><button onClick={() => graph.current?.fit(undefined, 45)}>Fit graph</button></header><div className="notebook-graph-canvas" ref={host} /><details><summary>Notes in this graph</summary><div className="note-graph-list">{visible.map(note => <button key={note.id} onClick={() => onOpen(note.id)}>{note.title}</button>)}</div></details></section>
}
