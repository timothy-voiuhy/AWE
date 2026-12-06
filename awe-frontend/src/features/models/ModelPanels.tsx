import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import type { ExcalidrawElement } from '@excalidraw/excalidraw/element/types'
import { api } from '../../api/client'
import { notesApi } from '../notes/client'
import { annotation, type ModelAnnotation, type ModelInput, type ModelReference, type ModelScene } from './client'
import { COMPONENTS } from './scene'
import { elementLabel, reviewElements } from './review'

export function ModelDetails({ values, onChange, element, onAnnotate, onReference, onOpenReference }: { values: ModelInput; onChange: (values: ModelInput) => void; element?: ExcalidrawElement; onAnnotate: (patch: Partial<ModelAnnotation>) => void; onReference: () => void; onOpenReference: (reference: ModelReference) => void }) {
  const info = annotation(element)
  return <aside className="model-inspector" aria-label="Model details">
    {element ? <><h3>Selected {element.type}</h3><p className="model-help">Double-click a shape to edit its label.</p>
      <label>Component type<select aria-label="Component type" value={info.component || ''} onChange={event => onAnnotate({ component: event.target.value })}><option value="">Unspecified</option>{COMPONENTS.map(item => <option key={item.id} value={item.id}>{item.label}</option>)}</select></label>
      <label>Confidence<select aria-label="Confidence" value={info.confidence || 'assumed'} onChange={event => onAnnotate({ confidence: event.target.value as ModelAnnotation['confidence'] })}><option value="assumed">Assumed</option><option value="observed">Observed</option><option value="verified">Verified</option></select></label>
      <label>Testing status<select aria-label="Testing status" value={info.status || 'unexplored'} onChange={event => onAnnotate({ status: event.target.value as ModelAnnotation['status'] })}><option value="unexplored">Unexplored</option><option value="testing">Testing</option><option value="reviewed">Reviewed</option></select></label>
      <label>Risk<select aria-label="Risk" value={info.risk || 'none'} onChange={event => onAnnotate({ risk: event.target.value as ModelAnnotation['risk'] })}>{['none', 'low', 'medium', 'high', 'critical'].map(value => <option key={value}>{value}</option>)}</select></label>
      <label>Assumptions and testing notes<textarea aria-label="Assumptions and testing notes" maxLength={10000} value={info.notes || ''} onChange={event => onAnnotate({ notes: event.target.value })} placeholder="What do you know? What still needs testing?" /></label>
      <section className="model-linked-reference"><b>Project reference</b>{info.reference ? <><span>{info.reference.kind} · {info.reference.label}</span><button onClick={() => onOpenReference(info.reference!)}>Open linked record</button><button className="subtle" onClick={() => onAnnotate({ reference: undefined })}>Remove link</button></> : <p>No linked record.</p>}<button onClick={onReference}>Link an AWE record</button></section>
    </> : <><h3>Diagram details</h3><label>Model title<input maxLength={160} value={values.title} onChange={event => onChange({ ...values, title: event.target.value })} /></label><label>Folder<input maxLength={500} placeholder="Architecture/Authentication" value={values.folder} onChange={event => onChange({ ...values, folder: event.target.value })} /></label><label>Description<textarea aria-label="Description" maxLength={10000} value={values.description} onChange={event => onChange({ ...values, description: event.target.value })} /></label><TagField value={values.tags} onChange={tags => onChange({ ...values, tags })} /><label className="model-checkbox"><input type="checkbox" checked={values.pinned} onChange={event => onChange({ ...values, pinned: event.target.checked })} /> Pin this model</label><p className="model-help">Select a component or connector to record its assumptions, risk, testing status, and project reference.</p></>}
  </aside>
}
function TagField({ value, onChange }: { value: string[]; onChange: (tags: string[]) => void }) {
  const [text, setText] = useState(value.join(', '))
  return <label>Tags<input value={text} placeholder="auth, architecture" onChange={event => setText(event.target.value)} onBlur={() => onChange([...new Set(text.split(',').map(tag => tag.trim().replace(/^#/, '')).filter(Boolean))])} /></label>
}
export function ModelResources({ project, attach, onChoose }: { project: string; attach: boolean; onChoose: (reference: ModelReference) => void }) {
  const [kind, setKind] = useState<ModelReference['kind']>('note'), [query, setQuery] = useState('')
  const notes = useQuery({ queryKey: ['models-resources', project, 'notes'], queryFn: () => notesApi.index(project), enabled: kind === 'note' })
  const evidence = useQuery({ queryKey: ['models-resources', project, 'evidence'], queryFn: () => api.listEvidence(project), enabled: kind === 'evidence' })
  const traffic = useQuery({ queryKey: ['models-resources', project, 'requests'], queryFn: () => api.listTraffic(project), enabled: kind === 'request' })
  const investigations = useQuery({ queryKey: ['projects', project, 'investigations'], queryFn: () => api.listInvestigations(project), enabled: kind === 'asset' })
  const [investigation, setInvestigation] = useState('')
  const investigationId = investigation || investigations.data?.[0]?.id || ''
  const graph = useQuery({ queryKey: ['models-resources', project, 'assets', investigationId], queryFn: () => api.getInvestigationGraph(project, investigationId), enabled: kind === 'asset' && Boolean(investigationId) })
  const resources = useMemo<ModelReference[]>(() => kind === 'note' ? (notes.data?.notes || []).filter(note => !note.deleted_at).map(note => ({ kind, id: note.id, label: note.title })) : kind === 'evidence' ? (evidence.data || []).map(item => ({ kind, id: item.id, label: item.title })) : kind === 'request' ? (traffic.data || []).map(item => ({ kind, id: item.id, label: `${item.method} ${item.host}${item.path}` })) : (graph.data?.entities || []).map(item => ({ kind, id: item.id, label: item.label, investigation: investigationId })), [kind, notes.data, evidence.data, traffic.data, graph.data, investigationId])
  const current = kind === 'note' ? notes : kind === 'evidence' ? evidence : kind === 'request' ? traffic : graph
  const filtered = resources.filter(item => item.label.toLowerCase().includes(query.toLowerCase()))
  return <section className="model-resources"><p className="model-help">{attach ? 'Choose a record to link to the selected component.' : 'Insert a component linked to an existing project record.'}</p><select aria-label="Reference type" value={kind} onChange={event => setKind(event.target.value as ModelReference['kind'])}><option value="note">Notes</option><option value="evidence">Evidence</option><option value="request">Captured requests</option><option value="asset">Observed assets</option></select>{kind === 'asset' && <select aria-label="Resource investigation" value={investigationId} onChange={event => setInvestigation(event.target.value)}>{investigations.data?.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}</select>}<input aria-label="Search project references" value={query} onChange={event => setQuery(event.target.value)} placeholder="Search project records…" />
    {current.isFetching && <p className="model-help">Loading records…</p>}{(current.error || investigations.error) && <p role="alert" className="error">{(current.error || investigations.error)?.message}<button onClick={() => void current.refetch()}>Retry</button></p>}
    <div className="model-reference-list">{filtered.slice(0, 200).map(item => <button key={item.id} onClick={() => onChoose(item)}><b>{item.label}</b><small>{attach ? 'Link to selection' : 'Insert linked component'}</small></button>)}</div>{!current.isFetching && !current.error && !filtered.length && <p className="model-help">No matching project records.</p>}{filtered.length > 200 && <p className="model-help">Showing 200 matches. Refine your search.</p>}
  </section>
}
export function ModelReview({ scene, onSelect }: { scene: ModelScene; onSelect: (id: string) => void }) {
  const elements = reviewElements(scene), verified = elements.filter(item => annotation(item).confidence === 'verified').length, reviewed = elements.filter(item => annotation(item).status === 'reviewed').length
  return <section className="model-review"><p className="model-help">{verified}/{elements.length} verified · {reviewed}/{elements.length} reviewed</p><p className="model-help">These are your assessment labels; adding a diagram component does not verify it.</p>{elements.map(item => { const info = annotation(item); return <button key={item.id} onClick={() => onSelect(item.id)}><b>{elementLabel(item, scene)}</b><span>{info.confidence || 'assumed'} · {info.status || 'unexplored'}</span>{info.risk && info.risk !== 'none' && <em className={`model-risk-${info.risk}`}>{info.risk} risk</em>}</button> })}{!elements.length && <p className="model-help">Add components to track what is known and what needs testing.</p>}</section>
}
