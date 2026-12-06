import { useDeferredValue, useRef, useState } from 'react'
import { useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import type { ExcalidrawElement } from '@excalidraw/excalidraw/element/types'
import { OptionsMenu } from '../../components/OptionsMenu'
import { Spinner } from '../../components/Spinner'
import { api } from '../../api/client'
import { useStoredState } from '../../hooks/useStoredState'
import { notesApi } from '../notes/client'
import { modelKey, modelsApi, modelsKey, downloadModel, modelInput, referencePath, type ModelInput, type ModelReference, type SystemModel } from './client'
import { ModelEditor, type ModelEditorHandle } from './ModelEditor'
import { ModelCanvas } from './ModelCanvas'
import { ModelDetails, ModelResources, ModelReview } from './ModelPanels'
import { ModelHistoryDialog, NewModelDialog, type ModelForm } from './ModelDialogs'
import { withScene } from './forms'
import { modelReviewMarkdown } from './review'
import { ModelThumbnail } from './ModelThumbnail'
import { COMPONENTS, TEMPLATES, templateScene } from './scene'
import './models.css'

export function ModelsPage() {
  const { projectId = '' } = useParams()
  return <ProjectModels key={projectId} project={projectId} />
}
function ProjectModels({ project }: { project: string }) {
  const qc = useQueryClient(), navigate = useNavigate()
  const [params, setParams] = useSearchParams()
  const [remembered, setRemembered] = useStoredState(`awe-models:${project}:active`, '')
  const [collection, setCollection] = useState('all'), [search, setSearch] = useState(''), [folder, setFolder] = useState('')
  const [panel, setPanel] = useState<'diagrams' | 'components' | 'references' | 'review'>('diagrams')
  const [showFiles, setShowFiles] = useState(true), [showDetails, setShowDetails] = useState(false)
  const [selectedElement, setSelectedElement] = useState<ExcalidrawElement>(), [attach, setAttach] = useState(false)
  const [newOpen, setNewOpen] = useState(false), [history, setHistory] = useState<SystemModel | null>(null)
  const [error, setError] = useState(''), [notice, setNotice] = useState(''), [busy, setBusy] = useState(false), [reload, setReload] = useState(0)
  const editor = useRef<ModelEditorHandle>(null), upload = useRef<HTMLInputElement>(null)
  const activeId = params.get('model') || remembered
  const projectData = useQuery({ queryKey: ['projects', project], queryFn: () => api.getProject(project) })
  const catalog = useQuery({ queryKey: modelsKey(project), queryFn: () => modelsApi.list(project), staleTime: 0 })
  const query = useDeferredValue(search.trim().slice(0, 1000))
  const matches = useQuery({ queryKey: [...modelsKey(project), 'search', query], queryFn: () => modelsApi.list(project, query), enabled: Boolean(query) })
  const active = useQuery({ queryKey: modelKey(project, activeId), queryFn: () => modelsApi.get(project, activeId, true), enabled: Boolean(activeId), staleTime: 0 })
  const models = catalog.data || []
  const live = models.filter(item => !item.deleted_at)
  const folders = [...new Set(live.map(item => item.folder).filter(Boolean))].sort()
  const visible = (query ? matches.data || [] : models).filter(item => (collection === 'trash' ? item.deleted_at : !item.deleted_at && (collection === 'pinned' ? item.pinned : collection === 'templates' ? item.is_template : true)) && (!folder || item.folder === folder || item.folder.startsWith(folder + '/'))).sort((a, b) => Number(b.pinned) - Number(a.pinned) || b.updated_at.localeCompare(a.updated_at))
  async function refresh() { await Promise.all([qc.invalidateQueries({ queryKey: modelsKey(project), exact: true }), qc.invalidateQueries({ queryKey: [...modelsKey(project), 'search'] })]) }
  function saved(model: SystemModel) { qc.setQueryData(modelKey(project, model.id), model); void refresh() }
  function select(id: string) {
    setRemembered(id); setSelectedElement(undefined)
    setParams(previous => { const next = new URLSearchParams(previous); if (id) next.set('model', id); else next.delete('model'); return next }, { replace: true })
  }
  async function flush() { return editor.current ? editor.current.flush() : active.data }
  async function run(action: () => Promise<void>, saveFirst = true) {
    setBusy(true); setError('')
    try { if (saveFirst) await flush(); await action() } catch (error) { setError((error as Error).message) } finally { setBusy(false) }
  }
  async function open(id: string) { if (id === activeId) return; await run(async () => select(id)) }
  async function create(values: ModelForm) {
    await flush()
    const model = values.template.length === 32 ? await modelsApi.duplicate(project, values.template, { title: values.title, folder: values.folder, is_template: false }) : await modelsApi.create(project, withScene(values, templateScene(values.template)))
    saved(model); select(model.id); setPanel('components'); setCollection('all')
  }
  async function documentAction(action: 'details' | 'history' | 'duplicate' | 'template' | 'trash' | 'export') {
    if (action === 'details') { editor.current?.select(''); setSelectedElement(undefined); setShowDetails(true); return }
    await run(async () => {
      const current = await flush(); if (!current) return
      if (action === 'history') setHistory(current)
      if (action === 'export') downloadModel(current)
      if (action === 'duplicate' || action === 'template') {
        const copy = await modelsApi.duplicate(project, current.id, action === 'template' ? { title: current.title.slice(0, 145) + ' template', folder: 'Templates', is_template: true } : {})
        saved(copy); select(copy.id); setCollection(action === 'template' ? 'templates' : 'all')
      }
      if (action === 'trash' && confirm(`Move “${current.title}” to trash? You can restore it later.`)) {
        await modelsApi.trash(project, current)
        // Reopening Trash must never briefly mount an editable cached copy.
        qc.setQueryData(modelKey(project, current.id), { ...current, deleted_at: new Date().toISOString() })
        select('')
        qc.setQueryData(modelKey(project, current.id), await modelsApi.get(project, current.id, true))
        await refresh()
      }
    })
  }
  async function saveCopy(values: ModelInput) {
    const copy = await modelsApi.create(project, { ...values, title: values.title.slice(0, 120) + ' recovered ' + Date.now() })
    saved(copy); select(copy.id); setNotice('Saved your edits as a separate model.')
  }
  async function chooseReference(reference: ModelReference) {
    await run(async () => {
      if (!editor.current) throw Error('Open or create a model first.')
      if (attach && selectedElement) { editor.current.annotate({ reference, confidence: 'observed' }); setNotice('Linked the selected component to ' + reference.label) }
      else { editor.current.insert(reference.kind === 'note' ? 'hypothesis' : reference.kind === 'request' ? 'service' : 'external', reference.label.length > 160 ? reference.label.slice(0, 157) + '…' : reference.label, reference); setNotice('Inserted ' + reference.label) }
    })
  }
  async function publish() {
    await run(async () => {
      const current = await flush(); if (!current || !editor.current) return
      const image = await editor.current.image()
      const attachment = await notesApi.upload(project, new File([image], `${current.title}.png`, { type: 'image/png' }))
      const note = await notesApi.create(project, { title: current.title.slice(0, 110)+' model review '+Date.now(), folder: 'Model reviews', tags: ['model-review', ...current.tags].slice(0, 50), content: `![System model](../${attachment.path})\n\n` + modelReviewMarkdown(current, project), properties: { model_id: current.id } })
      setNotice('Published a model image and review to the project notebook.')
      navigate(`/projects/${project}?tab=notes&note=${note.id}`)
    })
  }
  return <main className="page models-page">
    <header className="models-header"><div><p className="eyebrow">System understanding</p><h1>Models</h1><span>{projectData.data?.name || 'Project'} · Sketch structure, flows, boundaries, and testing ideas.</span></div><div className="models-header-actions"><button aria-label="Toggle model files" aria-pressed={showFiles} onClick={() => setShowFiles(value => !value)}>☷</button><button onClick={() => setNewOpen(true)}>New model</button><OptionsMenu floating label="Models workspace options"><button onClick={() => upload.current?.click()}>Import editable model</button><button onClick={() => void refresh()}>Refresh models</button><button onClick={() => { setCollection('trash'); setPanel('diagrams'); setShowFiles(true) }}>Trash</button>{active.data && !active.data.deleted_at && <><hr /><button onClick={() => void publish()}>Publish to notebook</button></>}</OptionsMenu></div></header>
    {(error || catalog.error) && <p className="error models-global-error" role="alert">{error || catalog.error?.message}</p>}{notice && <p className="models-notice" role="status">{notice}<button aria-label="Dismiss model notice" onClick={() => setNotice('')}>×</button></p>}
    <div className={`models-workbench ${showFiles ? '' : 'model-files-hidden'}`}>
      {showFiles && <aside className="models-sidebar"><nav aria-label="Model workspace panels">{(['diagrams', 'components', 'references', 'review'] as const).map(value => <button key={value} className={panel === value ? 'selected' : ''} onClick={() => void run(async () => { setPanel(value); if (value === 'references') setAttach(false) })}>{value === 'diagrams' ? 'Files' : value === 'components' ? 'Shapes' : value === 'references' ? 'Links' : 'Review'}</button>)}</nav>
        {panel === 'diagrams' && <><input aria-label="Search models" placeholder="Search models, tags…" value={search} onChange={event => setSearch(event.target.value)} /><div className="model-collections" role="group" aria-label="Model collections">{['all', 'pinned', 'templates', 'trash'].map(value => <button key={value} aria-pressed={collection === value} className={collection === value ? 'selected' : ''} onClick={() => setCollection(value)}>{value}</button>)}</div>{folders.length > 0 && <select aria-label="Model folder" value={folder} onChange={event => setFolder(event.target.value)}><option value="">All folders</option>{folders.map(value => <option key={value}>{value}</option>)}</select>}<div className="models-file-list">{visible.map(item => <button className={item.id === activeId ? 'selected' : ''} key={item.id} onClick={() => void open(item.id)}><ModelThumbnail model={item} /><span><b>{item.pinned ? '☆ ' : ''}{item.title}</b><small>{item.folder || 'Project models'}{item.is_template ? ' · Template' : ''}</small><small>{item.element_count} elements · {new Date(item.updated_at).toLocaleDateString()}</small></span></button>)}</div>{catalog.isPending ? <Spinner label="Loading models…" /> : !visible.length && <p className="model-help">No models in this view.</p>}</>}
        {panel === 'components' && <><p className="model-help">Add components here, then draw arrows between them on the canvas. Frames represent trust boundaries.</p><div className="model-component-palette">{COMPONENTS.map(item => <button key={item.id} aria-label={`Add ${item.label}`} disabled={!active.data || Boolean(active.data.deleted_at)} onClick={() => void run(async () => { if (!editor.current) throw Error('The canvas is still opening.'); editor.current.insert(item.id, item.label) })}><i style={{ color: item.color }}>{item.id === 'actor' ? '◉' : item.id === 'datastore' ? '▱' : item.id === 'boundary' ? '▧' : item.id === 'hypothesis' ? '?' : '▭'}</i><span><b>{item.label}</b><small>{item.hint}</small></span></button>)}</div><p className="model-help">The canvas toolbar also supports freehand, text, images, arrows, grouping, alignment, and frames.</p></>}
        {panel === 'references' && <ModelResources project={project} attach={attach} onChoose={reference => void chooseReference(reference)} />}
        {panel === 'review' && (active.data ? <><ModelReview scene={editor.current?.current().scene || active.data.scene} onSelect={id => { editor.current?.select(id); setShowDetails(true) }} /><button onClick={() => void publish()}>Publish review to notebook</button></> : <p className="model-help">Open a model to review its components.</p>)}
      </aside>}
      <section className="models-document-area">
        {activeId && active.isPending ? <div className="models-empty"><Spinner label="Opening model…" /></div> : activeId && active.isError ? <div className="models-empty"><p className="error" role="alert">{active.error.message}</p><button onClick={() => void active.refetch()}>Retry</button><button onClick={() => select('')}>Back to models</button></div> : active.data ? active.data.deleted_at ? <section className="model-trash-view"><header><h2>{active.data.title}</h2><button disabled={busy || active.isFetching} onClick={() => void run(async () => { const restored = await modelsApi.restore(project, active.data!); saved(restored); setCollection('all'); setReload(value => value + 1) }, false)}>Restore model</button></header><ModelCanvas key={active.data.revision} project={project} initial={active.data.scene} readOnly onChange={() => {}} onSelection={() => {}} onError={setError} /></section> : <ModelEditor key={`${activeId}:${reload}`} ref={editor} project={project} model={active.data} onSaved={saved} onSelection={setSelectedElement} onReload={() => setReload(value => value + 1)} onSaveCopy={saveCopy} onAction={action => void documentAction(action)} toolbar={<button aria-label="Toggle model details" aria-pressed={showDetails} onClick={() => setShowDetails(value => !value)}>Details</button>} renderInspector={showDetails ? (values, change) => <ModelDetails key={selectedElement?.id || 'diagram'} values={values} onChange={change} element={selectedElement} onAnnotate={patch => editor.current?.annotate(patch)} onReference={() => { setPanel('references'); setShowFiles(true); setAttach(true) }} onOpenReference={reference => void run(async () => navigate(referencePath(project, reference)))} /> : undefined} /> : <section className="models-empty"><div className="models-empty-symbol" aria-hidden="true">◇─◇<br />&nbsp;│&nbsp;<br />&nbsp;▱&nbsp;</div><p className="eyebrow">Make your understanding visible</p><h2>Map the system you are testing</h2><p>Build a system sketch, trace a flow, record a trust boundary, or work through an attack hypothesis. Keep the model beside your notes and evidence.</p><button onClick={() => setNewOpen(true)}>Create a system model</button><div className="model-starter-list">{TEMPLATES.filter(item => item.id !== 'blank').map(item => <button key={item.id} onClick={() => void run(async () => { const model = await modelsApi.create(project, withScene({ title: item.label, folder: '' }, templateScene(item.id))); saved(model); select(model.id); setPanel('components') })}><b>{item.label}</b><span>{item.detail}</span></button>)}</div></section>}
      </section>
    </div>
    {busy && <span className="model-working" role="status">Working…</span>}
    {newOpen && <NewModelDialog templates={live.filter(item => item.is_template)} onClose={() => setNewOpen(false)} onSubmit={create} />}
    {history && <ModelHistoryDialog project={project} model={history} onClose={() => setHistory(null)} onRestore={model => { saved(model); setReload(value => value + 1) }} />}
    <input ref={upload} type="file" hidden accept=".json,.excalidraw,application/json" multiple onChange={event => { const files = Array.from(event.target.files || []); event.target.value = ''; void run(async () => { let last: SystemModel | undefined; for (const file of files) { if (file.size > 10 * 1024 * 1024 + 50000) throw Error('Model imports are limited to 10 MiB.'); last = await modelsApi.import(project, file); saved(last) } if (last) { select(last.id); setPanel('diagrams'); setCollection('all') } }) }} />
  </main>
}
