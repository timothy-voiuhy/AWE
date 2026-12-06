import { forwardRef, useCallback, useEffect, useImperativeHandle, useRef, useState, type ReactNode } from 'react'
import type { ExcalidrawElement } from '@excalidraw/excalidraw/element/types'
import { OptionsMenu } from '../../components/OptionsMenu'
import { ModelCanvas, type CanvasHandle } from './ModelCanvas'
import { modelDraft, type ModelDraft } from './drafts'
import { downloadModel, modelInput, modelsApi, type ModelAnnotation, type ModelInput, type ModelReference, type ModelScene, type SystemModel } from './client'
import type { ComponentKind } from './scene'

export interface ModelEditorHandle {
  flush: () => Promise<SystemModel>
  insert: (kind: ComponentKind, label?: string, reference?: ModelReference) => void
  annotate: (patch: Partial<ModelAnnotation>) => void
  export: (format: 'png' | 'svg' | 'excalidraw') => Promise<void>
  select: (id: string) => void
  image: () => Promise<Blob>
  current: () => ModelInput
}
interface Props {
  project: string; model: SystemModel; onSaved: (model: SystemModel) => void
  onSelection: (element?: ExcalidrawElement) => void; onReload: () => void
  onSaveCopy: (values: ModelInput) => Promise<void>; onAction: (action: 'details' | 'history' | 'duplicate' | 'template' | 'trash' | 'export') => void
  toolbar?: ReactNode; renderInspector?: (values: ModelInput, change: (values: ModelInput) => void) => ReactNode
}
export const ModelEditor = forwardRef<ModelEditorHandle, Props>(function ModelEditor(props, ref) {
  const { project, model, onSelection, onReload, onSaveCopy, onAction } = props
  const [values, setValues] = useState<ModelInput>(() => modelInput(model)), [ready, setReady] = useState(false)
  const [error, setError] = useState(''), [status, setStatus] = useState('Saved')
  const canvas = useRef<CanvasHandle>(null), draft = useRef(values), base = useRef(model)
  const dirty = useRef(false), sequence = useRef(0), conflict = useRef(false), mounted = useRef(true)
  const saveTimer = useRef<ReturnType<typeof setTimeout>>(), draftTimer = useRef<ReturnType<typeof setTimeout>>()
  const saving = useRef<Promise<SystemModel>>(), callbacks = useRef(props); callbacks.current = props
  const flushRef = useRef<() => Promise<SystemModel>>()
  const persist = useCallback(async () => {
    await modelDraft(project, model.id, { project, id: model.id, baseRevision: base.current.revision, values: draft.current, updatedAt: new Date().toISOString() })
  }, [project, model.id])
  const flush = useCallback(async (): Promise<SystemModel> => {
    clearTimeout(saveTimer.current); clearTimeout(draftTimer.current)
    if (saving.current) { await saving.current; return dirty.current ? flushRef.current!() : base.current }
    if (!dirty.current) return base.current
    const snapshot = draft.current, version = sequence.current
    if (mounted.current) { setStatus('Saving…'); if (!conflict.current) setError('') }
    // Persistence and save are independent: server saves still work if local storage is full.
    void persist().catch(() => {})
    const promise = modelsApi.save(project, model.id, snapshot, base.current.revision).then(async saved => {
      base.current = saved
      if (version === sequence.current) {
        dirty.current = false
        await modelDraft(project, model.id, null).catch(() => {})
        if (mounted.current && version === sequence.current) { draft.current = modelInput(saved); setValues(draft.current); setStatus('Saved'); setError(''); conflict.current = false }
      } else await persist().catch(() => {})
      callbacks.current.onSaved(saved)
      return saved
    }).catch(error => {
      if ((error as { status?: number }).status === 409) conflict.current = true
      if (mounted.current) { setStatus('Not saved'); setError((error as Error).message) }
      throw error
    }).finally(() => { saving.current = undefined })
    saving.current = promise
    const saved = await promise
    return dirty.current ? flushRef.current!() : saved
  }, [project, model.id, persist])
  flushRef.current = flush
  useImperativeHandle(ref, () => ({ flush, current: () => draft.current, select: id => canvas.current?.select(id), image: async () => { await flush(); if (!canvas.current) throw Error('The canvas is still opening.'); return canvas.current.image() }, insert: (kind, label, reference) => { if (!canvas.current) throw Error('The canvas is still opening.'); canvas.current.insert(kind, label, reference) }, annotate: patch => canvas.current?.annotate(patch), export: async format => { await flush(); await canvas.current?.export(format, draft.current.title) } }), [flush])

  useEffect(() => {
    mounted.current = true
    let live = true
    void modelDraft(project, model.id).then(recovered => {
      if (!live) return
      if (recovered && JSON.stringify(recovered.values) !== JSON.stringify(modelInput(model))) {
        draft.current = recovered.values; dirty.current = true; sequence.current += 1
        setValues(recovered.values); setStatus('Recovered edits')
        if (recovered.baseRevision !== model.revision) {
          base.current = { ...model, revision: recovered.baseRevision }; conflict.current = true
          setError('Your recovered model was based on an older saved version. Save a copy or reload to preserve both versions.')
        } else saveTimer.current = setTimeout(() => void flushRef.current!().catch(() => {}), 1200)
      }
      setReady(true)
    }).catch(() => { if (live) { setReady(true); setError('Recovery storage is unavailable. Keep this model open until it is saved or downloaded.') } })
    const beforeUnload = (event: BeforeUnloadEvent) => { if (dirty.current || saving.current) { event.preventDefault(); event.returnValue = '' } }
    const shortcut = (event: KeyboardEvent) => { if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 's') { event.preventDefault(); event.stopPropagation(); void flushRef.current!().catch(() => {}) } }
    window.addEventListener('beforeunload', beforeUnload); window.addEventListener('keydown', shortcut, true)
    return () => {
      live = false; mounted.current = false; clearTimeout(saveTimer.current); clearTimeout(draftTimer.current)
      window.removeEventListener('beforeunload', beforeUnload); window.removeEventListener('keydown', shortcut, true)
      if (dirty.current) { void persist().catch(() => {}); void flushRef.current!().catch(() => {}) }
    }
    // An editor is remounted on model changes and explicit reloads.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [project, model.id])
  useEffect(() => {
    // A refetch may contain another session's edits. Reload the whole clean
    // editor so old canvas contents never acquire the newer save revision.
    if (model.revision !== base.current.revision && !dirty.current && !saving.current) callbacks.current.onReload()
  }, [model])
  function change(next: ModelInput) {
    draft.current = next; dirty.current = true; sequence.current += 1; setValues(next); setStatus('Unsaved changes')
    clearTimeout(saveTimer.current); clearTimeout(draftTimer.current)
    draftTimer.current = setTimeout(() => void persist().catch(() => { if (mounted.current) setError('Could not preserve a recovery draft. Save or download this model before leaving.') }), 250)
    if (!conflict.current) saveTimer.current = setTimeout(() => void flush().catch(() => {}), 1000)
  }
  function sceneChange(scene: ModelScene) { change({ ...draft.current, scene }) }
  async function reloadSaved() {
    if (!confirm('Discard your local model changes and load the saved model?')) return
    clearTimeout(saveTimer.current); clearTimeout(draftTimer.current)
    await saving.current?.catch(() => {})
    try {
      const latest = await modelsApi.get(project, model.id)
      dirty.current = false; conflict.current = false
      await modelDraft(project, model.id, null).catch(() => {})
      callbacks.current.onSaved(latest); onReload()
    } catch (error) { setError((error as Error).message) }
  }
  async function saveCopy() {
    clearTimeout(saveTimer.current); clearTimeout(draftTimer.current)
    await saving.current?.catch(() => {})
    dirty.current = false
    try { await onSaveCopy(draft.current); await modelDraft(project, model.id, null).catch(() => {}) }
    catch (error) { dirty.current = true; await persist().catch(() => {}); if (mounted.current) setError((error as Error).message) }
  }
  return <section className="model-editor" aria-label={`Model editor for ${values.title}`}>
    <header className="model-document-header"><div><small>{values.folder || 'Project models'}{values.is_template ? ' · Template' : ''}</small><h2>{values.title}</h2></div><div className="model-document-actions">{props.toolbar}<button aria-label="Fit model to view" onClick={() => canvas.current?.fit()}>Fit</button><button onClick={() => void flush().catch(() => {})}>Save now</button><OptionsMenu floating label="Model options"><button onClick={() => onAction('details')}>Model details</button><button onClick={() => onAction('history')}>Version history</button><button onClick={() => onAction('duplicate')}>Duplicate model</button><button onClick={() => onAction('template')}>Save as template</button><hr /><button onClick={() => onAction('export')}>Export editable model</button><button onClick={() => void canvas.current?.export('excalidraw', values.title).catch(error => setError(error.message))}>Export Excalidraw</button><button onClick={() => void canvas.current?.export('png', values.title).catch(error => setError(error.message))}>Export PNG</button><button onClick={() => void canvas.current?.export('svg', values.title).catch(error => setError(error.message))}>Export SVG</button><hr /><button className="danger" onClick={() => onAction('trash')}>Move to trash</button></OptionsMenu></div></header>
    {error && <div className="model-save-error" role="alert"><p>{error}</p><div><button onClick={() => void flush().catch(() => {})}>Retry save</button><button onClick={() => void saveCopy()}>Save edits as new model</button><button onClick={() => downloadModel({ ...draft.current, id: model.id })}>Download draft</button><button onClick={() => void reloadSaved()}>Reload saved model</button></div></div>}
    <div className={`model-drawing-layout ${props.renderInspector ? 'with-inspector' : ''}`}>
      {!ready ? <div className="empty">Opening model…</div> : <ModelCanvas ref={canvas} project={project} initial={values.scene} onChange={sceneChange} onSelection={onSelection} onError={setError} />}
      {ready && props.renderInspector?.(values, change)}
    </div>
    <footer className="model-status"><span role="status">{status}</span><span>{values.scene.elements.filter(element => !element.isDeleted).length} elements</span><span>Ctrl+S save · Ctrl+Z undo · Shift+Ctrl+Z redo</span></footer>
  </section>
})
