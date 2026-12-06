import { forwardRef, useCallback, useEffect, useImperativeHandle, useLayoutEffect, useRef, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { Compartment, EditorState } from '@codemirror/state'
import { EditorView, keymap } from '@codemirror/view'
import { json } from '@codemirror/lang-json'
import { basicSetup } from 'codemirror'
import { HighlightStyle, syntaxHighlighting } from '@codemirror/language'
import { tags } from '@lezer/highlight'
import { notebookKey, notesApi, type Attachment, type JsonAttachmentDocument } from './client'
import { draftOperation, type JsonAttachmentDraft } from './drafts'
import { readStoredValue, writeStoredValue } from '../../hooks/useStoredState'
import { MAX_JSON_BYTES, prettyJson } from './json'

function JsonDocument({ content, editable, onChange, onSave, storageKey }: { storageKey: string; content: string; editable: boolean; onChange: (value: string) => void; onSave: () => void }) {
  const host = useRef<HTMLDivElement>(null), editor = useRef<EditorView>()
  const access = useRef(new Compartment()), initial = useRef(content), replacing = useRef(false)
  const callbacks = useRef({ onChange, onSave }); callbacks.current = { onChange, onSave }
  useLayoutEffect(() => {
    const position = readStoredValue(storageKey, { anchor: 0, head: 0, top: 0, left: 0 }, value => Boolean(value && typeof value === 'object' && ['anchor', 'head', 'top', 'left'].every(key => typeof (value as Record<string, unknown>)[key] === 'number' && Number.isFinite((value as Record<string, number>)[key]) && (value as Record<string, number>)[key] >= 0)))
    const view = new EditorView({ parent: host.current!, doc: initial.current, selection: { anchor: Math.min(position.anchor, initial.current.length), head: Math.min(position.head, initial.current.length) }, extensions: [
      keymap.of([{ key: 'Mod-s', run: () => { callbacks.current.onSave(); return true } }]),
      basicSetup, json(), syntaxHighlighting(HighlightStyle.define([{ tag: tags.string, color: '#a6e3a1' }, { tag: tags.propertyName, color: '#89b4fa' }, { tag: tags.number, color: '#fab387' }, { tag: [tags.bool, tags.null], color: '#cba6f7' }])),
      access.current.of([EditorState.readOnly.of(true), EditorView.editable.of(false)]),
      EditorView.contentAttributes.of({ role: 'textbox', 'aria-label': 'JSON document', tabindex: '0', spellcheck: 'false' }),
      EditorView.updateListener.of(update => { if (update.docChanged && !replacing.current) callbacks.current.onChange(update.state.doc.toString()) }),
      EditorView.theme({ '&': { height: '60vh', backgroundColor: '#13141c', color: '#cdd6f4' }, '.cm-scroller': { overflow: 'auto', overscrollBehavior: 'contain', fontFamily: 'monospace', fontSize: '12px' }, '.cm-gutters': { backgroundColor: '#1e1e2e', color: '#7f849c', border: 'none' }, '.cm-content': { padding: '12px' }, '.cm-panels, .cm-tooltip': { backgroundColor: '#242535', color: '#cdd6f4' } }, { dark: true }),
    ] })
    editor.current = view
    let restored = false
    const frame = requestAnimationFrame(() => { view.scrollDOM.scrollTop = position.top; view.scrollDOM.scrollLeft = position.left; restored = true })
    return () => {
      cancelAnimationFrame(frame)
      // Layout cleanup runs while the scroller is still attached. StrictMode
      // may dispose an initial view before its restoration frame has run.
      if (restored) writeStoredValue(storageKey, { anchor: view.state.selection.main.anchor, head: view.state.selection.main.head, top: view.scrollDOM.scrollTop, left: view.scrollDOM.scrollLeft })
      view.destroy(); editor.current = undefined
    }
    // The parent keys this editor by project and attachment.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])
  useEffect(() => {
    editor.current?.dispatch({ effects: access.current.reconfigure([EditorState.readOnly.of(!editable), EditorView.editable.of(editable), EditorView.contentAttributes.of({ 'aria-readonly': String(!editable) })]) })
  }, [editable])
  useEffect(() => {
    const view = editor.current
    if (view && view.state.doc.toString() !== content) {
      replacing.current = true
      view.dispatch({ changes: { from: 0, to: view.state.doc.length, insert: content } })
      replacing.current = false
    }
  }, [content])
  return <div ref={host} className="notebook-json-document" />
}
export interface JsonAttachmentHandle { save: () => Promise<void> }
export const JsonAttachmentTab = forwardRef<JsonAttachmentHandle, { projectId: string; attachment: Attachment; formatOnOpen?: boolean; onClose: () => void }>(function JsonAttachmentTab({ projectId, attachment, onClose, formatOnOpen = true }, ref) {
  const qc = useQueryClient()
  const [content, setContent] = useState<string | null>(null), [error, setError] = useState('')
  const [editing, setEditing] = useState(false), [busy, setBusy] = useState(false), [loading, setLoading] = useState(true)
  const [notice, setNotice] = useState('')
  const saved = useRef<JsonAttachmentDocument | null>(null), saving = useRef(false), editingRevision = useRef('')
  const key = `${projectId}:attachment:${attachment.id}`
  const dirty = editing && content !== null && content !== saved.current?.content
  const pending = useRef(false); pending.current = dirty || busy

  const applyDocument = useCallback((document: JsonAttachmentDocument, recovered?: JsonAttachmentDraft) => {
    let display = document.content
    let warning = ''
    if (formatOnOpen) {
      try { display = prettyJson(display) } catch (error) { warning = `Could not format JSON: ${(error as Error).message}` }
    }
    const restore = recovered && recovered.content !== document.content
    saved.current = document
    editingRevision.current = restore ? recovered.baseRevision : document.revision
    setContent(restore ? recovered.content : display)
    setEditing(Boolean(restore))
    if (restore) {
      setNotice('Recovered your unsaved JSON edits.')
      if (recovered.baseRevision !== document.revision) warning = 'The saved JSON changed while you had unsaved edits. Download your draft or reload the saved version.'
    } else setNotice('')
    setError(warning)
  }, [formatOnOpen])

  useEffect(() => {
    let live = true
    void notesApi.jsonAttachment(projectId, attachment.id).then(async document => {
      let recovered: JsonAttachmentDraft | undefined, warning = ''
      try { recovered = await draftOperation<JsonAttachmentDraft>(key) }
      catch { warning = 'Local recovery is unavailable. Save or download your edits before leaving.' }
      if (!live) return
      applyDocument(document, recovered)
      if (warning) setError(warning)
    }).catch(error => { if (live) setError((error as Error).message) }).finally(() => { if (live) setLoading(false) })
    const guard = (event: BeforeUnloadEvent) => { if (pending.current) { event.preventDefault(); event.returnValue = '' } }
    window.addEventListener('beforeunload', guard)
    return () => { live = false; window.removeEventListener('beforeunload', guard) }
  }, [projectId, attachment.id, key, applyDocument])

  function change(value: string) {
    setContent(value); setError(''); setNotice('')
    void draftOperation(key, { key, content: value, baseRevision: editingRevision.current, updatedAt: new Date().toISOString() }).catch(() => setError('Could not preserve a recovery draft. Keep this view open until you save or download your edits.'))
  }
  async function save() {
    if (saving.current || !editing || content === null || !saved.current) return
    try {
      JSON.parse(content)
      if (new TextEncoder().encode(content).length > MAX_JSON_BYTES) throw new Error('JSON attachments are limited to 20 MiB.')
    } catch (error) { setError(`Cannot save JSON: ${(error as Error).message}`); return }
    saving.current = true; setBusy(true); setError('')
    try {
      const updated = await notesApi.saveJsonAttachment(projectId, attachment.id, content, editingRevision.current)
      saved.current = updated; editingRevision.current = updated.revision; setContent(updated.content); setEditing(false); setNotice('JSON saved.')
      await draftOperation(key, null).catch(() => {})
      void qc.invalidateQueries({ queryKey: notebookKey(projectId) })
    } catch (error) { setError((error as Error).message) }
    finally { saving.current = false; setBusy(false) }
  }
  useImperativeHandle(ref, () => ({ save }))
  async function reload() {
    if (saving.current || (dirty && !confirm('Discard your JSON edits and reload the saved document?'))) return
    setLoading(true)
    try {
      const document = await notesApi.jsonAttachment(projectId, attachment.id)
      applyDocument(document)
      await draftOperation(key, null).catch(() => {})
    } catch (error) { setError((error as Error).message) }
    finally { setLoading(false) }
  }
  function cancel() {
    if (saving.current || (dirty && !confirm('Discard your unsaved JSON edits?'))) return
    if (saved.current) { editingRevision.current = saved.current.revision; setContent(saved.current.content); setEditing(false); setError(''); setNotice('') }
    void draftOperation(key, null).catch(() => {})
  }
  function close() { onClose() }
  function format() {
    if (content === null) return
    try {
      const formatted = prettyJson(content)
      if (editing) change(formatted); else { setContent(formatted); setError('') }
    } catch (error) { setError(`Could not format JSON: ${(error as Error).message}`) }
  }
  function download() {
    if (content === null) return
    const url = URL.createObjectURL(new Blob([content], { type: 'application/json' }))
    const link = document.createElement('a'); link.href = url; link.download = attachment.name; link.click()
    setTimeout(() => URL.revokeObjectURL(url), 60_000)
  }
  return <section className="note-json-tab" aria-label={attachment.name}>
    <header className="note-document-header"><div><span>JSON document</span><h2>{attachment.name}</h2></div></header>
    <div className="note-json-actions"><span>{((content === null ? attachment.size : new TextEncoder().encode(content).length) / 1024).toFixed(1)} KiB · {editing ? 'Editing JSON' : 'JSON'}</span>
      {!editing && <button disabled={loading || content === null} onClick={() => { setEditing(true); setNotice('') }}>Edit JSON</button>}
      <button disabled={loading || busy || content === null} onClick={format}>Pretty print JSON</button>
      <button disabled={content === null} onClick={download}>{dirty ? 'Download draft' : 'Download JSON'}</button>
      <button disabled={loading || busy} onClick={() => void reload()}>Reload saved</button>
    </div>
    {error && <p role="alert" className="error">{error}</p>}
    {loading && content === null ? <p>Loading JSON…</p> : content !== null && <JsonDocument storageKey={`awe-notebook-json-position:${key}`} content={content} editable={editing && !busy && !loading} onChange={change} onSave={() => void save()} />}
    <footer><span className="note-json-save-status" role="status">{busy ? 'Saving JSON…' : dirty ? 'Unsaved JSON changes' : notice || (editing ? 'No changes' : 'Read only')}</span>
      {editing ? <><button disabled={busy || loading} onClick={cancel}>Cancel editing</button><button disabled={busy || loading || !dirty} onClick={() => void save()}>{busy ? 'Saving…' : 'Save JSON'}</button></> : <button onClick={close}>Close</button>}
    </footer>
  </section>
})
