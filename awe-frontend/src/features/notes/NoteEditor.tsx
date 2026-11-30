import { forwardRef, useCallback, useEffect, useImperativeHandle, useRef, useState } from 'react'
import { OptionsMenu } from '../../components/OptionsMenu'
import { useStoredState } from '../../hooks/useStoredState'
import { draftOperation, type NoteDraft } from './drafts'
import { noteInput, notesApi, type Attachment, type Note, type NoteInput, type NoteSummary } from './client'
import { MarkdownEditor, type MarkdownEditorHandle } from './MarkdownEditor'
import { NotePreview } from './NotePreview'
import { JsonAttachmentDialog } from './JsonAttachmentDialog'
import { NoteProperties } from './NoteProperties'
import { fitsNote, jsonAttachmentInSelection, MAX_JSON_BYTES } from './json'
import { headingId, markdownHeadings, relativePath } from './links'

export interface NoteEditorHandle { flush: () => Promise<Note>; current: () => NoteInput }
interface Props {
  projectId: string; initialHeading?: string; note: Note; notes: NoteSummary[]; attachments: Attachment[]
  onSaved: (note: Note) => void; onOpen: (id: string, heading?: string) => void; onMissing: (target: string) => void
  onAction: (action: 'rename' | 'duplicate' | 'trash' | 'history' | 'export' | 'template') => void
  onSaveCopy: (values: NoteInput) => void; onReload: () => void; onAttachments: () => void
}
export const NoteEditor = forwardRef<NoteEditorHandle, Props>(function NoteEditor(props, ref) {
  const { projectId, note, notes, attachments, onOpen, onMissing, onAction, onSaveCopy, onReload, onAttachments } = props
  const [draft, setDraft] = useState<NoteInput>(() => noteInput(note))
  const [ready, setReady] = useState(false)
  const [status, setStatus] = useState('Saved')
  const [error, setError] = useState('')
  const [feedback, setFeedback] = useState('')
  const [jsonAttachment, setJsonAttachment] = useState<Attachment | null>(null)
  const [conflict, setConflict] = useState(false)
  const [mode, setMode] = useStoredState<'edit' | 'split' | 'read'>(`awe-notebook-mode:${projectId}`, 'split', value => ['edit', 'split', 'read'].includes(String(value)))
  const [inspector, setInspector] = useStoredState(`awe-notebook-inspector:${projectId}`, true)
  const editor = useRef<MarkdownEditorHandle>(null)
  const upload = useRef<HTMLInputElement>(null)
  const draftRef = useRef(draft), base = useRef(note), dirty = useRef(false), sequence = useRef(0)
  const timer = useRef<ReturnType<typeof setTimeout>>()
  const saving = useRef<Promise<Note>>()
  const mounted = useRef(true)
  const callbacks = useRef(props); callbacks.current = props
  const key = `${projectId}:${note.id}`
  const flushRef = useRef<() => Promise<Note>>()

  const flush = useCallback(async (): Promise<Note> => {
    clearTimeout(timer.current)
    if (saving.current) { await saving.current; return dirty.current ? flushRef.current!() : base.current }
    if (!dirty.current) return base.current
    const values = draftRef.current, version = sequence.current
    if (mounted.current) { setStatus('Saving…'); setError('') }
    const promise = notesApi.save(projectId, note.id, values, base.current.revision).then(async saved => {
      base.current = saved
      if (version === sequence.current) {
        dirty.current = false; draftRef.current = noteInput(saved)
        await draftOperation(key, null).catch(() => {})
        if (mounted.current && version === sequence.current) { setDraft(draftRef.current); setStatus('Saved'); setConflict(false) }
      } else {
        await draftOperation(key, { key, baseRevision: saved.revision, values: draftRef.current, updatedAt: new Date().toISOString() }).catch(() => {})
      }
      callbacks.current.onSaved(saved)
      return saved
    }).catch(error => {
      if (mounted.current) { setError((error as Error).message); setConflict((error as { status?: number }).status === 409); setStatus('Not saved') }
      throw error
    }).finally(() => { saving.current = undefined })
    saving.current = promise
    const saved = await promise
    return dirty.current ? flushRef.current!() : saved
  }, [projectId, note.id, key])
  flushRef.current = flush
  useImperativeHandle(ref, () => ({ flush, current: () => draftRef.current }), [flush])

  useEffect(() => {
    mounted.current = true
    let live = true
    void draftOperation<NoteDraft>(key).then(recovered => {
      if (!live) return
      if (recovered && JSON.stringify(recovered.values) !== JSON.stringify(noteInput(note))) {
        draftRef.current = recovered.values; dirty.current = true; sequence.current += 1
        setDraft(recovered.values); setStatus('Recovered edits')
        if (recovered.baseRevision !== note.revision) { base.current = { ...note, revision: recovered.baseRevision }; setConflict(true); setError('Recovered edits were based on an older saved version. Save a copy or reload to choose which version to keep.') }
        else timer.current = setTimeout(() => { void flushRef.current!().catch(() => {}) }, 600)
      }
      setReady(true)
    }).catch(() => { if (live) { setReady(true); setError('Local draft recovery is unavailable. Keep this view open until the note is saved.') } })
    const beforeUnload = (event: BeforeUnloadEvent) => { if (dirty.current || saving.current) { event.preventDefault(); event.returnValue = '' } }
    window.addEventListener('beforeunload', beforeUnload)
    return () => { live = false; mounted.current = false; clearTimeout(timer.current); window.removeEventListener('beforeunload', beforeUnload); if (dirty.current) void flushRef.current!().catch(() => {}) }
    // Each editor is keyed by note ID; updates below reconcile later saved versions.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key])
  useEffect(() => {
    if (note.revision !== base.current.revision && !dirty.current && !saving.current) {
      base.current = note; draftRef.current = noteInput(note); setDraft(draftRef.current)
    }
  }, [note])
  function change(next: NoteInput) {
    draftRef.current = next; dirty.current = true; sequence.current += 1; setDraft(next); setStatus('Unsaved changes'); setError('')
    void draftOperation(key, { key, baseRevision: base.current.revision, values: next, updatedAt: new Date().toISOString() }).catch(() => { if (mounted.current) setError('Could not preserve a local recovery copy. Use Save now.') })
    clearTimeout(timer.current)
    if (!conflict) timer.current = setTimeout(() => { void flush().catch(() => {}) }, 650)
  }
  function insertText(text: string) { if (editor.current) editor.current.insert(text); else change({ ...draftRef.current, content: draftRef.current.content + '\n' + text }) }
  async function attach(files: File[], largeJson = false) {
    try {
      for (const file of files) {
        if (file.size > MAX_JSON_BYTES) throw new Error('Attachments are limited to 20 MiB. Save a smaller JSON file or split the document.')
        if (!fitsNote(draftRef.current.content + ' '.repeat(500))) throw new Error('This note is full. Create another note to attach this document.')
        const attachment = await notesApi.upload(projectId, file)
        const target = relativePath(attachment.path, draftRef.current.folder)
        const label = attachment.name.replace(/[[\]\\]/g, '\\$&')
        insertText(`\n\n${attachment.media_type.startsWith('image/') ? '!' : ''}[${label}](${encodeURI(target)})\n\n`)
      }
      onAttachments()
      if (largeJson) setFeedback('This JSON is larger than the note limit. Saved it as a JSON attachment; open its link in the preview to read or download it.')
    } catch (error) { setError((error as Error).message) }
  }
  function open(id: string, heading = '') { if (id === note.id && heading) { editor.current?.heading(heading); document.getElementById(headingId(heading))?.scrollIntoView({ block: 'nearest' }) } else onOpen(id, heading) }
  useEffect(() => { if (ready && props.initialHeading) { editor.current?.heading(props.initialHeading); document.getElementById(headingId(props.initialHeading))?.scrollIntoView({ block: 'nearest' }) } }, [ready, props.initialHeading])
  function formatJson() {
    try { editor.current?.prettyPrintJson(); setFeedback('JSON formatted.'); }
    catch (error) {
      const selection = editor.current?.selection()
      const attachment = selection && jsonAttachmentInSelection(draftRef.current.content, selection.from, selection.to, draftRef.current.folder, attachments)
      if (attachment) { setFeedback(''); setJsonAttachment(attachment); return }
      setFeedback(`Could not format JSON: ${(error as Error).message}. Select valid JSON, place the cursor inside its code block, or select a JSON attachment link.`)
    }
  }
  function command(before: string, after = '') { editor.current?.format(before, after) }
  const summary = notes.find(item => item.id === note.id)
  const backlinks = notes.filter(item => summary?.backlinks.includes(item.id) && !item.deleted_at)
  const outgoing = (summary?.links || []).filter((link, index, all) => all.findIndex(other => other.target === link.target) === index)
  const headings = markdownHeadings(draft.content)
  const words = draft.content.trim() ? draft.content.trim().split(/\s+/).length : 0
  return <section className="note-editor-workspace" aria-label={`Editor for ${draft.title}`}>
    <header className="note-document-header"><div><span>{draft.folder || 'Notebook'}</span><h2>{draft.title}</h2></div><div className="note-document-actions"><button className={draft.pinned ? 'selected' : ''} aria-label={draft.pinned ? 'Unpin note' : 'Pin note'} onClick={() => change({ ...draft, pinned: !draft.pinned })}>☆</button><button aria-label="Toggle note details" aria-pressed={inspector} onClick={() => setInspector(value => !value)}>☷</button><OptionsMenu floating label="Note options"><button onClick={() => void flush().catch(() => {})}>Save now</button><button onClick={() => onAction('rename')}>Rename or move</button><button onClick={() => onAction('duplicate')}>Duplicate note</button><button onClick={() => onAction('template')}>Save as template</button><button onClick={() => upload.current?.click()}>Attach files</button><hr /><button onClick={() => onAction('history')}>Version history</button><button onClick={() => onAction('export')}>Export Markdown</button><button className="danger" onClick={() => onAction('trash')}>Move to trash</button></OptionsMenu></div></header>
    <div className="note-editor-toolbar"><div className="note-mode-switch" role="group" aria-label="Note view">{(['edit', 'split', 'read'] as const).map(value => <button aria-pressed={mode === value} className={mode === value ? 'selected' : ''} key={value} onClick={() => setMode(value)}>{value === 'edit' ? 'Edit' : value === 'read' ? 'Read' : 'Split'}</button>)}</div>{mode !== 'read' && <div className="note-format-buttons"><button aria-label="Bold" title="Bold (Ctrl+B)" onClick={() => command('**', '**')}><b>B</b></button><button aria-label="Italic" onClick={() => command('*', '*')}><i>I</i></button><button aria-label="Heading" onClick={() => command('## ')}>H</button><button aria-label="Checklist" onClick={() => command('- [ ] ')}>☑</button><button aria-label="Insert note link" onClick={() => command('[[', ']]')}>↗</button><button aria-label="Pretty print JSON" title="Format JSON text or open a linked JSON attachment" onClick={formatJson}>Format JSON</button><button aria-label="Code block" onClick={() => command('```\n', '\n```')}>⌘</button><button aria-label="Attach files" onClick={() => upload.current?.click()}>⌁</button><button aria-label="Undo" onClick={() => editor.current?.undo()}>↶</button><button aria-label="Redo" onClick={() => editor.current?.redo()}>↷</button></div>}</div>
    {feedback && <div className="note-json-feedback" role="status">{feedback}<button aria-label="Dismiss JSON message" onClick={() => setFeedback('')}>×</button></div>}
    {error && <div className="note-save-error" role="alert"><p>{error}</p><button onClick={() => void flush().catch(() => {})}>Retry save</button><button onClick={() => onSaveCopy(draftRef.current)}>Save edits as new note</button><button onClick={async () => { if (confirm('Discard these local edits and load the saved note?')) { clearTimeout(timer.current); await saving.current?.catch(() => {}); dirty.current = false; await draftOperation(key, null).catch(() => {}); onReload() } }}>Reload saved version</button></div>}
    <div className={`note-editor-columns ${inspector ? 'with-inspector' : ''}`}><div className={`note-writing-area note-mode-${mode}`}>
      {!ready ? <p className="muted">Loading note…</p> : <>{mode !== 'read' && <MarkdownEditor ref={editor} value={draft.content} onChange={content => change({ ...draftRef.current, content })} onSave={() => void flush().catch(() => {})} notes={notes} onFiles={files => void attach(files)} onLargeJson={content => void attach([new File([content], `pasted-json-${Date.now()}.json`, { type: 'application/json' })], true)} />}{mode !== 'edit' && <NotePreview note={{ ...note, ...draft }} notes={notes} attachments={attachments} projectId={projectId} onOpen={open} onMissing={onMissing} onContentChange={content => change({ ...draftRef.current, content })} />}</>}
    </div>{inspector && <aside className="note-inspector"><details open><summary>Properties</summary><NoteProperties value={draft} onChange={change} /></details><details open><summary>Outline <small>{headings.length}</small></summary>{headings.map((heading, index) => <button key={index} style={{ paddingLeft: 8 + heading.level * 6 }} onClick={() => open(note.id, heading.text)}>{heading.text}</button>)}{!headings.length && <p className="muted">Add headings to structure this note.</p>}</details><details open><summary>Backlinks <small>{backlinks.length}</small></summary>{backlinks.map(item => <button key={item.id} onClick={() => onOpen(item.id)}><b>{item.title}</b><small>{item.folder || 'Notebook'}</small></button>)}{!backlinks.length && <p className="muted">No notes link here yet.</p>}</details><details><summary>Outgoing links <small>{outgoing.length}</small></summary>{outgoing.map(link => <button key={link.target} className={link.target_id ? '' : 'note-missing-link'} onClick={() => link.target_id ? onOpen(link.target_id, link.heading) : onMissing(link.target)}>{link.label || link.target}{!link.target_id && <small>Create note</small>}</button>)}</details></aside>}</div>
    <footer className="note-statusbar"><span role="status" className={status === 'Not saved' ? 'error' : ''}>{status}</span><span>{words.toLocaleString()} words · {draft.content.length.toLocaleString()} characters</span><span>Markdown</span></footer>
    {jsonAttachment && <JsonAttachmentDialog projectId={projectId} attachment={jsonAttachment} formatOnOpen onClose={() => setJsonAttachment(null)} />}
    <input ref={upload} type="file" hidden multiple onChange={event => { void attach(Array.from(event.target.files || [])); event.target.value = '' }} />
  </section>
})
