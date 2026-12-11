import { useCallback, useEffect, useMemo, useRef, useState, type ChangeEvent } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useSearchParams } from 'react-router-dom'
import { OptionsMenu } from '../../components/OptionsMenu'
import { Spinner } from '../../components/Spinner'
import { useStoredState } from '../../hooks/useStoredState'
import { notebookKey, noteKey, noteInput, notesApi, type Attachment, type Note, type NoteInput, type NoteSummary, type NotebookIndex } from './client'
import { NoteEditor, type NoteEditorHandle } from './NoteEditor'
import { JsonAttachmentTab, type JsonAttachmentHandle } from './JsonAttachmentTab'
import { NotebookDialog, NoteFormDialog, NoteHistoryDialog, type NoteForm } from './NotebookDialogs'
import { NotebookTree } from './NotebookTree'
import { NotebookGraph } from './NotebookGraph'
import { NotePreview } from './NotePreview'
import { AttachmentManager } from './AttachmentManager'
import './notebook.css'

const empty: NotebookIndex = { notes: [], folders: [], attachments: [], templates: [] }
const stringArray = (value: unknown) => Array.isArray(value) && value.every(item => typeof item === 'string')
type View = 'files' | 'pinned' | 'templates' | 'trash'
export function ProjectNotebook({ projectId, projectName }: { projectId: string; projectName: string }) {
  const qc = useQueryClient()
  const mounted = useRef(true)
  useEffect(() => { mounted.current = true; return () => { mounted.current = false } }, [])
  const [searchParams, setSearchParams] = useSearchParams()
  const [lastNote, setLastNote] = useStoredState(`awe-notebook-active:${projectId}`, '')
  const [tabs, setTabs] = useStoredState<string[]>(`awe-notebook-tabs:${projectId}`, [], stringArray)
  const [expanded, setExpanded] = useStoredState<string[]>(`awe-notebook-folders:${projectId}`, [], stringArray)
  const [view, setView] = useStoredState<View>(`awe-notebook-view:${projectId}`, 'files', value => ['files', 'pinned', 'templates', 'trash'].includes(String(value)))
  const [sort, setSort] = useStoredState(`awe-notebook-sort:${projectId}`, 'title')
  const [showFiles, setShowFiles] = useStoredState(`awe-notebook-files:${projectId}`, true)
  const [search, setSearch] = useState(''), [query, setQuery] = useState('')
  const [graph, setGraph] = useState(false)
  const [headingTarget, setHeadingTarget] = useState({ id: '', heading: '' })
  const [form, setForm] = useState<NoteForm | null>(null)
  const [history, setHistory] = useState<Note | null>(null)
  const [palette, setPalette] = useState<'notes' | 'commands' | null>(null)
  const [paletteQuery, setPaletteQuery] = useState('')
  const [error, setError] = useState(''), [busy, setBusy] = useState(false), [reload, setReload] = useState(0)
  const [importStatus, setImportStatus] = useState('')
  const [manageAttachments, setManageAttachments] = useState(false)
  const editor = useRef<NoteEditorHandle>(null), importInput = useRef<HTMLInputElement>(null), searchInput = useRef<HTMLInputElement>(null)
  const jsonEditor = useRef<JsonAttachmentHandle>(null)
  const attachmentId = searchParams.get('attachment')
  const activeId = attachmentId ? `json:${attachmentId}` : searchParams.get('note') || lastNote
  useEffect(() => { const timer = setTimeout(() => setQuery(search), 200); return () => clearTimeout(timer) }, [search])
  const notebook = useQuery({ queryKey: [...notebookKey(projectId), query], queryFn: () => notesApi.index(projectId, query), placeholderData: previous => previous, staleTime: 0 })
  const index = notebook.data || empty
  const activeAttachment = activeId.startsWith('json:') ? index.attachments.find(item => item.id === activeId.slice(5) && /\.json$/i.test(item.name)) : undefined
  const selected = index.notes.find(note => note.id === activeId)
  useEffect(() => {
    if ((selected && !selected.deleted_at) || activeAttachment) setTabs(previous => previous.includes(activeId) ? previous : [...previous, activeId])
  }, [activeId, selected, activeAttachment, setTabs])
  const active = useQuery({ queryKey: noteKey(projectId, activeId), queryFn: () => notesApi.get(projectId, activeId, Boolean(selected?.deleted_at)), enabled: Boolean(activeId && selected), staleTime: 0 })
  const refresh = useCallback(async () => {
    await qc.invalidateQueries({ queryKey: notebookKey(projectId) })
  }, [qc, projectId])
  const saved = useCallback((note: Note) => {
    qc.setQueryData(noteKey(projectId, note.id), note)
    void qc.invalidateQueries({ queryKey: notebookKey(projectId) })
    void qc.invalidateQueries({ queryKey: ['projects', projectId, 'notes'] })
  }, [projectId, qc])
  async function flush() { return editor.current ? editor.current.flush() : active.data }
  async function run(action: () => Promise<void>, saveCurrent = true) {
    setBusy(true); setError('')
    try { if (saveCurrent) await flush(); await action() } catch (error) { setError((error as Error).message) } finally { setBusy(false) }
  }
  function select(id: string) {
    setLastNote(id)
    setSearchParams(previous => { const next = new URLSearchParams(previous); next.set('tab', 'notes'); next.delete('attachment'); next.delete('note'); if (id.startsWith('json:')) next.set('attachment', id.slice(5)); else if (id) next.set('note', id); return next }, { replace: true })
  }
  async function openNote(id: string, heading = '') {
    if (id !== activeId) { try { await flush() } catch { setError('Save or resolve the current note before opening another note. Your edits have a local recovery copy.'); return } }
    setGraph(false); select(id); setHeadingTarget({ id, heading })
    setTabs(previous => previous.includes(id) ? previous : [...previous, id])
    const note = index.notes.find(note => note.id === id) || qc.getQueryData<Note>(noteKey(projectId, id))
    if (note?.folder) {
      const parts = note.folder.split('/')
      setExpanded(previous => [...new Set([...previous, ...parts.map((_, index) => parts.slice(0, index + 1).join('/'))])])
    }

  }
  async function openJson(attachment: Attachment) {
    try { await flush() } catch (error) { setError((error as Error).message); return }
    if (!mounted.current) return
    const id = `json:${attachment.id}`
    setGraph(false); select(id)
    setTabs(previous => previous.includes(id) ? previous : [...previous, id])
  }
  async function saveCurrent() { if (jsonEditor.current) await jsonEditor.current.save(); else await flush() }
  function newNote(folder = '', target = '') {
    let title = target.replace(/\.md(?:#.*)?$/, '').split('#')[0]
    if (title.includes('/')) { const parts = title.split('/'); title = parts.pop() || ''; folder = parts.join('/') }
    setForm({ kind: 'create', title, folder })
  }
  async function submit(value: NoteForm) {
    await flush()
    if (value.kind === 'folder') { await notesApi.createFolder(projectId, value.folder); setExpanded(previous => [...new Set([...previous, value.folder])]); await refresh(); return }
    if (value.kind === 'move-folder') { await notesApi.moveFolder(projectId, value.title, value.folder); setExpanded(previous => [...previous.filter(path => path !== value.title && !path.startsWith(value.title + '/')), value.folder]); await refresh(); if (activeId) await qc.invalidateQueries({ queryKey: noteKey(projectId, activeId) }); return }
    let note: Note
    if (value.kind === 'create') note = await notesApi.create(projectId, { title: value.title, folder: value.folder, template_id: value.template_id, is_template: Boolean(value.is_template) })
    else if (value.kind === 'restore') note = await notesApi.restore(projectId, value.note!.id, value.title, value.folder)
    else { const current = await notesApi.get(projectId, value.note!.id); note = await notesApi.save(projectId, current.id, { ...noteInput(current), title: value.title, folder: value.folder }, current.revision) }
    saved(note); await refresh(); setView(note.is_template ? 'templates' : 'files'); setSearch('')
    await openNote(note.id)
  }
  async function noteAction(action: 'rename' | 'duplicate' | 'trash' | 'restore', note: NoteSummary) {
    if (action === 'rename' || action === 'restore') { setForm({ kind: action, title: note.title, folder: note.folder, note }); return }
    await run(async () => {
      if (action === 'duplicate') { const duplicate = await notesApi.duplicate(projectId, note.id); saved(duplicate); await refresh(); await openNote(duplicate.id) }
      else if (confirm(`Move “${note.title}” to trash? You can restore it later.`)) {
        const current = await notesApi.get(projectId, note.id); await notesApi.trash(projectId, current)
        const next = tabs.filter(id => id !== note.id); setTabs(next)
        if (activeId === note.id) select(next[next.length - 1] || '')
        await refresh()
      }
    })
  }
  async function documentAction(action: 'rename' | 'duplicate' | 'trash' | 'history' | 'export' | 'template') {
    if (!selected) return
    if (action === 'rename' || action === 'duplicate' || action === 'trash') { await noteAction(action, selected); return }
    await run(async () => {
      const note = await flush(); if (!note) return
      if (action === 'history') setHistory(note)
      if (action === 'export') await notesApi.download(projectId, note)
      if (action === 'template') {
        const created = await notesApi.duplicate(projectId, note.id, { title: `${note.title.slice(0, 145)} template`, folder: 'Templates', is_template: true })
        saved(created); await refresh(); setView('templates'); await openNote(created.id)
      }
    })
  }
  async function folderAction(action: 'create-note' | 'create-folder' | 'rename' | 'trash' | 'search', folder: string) {
    if (action === 'create-note') newNote(folder)
    if (action === 'create-folder') setForm({ kind: 'folder', title: '', folder: folder + '/' })
    if (action === 'rename') setForm({ kind: 'move-folder', title: folder, folder })
    if (action === 'search') { setSearch(`path:"${folder}/"`); searchInput.current?.focus() }
    if (action === 'trash') await run(async () => {
      if (!confirm(`Move “${folder}” and all its notes to trash?`)) return
      await notesApi.deleteFolder(projectId, folder, true)
      const removed = index.notes.filter(note => note.folder === folder || note.folder.startsWith(folder + '/')).map(note => note.id)
      setTabs(previous => previous.filter(id => !removed.includes(id))); if (removed.includes(activeId)) select('')
      await refresh()
    })
  }
  async function moveNote(id: string, folder: string) { await run(async () => { const note = await notesApi.get(projectId, id); const moved = await notesApi.save(projectId, id, { ...noteInput(note), folder }, note.revision); saved(moved); await refresh() }) }
  async function closeTab(id: string) {
    if (id === activeId) { try { await flush() } catch (error) { setError((error as Error).message); return } }
    const next = tabs.filter(item => item !== id); setTabs(next); if (activeId === id) select(next[next.length - 1] || '')
  }
  async function importFiles(event: ChangeEvent<HTMLInputElement>) {
    const files = Array.from(event.target.files || []); event.target.value = ''
    if (!files.length) return
    await run(async () => {
      let count = 0
      for (const file of files) { const note = await notesApi.import(projectId, file, ''); saved(note); count += 1 }
      await refresh(); setView('files'); setImportStatus(`Imported ${count} ${count === 1 ? 'note' : 'notes'}.`)
    })
  }
  async function saveCopy(values: NoteInput) { await run(async () => { const note = await notesApi.create(projectId, { ...values, title: values.title.slice(0, 120) + ' recovered ' + Date.now() }); saved(note); await refresh(); setImportStatus('Saved your edits as a separate note. You can now reload the original.') }, false) }
  async function attachmentDeleted(id: string) {
    const next = tabs.filter(tab => tab !== `json:${id}`)
    setTabs(next)
    if (activeId === `json:${id}`) select(next[next.length - 1] || '')
    await refresh()
    setImportStatus('Attachment deleted.')
  }
  const actions = [
    { title: 'New note', run: () => newNote() },
    { title: 'New folder', run: () => setForm({ kind: 'folder', title: '', folder: '' }) },
    { title: "Open today's note", run: () => void run(async () => { const day = new Date(); const name = `${day.getFullYear()}-${String(day.getMonth() + 1).padStart(2, '0')}-${String(day.getDate()).padStart(2, '0')}`; const note = await notesApi.daily(projectId, name); saved(note); await refresh(); setView('files'); setSearch(''); await openNote(note.id) }) },
    { title: 'Show note graph', run: () => void run(async () => setGraph(true)) },
    { title: 'Quick switcher', run: () => { setPaletteQuery(''); setPalette('notes') } },
    { title: 'Save current document', run: () => void run(async () => { await saveCurrent() }, false) },
    { title: 'Import Markdown or JSON', run: () => importInput.current?.click() },
    { title: 'Export notebook', run: () => void run(async () => notesApi.download(projectId)) },
    { title: 'Manage attachments', run: () => void run(async () => setManageAttachments(true)) },
  ]
  const editorActions = useRef({ flush: saveCurrent }); editorActions.current = { flush: saveCurrent }
  useEffect(() => {
    const handler = (event: KeyboardEvent) => {
      if (!(event.ctrlKey || event.metaKey)) return
      if (event.key.toLowerCase() === 's' && !event.defaultPrevented) { event.preventDefault(); void editorActions.current.flush().catch(error => setError((error as Error).message)) }
      if (event.key.toLowerCase() === 'o') { event.preventDefault(); setPaletteQuery(''); setPalette('notes') }
      if (event.key.toLowerCase() === 'p') { event.preventDefault(); setPaletteQuery(''); setPalette('commands') }
      if (event.shiftKey && event.key.toLowerCase() === 'f') { event.preventDefault(); searchInput.current?.focus() }
    }
    window.addEventListener('keydown', handler); return () => window.removeEventListener('keydown', handler)
  }, [])
  const visible = useMemo(() => index.notes.filter(note => note.matches && (view === 'trash' ? Boolean(note.deleted_at) : !note.deleted_at && (view === 'pinned' ? note.pinned : view === 'templates' ? note.is_template : true))).sort((a, b) => sort === 'modified' ? b.updated_at.localeCompare(a.updated_at) : sort === 'created' ? b.created_at.localeCompare(a.created_at) : a.title.localeCompare(b.title)), [index.notes, view, sort])
  const activeTabs = tabs.flatMap<{ id: string; title: string; is_template: boolean; json: boolean }>(id => {
    if (id.startsWith('json:')) {
      const attachment = index.attachments.find(item => item.id === id.slice(5))
      return attachment ? [{ id, title: attachment.name, is_template: false, json: true }] : []
    }
    const note = index.notes.find(note => note.id === id && !note.deleted_at)
    return note ? [{ id, title: note.title, is_template: note.is_template, json: false }] : []
  })
  const allTags = [...new Set(index.notes.filter(note => !note.deleted_at).flatMap(note => note.tags))].sort()
  const paletteNotes = index.notes.filter(note => !note.deleted_at && `${note.title} ${note.folder} ${note.aliases.join(' ')}`.toLowerCase().includes(paletteQuery.toLowerCase()))
  if (notebook.isPending) return <div className="notebook-loading"><Spinner label="Opening notebook…" /></div>
  if (notebook.isError && !notebook.data) return <section className="panel"><p className="error" role="alert">{notebook.error.message}</p><button onClick={() => void notebook.refetch()}>Retry notebook</button></section>
  return <section className={`project-notebook ${showFiles ? '' : 'note-files-hidden'}`} aria-label="Project notebook">
    <header className="notebook-header"><div><button aria-label="Toggle notebook files" aria-pressed={showFiles} onClick={() => setShowFiles(value => !value)}>☷</button><div><h2>Notebook</h2><span>{projectName}</span></div></div><div><button aria-label="Quick switcher" title="Quick switcher (Ctrl+O)" onClick={() => { setPaletteQuery(''); setPalette('notes') }}>⌕</button><button className={graph ? 'selected' : ''} onClick={() => void run(async () => setGraph(value => !value))}>Graph</button><button aria-label="Notebook commands" title="Commands (Ctrl+P)" onClick={() => { setPaletteQuery(''); setPalette('commands') }}>⌘</button><OptionsMenu floating label="Notebook options"><button onClick={() => newNote()}>New note</button><button onClick={() => setForm({ kind: 'folder', title: '', folder: '' })}>New folder</button><button onClick={() => actions[2].run()}>Today's note</button><button onClick={() => { setView('templates'); setGraph(false) }}>Templates</button><hr /><button onClick={() => importInput.current?.click()}>Import Markdown or JSON</button><button onClick={() => void run(async () => notesApi.download(projectId))}>Export notebook</button><button onClick={() => void run(async () => setManageAttachments(true))}>Manage attachments</button><button onClick={() => { setView('trash'); setGraph(false) }}>Trash</button><button onClick={() => void refresh()}>Refresh notebook</button></OptionsMenu></div></header>
    {(error || notebook.error) && <p className="error notebook-global-error" role="alert">{error || notebook.error?.message}</p>}{importStatus && <p className="notebook-import-status" role="status">{importStatus}<button aria-label="Dismiss import status" onClick={() => setImportStatus('')}>×</button></p>}
    <div className="notebook-layout">{showFiles && <aside className="notebook-files"><header><b>Files</b><div><button aria-label="New note" title="New note" onClick={() => newNote()}>＋</button><button aria-label="New folder" title="New folder" onClick={() => setForm({ kind: 'folder', title: '', folder: '' })}>▱</button></div></header><input ref={searchInput} className="notebook-search" aria-label="Search notebook" placeholder="Search notes, tags, content…" value={search} onChange={event => setSearch(event.target.value)} /><div className="notebook-views" role="group" aria-label="Notebook collections">{(['files', 'pinned', 'templates', 'trash'] as const).map(item => <button key={item} aria-pressed={view === item} className={view === item ? 'selected' : ''} onClick={() => setView(item)}>{item === 'files' ? 'All' : item === 'pinned' ? 'Pinned' : item === 'templates' ? 'Templates' : 'Trash'}</button>)}</div><div className="notebook-sort"><small>{visible.length} {visible.length === 1 ? 'note' : 'notes'}</small><select aria-label="Sort notes" value={sort} onChange={event => setSort(event.target.value)}><option value="title">Name</option><option value="modified">Last modified</option><option value="created">Newest</option></select></div><NotebookTree notes={visible} folders={index.folders} expanded={expanded} setExpanded={setExpanded} selected={activeId} onOpen={id => void openNote(id)} flat={Boolean(query) || view !== 'files'} onFolderAction={(action, folder) => void folderAction(action, folder)} onNoteAction={(action, note) => void noteAction(action, note)} onMove={(id, folder) => void moveNote(id, folder)} />{allTags.length > 0 && <details className="notebook-tag-list"><summary>Tags <small>{allTags.length}</small></summary>{allTags.map(tag => <button key={tag} onClick={() => setSearch(`tag:${tag}`)}>#{tag}</button>)}</details>}</aside>}
      <div className="notebook-main">{activeTabs.length > 0 && <nav className="notebook-tabs" aria-label="Open notes">{activeTabs.map(note => <div key={note.id} className={note.id === activeId && !graph ? 'selected' : ''}><button aria-current={note.id === activeId && !graph ? 'page' : undefined} onClick={() => note.json ? void openJson(index.attachments.find(item => item.id === note.id.slice(5))!) : void openNote(note.id)}>{note.json ? '{} ' : ''}{note.is_template ? '▧ ' : ''}{note.title}</button><button aria-label={`Close ${note.title}`} onClick={() => void closeTab(note.id)}>×</button></div>)}</nav>}
        {graph ? <NotebookGraph notes={visible.filter(note => !note.deleted_at)} onOpen={id => void openNote(id)} /> : activeAttachment ? <JsonAttachmentTab key={activeId} ref={jsonEditor} projectId={projectId} attachment={activeAttachment} onClose={() => void closeTab(activeId)} /> : active.isPending && selected ? <div className="notebook-loading"><Spinner label="Opening note…" /></div> : active.isError && selected ? <div className="notebook-empty"><p className="error">{active.error.message}</p><button onClick={() => void active.refetch()}>Reload note</button></div> : active.data && selected ? selected.deleted_at ? <section className="notebook-trash-preview"><header><h2>{active.data.title}</h2><button onClick={() => setForm({ kind: 'restore', title: selected.title, folder: selected.folder, note: selected })}>Restore note</button></header><NotePreview note={active.data} notes={index.notes} attachments={index.attachments} projectId={projectId} onOpen={id => void openNote(id)} onMissing={target => newNote('', target)} onOpenJson={attachment => void openJson(attachment)} /></section> : <NoteEditor key={`${activeId}:${reload}`} ref={editor} projectId={projectId} initialHeading={headingTarget.id === activeId ? headingTarget.heading : undefined} note={active.data} notes={index.notes} attachments={index.attachments} onSaved={saved} onOpen={(id, heading) => void openNote(id, heading)} onMissing={target => newNote('', target)} onOpenJson={attachment => void openJson(attachment)} onAction={action => void documentAction(action)} onSaveCopy={values => void saveCopy(values)} onReload={() => { void qc.fetchQuery({ queryKey: noteKey(projectId, activeId), queryFn: () => notesApi.get(projectId, activeId), staleTime: 0 }).then(() => setReload(value => value + 1)).catch(error => setError((error as Error).message)) }} onAttachments={() => void refresh()} /> : <div className="notebook-empty"><span aria-hidden="true">▤</span><h2>{view === 'trash' ? 'Notebook trash' : 'Open or create a note'}</h2><p>{view === 'trash' ? 'Select a deleted note to review or restore it.' : 'Choose a note from the file explorer or start a new one.'}</p><button onClick={() => newNote()}>New note</button><button className="subtle" onClick={() => actions[2].run()}>Open today's note</button><small>Ctrl+O quick switcher · Ctrl+P commands · [[note]] internal links</small></div>}
      </div></div>
    {busy && <span className="notebook-busy" role="status">Working…</span>}
    {form && <NoteFormDialog initial={form} index={index} onClose={() => setForm(null)} onSubmit={submit} />}
    {history && <NoteHistoryDialog projectId={projectId} note={history} onClose={() => setHistory(null)} onRestore={note => { saved(note); setReload(value => value + 1) }} />}
    {palette && <NotebookDialog title={palette === 'notes' ? 'Quick switcher' : 'Notebook commands'} onClose={() => setPalette(null)}><input autoFocus aria-label={palette === 'notes' ? 'Find a note' : 'Find a command'} placeholder={palette === 'notes' ? 'Type a note name…' : 'Type a command…'} value={paletteQuery} onChange={event => setPaletteQuery(event.target.value)} onKeyDown={event => { if (event.key === 'Enter') { event.preventDefault(); setPalette(null); if (palette === 'notes' && paletteNotes[0]) void openNote(paletteNotes[0].id); else actions.find(action => action.title.toLowerCase().includes(paletteQuery.toLowerCase()))?.run() } if (event.key === 'ArrowDown') { event.preventDefault(); (event.currentTarget.parentElement?.querySelector('.notebook-palette-results button') as HTMLButtonElement | null)?.focus() } }} /><div className="notebook-palette-results" onKeyDown={event => { if (!['ArrowDown', 'ArrowUp'].includes(event.key)) return; const buttons = Array.from(event.currentTarget.querySelectorAll('button')); const position = buttons.indexOf(event.target as HTMLButtonElement); event.preventDefault(); buttons[(position + (event.key === 'ArrowDown' ? 1 : -1) + buttons.length) % buttons.length]?.focus() }}>{palette === 'notes' ? paletteNotes.slice(0, 100).map(note => <button key={note.id} onClick={() => { setPalette(null); void openNote(note.id) }}><b>{note.title}</b><small>{note.folder || 'Notebook'}</small></button>) : actions.filter(action => action.title.toLowerCase().includes(paletteQuery.toLowerCase())).map(action => <button key={action.title} onClick={() => { setPalette(null); action.run() }}>{action.title}</button>)}</div></NotebookDialog>}
    {manageAttachments && <AttachmentManager projectId={projectId} attachments={index.attachments} onClose={() => setManageAttachments(false)} onDeleted={attachmentDeleted} />}
    <input type="file" ref={importInput} accept=".md,.markdown,.txt,.json,text/markdown,application/json" multiple hidden onChange={event => void importFiles(event)} />
  </section>
}
