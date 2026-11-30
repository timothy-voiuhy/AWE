import { useEffect, useRef, useState, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { notesApi, type Note, type NoteSummary, type NotebookIndex } from './client'

export function NotebookDialog({ title, children, onClose, wide = false }: { title: string; children: ReactNode; onClose: () => void; wide?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => { ref.current?.showModal() }, [])
  return <dialog ref={ref} className={`notebook-dialog ${wide ? 'wide' : ''}`} aria-label={title} onCancel={event => { event.preventDefault(); onClose() }}><header><h2>{title}</h2><button type="button" onClick={onClose} aria-label="Close note dialog">×</button></header>{children}</dialog>
}
export interface NoteForm { kind: 'create' | 'rename' | 'restore' | 'folder' | 'move-folder'; title: string; folder: string; note?: NoteSummary; is_template?: boolean; template_id?: string }
export function NoteFormDialog({ initial, index, onClose, onSubmit }: { initial: NoteForm; index: NotebookIndex; onClose: () => void; onSubmit: (value: NoteForm) => Promise<void> }) {
  const [value, setValue] = useState(initial)
  const [busy, setBusy] = useState(false), [error, setError] = useState('')
  const foldersOnly = initial.kind === 'folder' || initial.kind === 'move-folder'
  const heading = ({ create: 'New note', rename: 'Rename or move note', restore: 'Restore note', folder: 'New folder', 'move-folder': 'Rename or move folder' })[initial.kind]
  return <NotebookDialog title={heading} onClose={() => { if (!busy) onClose() }}><form onSubmit={async event => { event.preventDefault(); setBusy(true); setError(''); try { await onSubmit(value); onClose() } catch (error) { setError((error as Error).message) } finally { setBusy(false) } }}>
    {foldersOnly ? <label>Folder path<input autoFocus required value={value.folder} onChange={event => setValue({ ...value, folder: event.target.value })} placeholder="Research/Web" /></label> : <><label>Note title<input autoFocus required maxLength={160} value={value.title} onChange={event => setValue({ ...value, title: event.target.value })} /></label><label>Folder<input aria-label="Note folder" list="notebook-folders" value={value.folder} onChange={event => setValue({ ...value, folder: event.target.value })} placeholder="Notebook root" /></label><datalist id="notebook-folders">{index.folders.map(path => <option value={path} key={path} />)}</datalist></>}
    {initial.kind === 'create' && <><label>Template<select aria-label="Note template" value={value.template_id || 'builtin:blank'} onChange={event => setValue({ ...value, template_id: event.target.value })}>{index.templates.map(template => <option key={template.id} value={template.id}>{template.title}</option>)}{index.notes.filter(note => note.is_template && !note.deleted_at).map(note => <option key={note.id} value={note.id}>{note.path}</option>)}</select></label><label className="note-check"><input type="checkbox" checked={Boolean(value.is_template)} onChange={event => setValue({ ...value, is_template: event.target.checked })} /> Save as a reusable template</label></>}
    {error && <p className="error" role="alert">{error}</p>}<footer><button type="button" className="subtle" disabled={busy} onClick={onClose}>Cancel</button><button disabled={busy || (foldersOnly ? !value.folder.trim() : !value.title.trim())}>{busy ? 'Saving…' : initial.kind === 'create' ? 'Create note' : initial.kind === 'restore' ? 'Restore note' : 'Save'}</button></footer>
  </form></NotebookDialog>
}
export function NoteHistoryDialog({ projectId, note, onClose, onRestore }: { projectId: string; note: Note; onClose: () => void; onRestore: (note: Note) => void }) {
  const versions = useQuery({ queryKey: ['projects', projectId, 'note-versions', note.id], queryFn: () => notesApi.versions(projectId, note.id), staleTime: 0 })
  const [selected, setSelected] = useState(''), [busy, setBusy] = useState(false), [error, setError] = useState('')
  const revision = selected || versions.data?.[0]?.revision || ''
  const version = useQuery({ queryKey: ['projects', projectId, 'note-version', note.id, revision], queryFn: () => notesApi.version(projectId, note.id, revision), enabled: !!revision })
  return <NotebookDialog title="Version history" onClose={() => { if (!busy) onClose() }} wide><div className="note-history-layout"><aside>{versions.data?.map(item => <button key={item.revision} className={revision === item.revision ? 'selected' : ''} onClick={() => setSelected(item.revision)}><b>{new Date(item.updated_at).toLocaleString()}</b><span>{item.title}</span></button>)}{versions.data?.length === 0 && <p className="muted">Previous versions appear after saving changes.</p>}</aside><section><pre>{version.data?.content || (version.isFetching ? 'Loading version…' : 'Select a version.')}</pre></section></div>{(error || versions.error || version.error) && <p className="error" role="alert">{error || (versions.error || version.error)?.message}</p>}<footer><button type="button" onClick={onClose} disabled={busy}>Close</button><button disabled={!revision || busy} onClick={async () => { setBusy(true); try { const saved = await notesApi.restoreVersion(projectId, note.id, revision, note.revision); onRestore(saved); onClose() } catch (error) { setError((error as Error).message) } finally { setBusy(false) } }}>{busy ? 'Restoring…' : 'Restore this version'}</button></footer></NotebookDialog>
}
