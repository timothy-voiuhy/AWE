import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { NotebookDialog } from './NotebookDialogs'
import { notesApi, type Attachment } from './client'
import { draftOperation } from './drafts'

export function AttachmentManager({ projectId, attachments, onClose, onDeleted }: { projectId: string; attachments: Attachment[]; onClose: () => void; onDeleted: (id: string) => Promise<void> }) {
  const [selected, setSelected] = useState(''), [force, setForce] = useState(false)
  const [busy, setBusy] = useState(false), [error, setError] = useState('')
  const details = useQuery({ queryKey: ['projects', projectId, 'attachment-metadata', selected], queryFn: () => notesApi.attachmentMetadata(projectId, selected), enabled: Boolean(selected), staleTime: 0 })
  const info = details.data
  async function remove() {
    if (!info || busy) return
    setBusy(true); setError('')
    try {
      await notesApi.deleteAttachment(projectId, selected, info.revision, force)
      await draftOperation(`${projectId}:attachment:${selected}`, null).catch(() => {})
      await onDeleted(selected)
      setSelected(''); setForce(false)
    } catch (error) { setError((error as Error).message) }
    finally { setBusy(false) }
  }
  return <NotebookDialog title="Manage attachments" onClose={() => { if (!busy) onClose() }}>
    <div className="notebook-attachment-list">{attachments.map(item => <button type="button" disabled={busy} aria-pressed={selected === item.id} key={item.id} onClick={() => { setSelected(item.id); setForce(false); setError('') }}><b>{item.name}</b><small>{(item.size / 1024).toFixed(1)} KiB</small></button>)}</div>
    {!attachments.length && <p>No attachments in this notebook.</p>}
    {selected && details.isPending && <p>Loading attachment details…</p>}
    {details.isError && <p className="error" role="alert">{details.error.message}</p>}
    {info && <section className="notebook-attachment-details">
      <h3>{info.attachment.name}</h3>
      {info.references.length > 0 ? <><p>{info.references.length} {info.references.length === 1 ? 'note references' : 'notes reference'} this file:</p><ul>{info.references.map(note => <li key={note.id}>{note.path}{note.deleted_at ? ' (in trash)' : ''}</li>)}</ul><label className="note-check"><input type="checkbox" checked={force} disabled={busy} onChange={event => setForce(event.target.checked)} /> Delete even if notes reference this attachment</label><p>Their links will stop working. Note content and history will remain.</p></> : <p>No notes reference this file.</p>}
      <p>Deleting an attachment is permanent.</p>
      <div className="notebook-attachment-actions"><button type="button" disabled={busy || details.isFetching} onClick={() => { setForce(false); void details.refetch() }}>Refresh details</button><button type="button" className="danger" disabled={busy || details.isFetching || Boolean(info.references.length && !force)} onClick={() => void remove()}>{busy ? 'Deleting…' : 'Delete attachment'}</button></div>
    </section>}
    {error && <p className="error" role="alert">{error}</p>}
  </NotebookDialog>
}
