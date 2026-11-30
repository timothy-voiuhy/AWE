import { useEffect, useRef, useState, type ChangeEvent } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import type { Project } from '../../api/client'
import { discardBackup, downloadBackup, importProject, inspectBackup, restoreDatabase, previewBackup, type BackupPreview } from './client'

export type BackupAction = 'project-export' | 'project-import' | 'database-export' | 'database-import'
interface Props {
  action: BackupAction
  projects?: Pick<Project, 'id' | 'name'>[]
  databases?: string[]
  initialProject?: string
  onClose: () => void
  onImported?: (project: Project) => void
}
const titles: Record<BackupAction, string> = {
  'project-export': 'Export project', 'project-import': 'Import project',
  'database-export': 'Export database backup', 'database-import': 'Import database backup',
}

export function BackupDialog({ action, projects = [], databases = [], initialProject = '', onClose, onImported }: Props) {
  const dialog = useRef<HTMLDialogElement>(null)
  const token = useRef<string | null>(null)
  const alive = useRef(true)
  const queryClient = useQueryClient()
  const [selected, setSelected] = useState(initialProject || (action === 'project-export' ? projects[0]?.id || '' : 'all'))
  const [preview, setPreview] = useState<BackupPreview | null>(null)
  const [name, setName] = useState('')
  const [replace, setReplace] = useState(false)
  const [confirmation, setConfirmation] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  const importing = action.endsWith('import')
  const projectMode = action.startsWith('project')

  useEffect(() => {
    alive.current = true
    dialog.current?.showModal()
    return () => { alive.current = false; if (token.current) void discardBackup(token.current).catch(() => {}) }
  }, [])

  function close() { if (!busy) onClose() }
  async function selectArchive(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0]
    if (!file) return
    setBusy(true); setError(''); setSuccess(''); setPreview(null); setReplace(false); setConfirmation('')
    try {
      if (token.current) { await discardBackup(token.current); token.current = null }
      const result = await inspectBackup(file)
      if (!alive.current) { void discardBackup(result.token); return }
      token.current = result.token
      if (result.kind !== (projectMode ? 'project' : 'database')) throw new Error(`This archive contains a ${result.kind} backup. Choose the matching import action.`)
      setPreview(result)
      setName(result.project ? `${result.project.name} (imported)` : '')
    } catch (e) { setError((e as Error).message) }
    finally { if (alive.current) setBusy(false) }
  }
  async function exportData() {
    setBusy(true); setError('')
    try {
      await downloadBackup(projectMode ? `/projects/${selected}/export` : `/database/backup?database=${encodeURIComponent(selected)}`)
      setSuccess('Your backup download has started.')
    } catch (e) { setError((e as Error).message) }
    finally { setBusy(false) }
  }
  async function importData() {
    if (!preview) return
    setBusy(true); setError('')
    try {
      if (projectMode) {
        const project = await importProject(preview.token, name)
        token.current = null
        onImported?.(project)
        setSuccess(`Imported ${project.name} as a new project.`)
      } else {
        const result = await restoreDatabase(preview.token, replace, confirmation)
        token.current = null
        setSuccess(`Restored ${result.documents.toLocaleString()} documents across ${result.databases.length} database(s). Reconnect browser tabs to resume capture.`)
      }
      setPreview(null)
      void queryClient.invalidateQueries()
    } catch (e) {
      setError((e as Error).message)
      if (!projectMode && preview) {
        try { setPreview(await previewBackup(preview.token)) } catch { /* Keep the original restore error visible. */ }
      }
    }
    finally { setBusy(false) }
  }

  return <dialog ref={dialog} className="backup-dialog" aria-labelledby="backup-title" onCancel={event => { event.preventDefault(); close() }}>
    <header><h2 id="backup-title">{titles[action]}</h2><button type="button" onClick={close} disabled={busy} aria-label="Close backup dialog">×</button></header>
    <p className="muted">{projectMode
      ? 'Move a project with its settings, notes, run artifacts, database records, and attributed proxy captures. Imports create a new copy; existing projects are kept.'
      : 'Back up database documents, BSON values, collection options, and indexes. Use project export/import to move projects between workspaces; database backups restore original database names.'}</p>
    <p className="backup-note">Pause active runs and browser/proxy capture before exporting or restoring. These archives can contain credentials and target data; keep them private.</p>
    {!importing && <>
      <label>{projectMode ? 'Project' : 'Database'}<select aria-label={projectMode ? 'Project' : 'Database'} value={selected} onChange={e => setSelected(e.target.value)} disabled={busy}>
        {projectMode ? projects.map(project => <option key={project.id} value={project.id}>{project.name}</option>) : <><option value="all">All AWE databases</option>{databases.map(db => <option key={db}>{db}</option>)}</>}
      </select></label>
      {projectMode && <small className="muted">Browser profiles, global vault data, and AI provider keys are excluded. Live connections and approvals are not resumed.</small>}
    </>}
    {importing && <label>Backup archive<input type="file" accept=".zip,.awe.zip,application/zip" disabled={busy} onChange={event => void selectArchive(event)} /></label>}
    {preview && <section className="backup-preview" aria-label="Backup preview">
      <h3>Ready to import</h3>
      <p>{preview.project?.name || preview.databases.join(', ')}</p>
      <dl><div><dt>Created</dt><dd>{new Date(preview.created_at).toLocaleString()}</dd></div><div><dt>Collections</dt><dd>{preview.collections}</dd></div><div><dt>Documents</dt><dd>{preview.documents.toLocaleString()}</dd></div><div><dt>Project files</dt><dd>{preview.files}</dd></div></dl>
      {projectMode ? <label>Imported project name<input value={name} maxLength={200} disabled={busy} onChange={e => setName(e.target.value)} /></label> : <>
        <p>Restores the database names shown above. Only databases included in this archive are affected. Replacing an existing database replaces its entire collection set.</p>
        {preview.conflicts.length > 0 && <div className="backup-conflicts"><p>Existing databases: <b>{preview.conflicts.join(', ')}</b></p><label><input type="checkbox" checked={replace} onChange={e => setReplace(e.target.checked)} disabled={busy} /> Replace these existing databases</label><label>Type RESTORE to confirm<input value={confirmation} onChange={e => setConfirmation(e.target.value)} disabled={busy} autoComplete="off" /></label></div>}
        <small className="muted">Replacement is staged and rolls back on failure, but is not an atomic operation across collections. Stop writers before restoring.</small>
      </>}
    </section>}
    {busy && <p role="status">{importing && !preview ? 'Uploading and validating the archive…' : importing ? 'Importing your backup…' : 'Preparing your backup…'} Keep this window open.</p>}
    {error && <p className="error" role="alert">{error}</p>}
    {success && <p className="success" role="status">{success}</p>}
    <footer><button type="button" className="subtle" disabled={busy} onClick={close}>{success ? 'Done' : 'Cancel'}</button>{importing
      ? <button disabled={busy || !preview || (!projectMode && preview.conflicts.length > 0 && (!replace || confirmation !== 'RESTORE'))} onClick={() => void importData()}>{projectMode ? 'Import as new project' : 'Restore databases'}</button>
      : <button disabled={busy || !selected} onClick={() => void exportData()}>Download export</button>}</footer>
  </dialog>
}
