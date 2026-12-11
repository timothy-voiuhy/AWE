import { request } from '../../api/client'

export type PropertyValue = string | number | boolean | null | Array<string | number | boolean | null>
export interface NoteLink { target_id: string | null; target: string; heading: string; label: string; embed: boolean }
export interface NoteSummary {
  id: string; title: string; folder: string; path: string; tags: string[]; aliases: string[]
  properties: Record<string, PropertyValue>; pinned: boolean; is_template: boolean
  created_at: string; updated_at: string; deleted_at: string | null; revision: string
  excerpt: string; links: NoteLink[]; backlinks: string[]; matches: boolean
}
export interface Note extends Omit<NoteSummary, 'excerpt' | 'links' | 'backlinks' | 'matches'> { content: string }
export interface NoteInput {
  title: string; folder: string; content: string; tags: string[]; aliases: string[]
  properties: Record<string, PropertyValue>; pinned: boolean; is_template: boolean; template_id?: string | null
}
export interface Attachment { id: string; name: string; path: string; media_type: string; size: number; created_at: string; updated_at?: string }
export interface JsonAttachmentDocument { attachment: Attachment; content: string; revision: string }
export interface AttachmentMetadata { attachment: Attachment; revision: string; references: Array<{ id: string; title: string; path: string; deleted_at: string | null }> }
export interface NotebookIndex { notes: NoteSummary[]; folders: string[]; attachments: Attachment[]; templates: Array<{ id: string; title: string }> }
export interface NoteVersion { revision: string; title: string; folder: string; updated_at: string }
export const notebookKey = (projectId: string) => ['projects', projectId, 'notebook'] as const
export const noteKey = (projectId: string, id: string) => ['projects', projectId, 'note', id] as const
const base = (id: string) => `/projects/${id}/notebook`
export function noteInput(note: Note): NoteInput {
  return { title: note.title, folder: note.folder, content: note.content, tags: note.tags, aliases: note.aliases, properties: note.properties, pinned: note.pinned, is_template: note.is_template }
}
export const notesApi = {
  index: (project: string, q = '') => request<NotebookIndex>(`${base(project)}?q=${encodeURIComponent(q)}`),
  get: (project: string, id: string, trashed = false) => request<Note>(`${base(project)}/notes/${id}?trashed=${trashed}`),
  create: (project: string, values: Partial<NoteInput> & { title: string }) => request<Note>(`${base(project)}/notes`, { method: 'POST', body: JSON.stringify(values) }),
  save: (project: string, id: string, values: NoteInput, revision: string) => request<Note>(`${base(project)}/notes/${id}`, { method: 'PUT', body: JSON.stringify({ ...values, expected_revision: revision }) }),
  trash: (project: string, note: Note) => request<void>(`${base(project)}/notes/${note.id}?revision=${note.revision}`, { method: 'DELETE' }),
  restore: (project: string, id: string, title: string, folder: string) => request<Note>(`${base(project)}/notes/${id}/restore`, { method: 'POST', body: JSON.stringify({ title, folder }) }),
  duplicate: (project: string, id: string, options?: { title?: string; folder?: string; is_template?: boolean }) => request<Note>(`${base(project)}/notes/${id}/duplicate`, { method: 'POST', body: options ? JSON.stringify(options) : undefined }),
  daily: (project: string, date: string) => request<Note>(`${base(project)}/daily`, { method: 'POST', body: JSON.stringify({ date }) }),
  createFolder: (project: string, path: string) => request<{ path: string }>(`${base(project)}/folders`, { method: 'POST', body: JSON.stringify({ path }) }),
  moveFolder: (project: string, path: string, new_path: string) => request<{ path: string }>(`${base(project)}/folders`, { method: 'PUT', body: JSON.stringify({ path, new_path }) }),
  deleteFolder: (project: string, path: string, include = false) => request<void>(`${base(project)}/folders?path=${encodeURIComponent(path)}&include_notes=${include}`, { method: 'DELETE' }),
  versions: (project: string, id: string) => request<NoteVersion[]>(`${base(project)}/notes/${id}/versions`),
  version: (project: string, id: string, revision: string) => request<Note>(`${base(project)}/notes/${id}/versions/${revision}`),
  restoreVersion: (project: string, id: string, revision: string, current: string) => request<Note>(`${base(project)}/notes/${id}/versions/${revision}/restore`, { method: 'POST', body: JSON.stringify({ expected_revision: current }) }),
  upload: (project: string, file: File) => { const data = new FormData(); data.set('upload', file); return request<Attachment>(`${base(project)}/attachments`, { method: 'POST', body: data }) },
  import: (project: string, file: File, folder: string) => { const data = new FormData(); data.set('upload', file); data.set('folder', folder); return request<Note>(`${base(project)}/import`, { method: 'POST', body: data }) },
  jsonAttachment: (project: string, id: string) => request<JsonAttachmentDocument>(`${base(project)}/attachments/${id}/json`),
  attachmentMetadata: (project: string, id: string) => request<AttachmentMetadata>(`${base(project)}/attachments/${id}/metadata`),
  deleteAttachment: (project: string, id: string, revision: string, force = false) => request<void>(`${base(project)}/attachments/${id}?revision=${encodeURIComponent(revision)}&force=${force}`, { method: 'DELETE' }),
  saveJsonAttachment: (project: string, id: string, content: string, revision: string) => request<JsonAttachmentDocument>(`${base(project)}/attachments/${id}/json`, { method: 'PUT', body: JSON.stringify({ content, expected_revision: revision }) }),
  attachmentUrl: (project: string, attachment: Attachment) => `/api/v1${base(project)}/attachments/${attachment.id}`,
  download: async (project: string, note?: NoteSummary | Note) => {
    const response = await fetch(`/api/v1${base(project)}/export${note ? `?note_id=${note.id}` : ''}`, { credentials: 'include' })
    if (!response.ok) throw new Error((await response.json()).detail || 'Export failed')
    const url = URL.createObjectURL(await response.blob())
    const anchor = document.createElement('a'); anchor.href = url; anchor.download = note ? `${note.title}.md` : 'notebook.zip'; anchor.click()
    setTimeout(() => URL.revokeObjectURL(url), 60_000)
  },
}
