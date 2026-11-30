import { request, type Project } from '../../api/client'

export interface BackupPreview {
  token: string
  kind: 'project' | 'database'
  created_at: string
  project?: Project
  databases: string[]
  conflicts: string[]
  collections: number
  documents: number
  files: number
  notes: string[]
}

export async function downloadBackup(url: string) {
  const response = await fetch(`/api/v1${url}`, { credentials: 'include' })
  if (!response.ok) {
    const error = await response.json().catch(() => ({}))
    throw new Error(error.detail || 'Could not export the backup')
  }
  const blob = await response.blob()
  const name = response.headers.get('Content-Disposition')?.match(/filename="([^"]+)"/)?.[1] || 'awe-backup.awe.zip'
  const link = document.createElement('a'), objectUrl = URL.createObjectURL(blob)
  link.href = objectUrl
  link.download = name
  document.body.append(link)
  link.click()
  link.remove()
  // Give Chromium/Electron time to begin the download before releasing it.
  window.setTimeout(() => URL.revokeObjectURL(objectUrl), 60_000)
}

export function inspectBackup(file: File) {
  const data = new FormData()
  data.append('upload', file)
  return request<BackupPreview>('/backups/inspect', { method: 'POST', body: data })
}
export const discardBackup = (token: string) => request<void>(`/backups/${token}`, { method: 'DELETE' })
export const importProject = (token: string, name: string) => request<Project>('/projects/import', { method: 'POST', body: JSON.stringify({ token, name }) })
export const restoreDatabase = (token: string, replace: boolean, confirmation: string) => request<{databases: string[]; documents: number}>('/database/restore', { method: 'POST', body: JSON.stringify({ token, replace, confirmation }) })

export const previewBackup = (token: string) => request<BackupPreview>(`/backups/${token}`)
