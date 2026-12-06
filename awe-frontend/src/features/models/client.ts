import type { ExcalidrawElement } from '@excalidraw/excalidraw/element/types'
import type { AppState, BinaryFiles, LibraryItems } from '@excalidraw/excalidraw/types'
import { request } from '../../api/client'

export interface ModelScene {
  elements: readonly ExcalidrawElement[]
  appState: Partial<Pick<AppState, 'viewBackgroundColor' | 'gridSize' | 'scrollX' | 'scrollY' | 'zoom'>>
  files: BinaryFiles
  libraryItems: LibraryItems
}
export interface ModelInput { title: string; folder: string; description: string; tags: string[]; pinned: boolean; is_template: boolean; scene: ModelScene }
export interface SystemModel extends ModelInput { format: 'awe-model'; version: 1; id: string; created_at: string; updated_at: string; deleted_at: string | null; revision: string }
export interface ModelSummary extends Omit<SystemModel, 'scene'> { element_count: number; reference_count: number; preview: Array<Pick<ExcalidrawElement, 'id' | 'type' | 'x' | 'y' | 'width' | 'height' | 'strokeColor' | 'backgroundColor'> & { text?: string }> }
export interface ModelVersion { revision: string; title: string; updated_at: string; element_count: number }
export type ReferenceKind = 'note' | 'evidence' | 'request' | 'asset'
export interface ModelReference { kind: ReferenceKind; id: string; label: string; investigation?: string }
export interface ModelAnnotation { component?: string; confidence?: 'assumed' | 'observed' | 'verified'; status?: 'unexplored' | 'testing' | 'reviewed'; risk?: 'none' | 'low' | 'medium' | 'high' | 'critical'; notes?: string; reference?: ModelReference }
export const modelsKey = (project: string) => ['projects', project, 'models']
export const modelKey = (project: string, id: string) => [...modelsKey(project), id]
export const emptyScene = (): ModelScene => ({ elements: [], appState: { viewBackgroundColor: '#ffffff', gridSize: 20 }, files: {}, libraryItems: [] })
export const modelInput = (model: ModelInput): ModelInput => ({ title: model.title, folder: model.folder, description: model.description, tags: model.tags, pinned: model.pinned, is_template: model.is_template, scene: model.scene })
const base = (project: string) => `/projects/${project}/models`
export const modelsApi = {
  list: (project: string, q = '') => request<ModelSummary[]>(`${base(project)}?q=${encodeURIComponent(q)}`),
  get: (project: string, id: string, trashed = false) => request<SystemModel>(`${base(project)}/${id}?trashed=${trashed}`),
  create: (project: string, values: ModelInput) => request<SystemModel>(base(project), { method: 'POST', body: JSON.stringify(values) }),
  save: (project: string, id: string, values: ModelInput, revision: string) => request<SystemModel>(`${base(project)}/${id}`, { method: 'PUT', body: JSON.stringify({ ...values, expected_revision: revision }) }),
  duplicate: (project: string, id: string, values: Partial<Pick<ModelInput, 'title' | 'folder' | 'is_template'>> = {}) => request<SystemModel>(`${base(project)}/${id}/duplicate`, { method: 'POST', body: JSON.stringify(values) }),
  trash: (project: string, model: SystemModel) => request<void>(`${base(project)}/${model.id}?revision=${model.revision}`, { method: 'DELETE' }),
  restore: (project: string, model: SystemModel) => request<SystemModel>(`${base(project)}/${model.id}/restore`, { method: 'POST', body: JSON.stringify({ expected_revision: model.revision }) }),
  versions: (project: string, id: string) => request<ModelVersion[]>(`${base(project)}/${id}/versions`),
  version: (project: string, id: string, revision: string) => request<SystemModel>(`${base(project)}/${id}/versions/${revision}`),
  restoreVersion: (project: string, id: string, revision: string, expected: string) => request<SystemModel>(`${base(project)}/${id}/versions/${revision}/restore`, { method: 'POST', body: JSON.stringify({ expected_revision: expected }) }),
  import: (project: string, file: File) => { const form = new FormData(); form.set('upload', file); return request<SystemModel>(`${base(project)}/import`, { method: 'POST', body: form }) },
}
export function downloadBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob), link = document.createElement('a')
  link.href = url; link.download = filename; link.click()
  setTimeout(() => URL.revokeObjectURL(url), 60_000)
}
export const downloadModel = (model: SystemModel | (ModelInput & { id: string })) => downloadBlob(new Blob([JSON.stringify({ format: 'awe-model', version: 1, ...model }, null, 2)], { type: 'application/json' }), `${model.title}.awe-model.json`)
export function annotation(element?: ExcalidrawElement): ModelAnnotation {
  const raw = element?.customData?.awe
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {}
  const value = raw as Record<string, unknown>, result: ModelAnnotation = {}
  if (typeof value.component === 'string') result.component = value.component
  if (typeof value.notes === 'string') result.notes = value.notes
  if (['assumed', 'observed', 'verified'].includes(String(value.confidence))) result.confidence = value.confidence as ModelAnnotation['confidence']
  if (['unexplored', 'testing', 'reviewed'].includes(String(value.status))) result.status = value.status as ModelAnnotation['status']
  if (['none', 'low', 'medium', 'high', 'critical'].includes(String(value.risk))) result.risk = value.risk as ModelAnnotation['risk']
  const reference = value.reference as Record<string, unknown> | undefined
  if (reference && ['note', 'evidence', 'request', 'asset'].includes(String(reference.kind)) && typeof reference.id === 'string' && typeof reference.label === 'string') result.reference = { kind: reference.kind as ReferenceKind, id: reference.id, label: reference.label, ...(typeof reference.investigation === 'string' ? { investigation: reference.investigation } : {}) }
  return result
}
export function referencePath(project: string, reference: ModelReference) {
  const id = encodeURIComponent(reference.id)
  if (reference.kind === 'note') return `/projects/${project}?tab=notes&note=${id}`
  if (reference.kind === 'request') return `/projects/${project}/sitemap?request=${id}&reveal=1`
  if (reference.kind === 'evidence') return `/projects/${project}/network/evidence?evidence=${id}`
  return `/projects/${project}/network?entity=${id}${reference.investigation ? `&investigation=${encodeURIComponent(reference.investigation)}` : ''}`
}
