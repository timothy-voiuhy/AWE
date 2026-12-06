import { useCallback, useEffect, useSyncExternalStore } from 'react'
import type { RepeaterResponse } from '../../api/client'
import { createClientId } from './httpCodeView'
import { validateRepeaterResponse } from './repeaterRedirects'

export interface RequestTab {
 id: string; name: string; method: string; url: string; headers: Record<string, string>; body: string
 response?: RepeaterResponse; headersDraft?: string; rawDraft?: string
 requestMode: 'structured'|'raw'; responseMode: 'raw'|'render'; error?: string; sending?: boolean
 followRedirects?: boolean; maxRedirects?: number; redirectExchangeIndex?: number
}
export interface RepeaterWorkspace { version: 1; activeId: string; tabs: RequestTab[] }
interface Snapshot { workspace: RepeaterWorkspace; storageError: string }
interface Entry { snapshot: Snapshot; listeners: Set<() => void>; timer?: ReturnType<typeof setTimeout>; dirty: boolean }
const entries = new Map<string, Entry>()
export const repeaterKey = (projectId: string) => `awe-repeater:v1:${projectId}`
export function newRequestTab(): RequestTab { return { id: createClientId(), name: 'New request', method: 'GET', url: '', headers: { Accept: '*/*' }, body: '', requestMode: 'structured', responseMode: 'raw', followRedirects: false, maxRedirects: 10 } }
function fresh(): RepeaterWorkspace { const tab = newRequestTab(); return { version: 1, activeId: tab.id, tabs: [tab] } }
function stringHeaders(value: unknown): value is Record<string, string> { return Boolean(value && typeof value === 'object' && !Array.isArray(value) && Object.values(value).every(item => typeof item === 'string')) }

export function validateRepeaterWorkspace(value: unknown): RepeaterWorkspace {
 if (!value || typeof value !== 'object') throw Error('Invalid Repeater workspace.')
 const input = value as RepeaterWorkspace
 if (input.version !== 1 || !Array.isArray(input.tabs) || !input.tabs.length) throw Error('Repeater needs at least one request tab.')
 const ids = new Set<string>()
 const tabs = input.tabs.map(tab => {
  if (!tab || typeof tab.id !== 'string' || !tab.id || ids.has(tab.id) || ['name', 'method', 'url', 'body'].some(key => typeof tab[key as keyof RequestTab] !== 'string') || !stringHeaders(tab.headers)) throw Error('Invalid Repeater request tab.')
  ids.add(tab.id)
  if (['headersDraft', 'rawDraft', 'error'].some(key => tab[key as keyof RequestTab] !== undefined && typeof tab[key as keyof RequestTab] !== 'string')) throw Error('Invalid Repeater draft.')
  if (tab.requestMode !== undefined && !['structured', 'raw'].includes(tab.requestMode) || tab.responseMode !== undefined && !['raw', 'render'].includes(tab.responseMode)) throw Error('Invalid Repeater view.')
  const response = tab.response === undefined ? undefined : validateRepeaterResponse(tab.response)
  if (tab.followRedirects !== undefined && typeof tab.followRedirects !== 'boolean' || tab.maxRedirects !== undefined && (!Number.isInteger(tab.maxRedirects) || tab.maxRedirects < 1 || tab.maxRedirects > 20)) throw Error('Invalid redirect preferences.')
  const redirectExchangeIndex = Number.isInteger(tab.redirectExchangeIndex) && tab.redirectExchangeIndex! >= 0 && tab.redirectExchangeIndex! < (response?.history?.length || 0) ? tab.redirectExchangeIndex : undefined
  return { id: tab.id, name: tab.name, method: tab.method, url: tab.url, headers: { ...tab.headers }, body: tab.body, headersDraft: tab.headersDraft, rawDraft: tab.rawDraft, requestMode: tab.requestMode || 'structured', responseMode: tab.responseMode || 'raw', response, error: tab.error || '', sending: false, followRedirects: tab.followRedirects ?? false, maxRedirects: tab.maxRedirects ?? 10, redirectExchangeIndex } satisfies RequestTab
 })
 return { version: 1, activeId: ids.has(input.activeId) ? input.activeId : tabs[0].id, tabs }
}

function entryFor(projectId: string): Entry {
 const cached = entries.get(projectId)
 if (cached) return cached
 let workspace: RepeaterWorkspace, storageError = '', needsMigration = false
 try {
  const saved = localStorage.getItem(repeaterKey(projectId)), legacy = saved === null ? localStorage.getItem(`awe-repeater-tabs-${projectId}`) : null
  workspace = saved !== null ? validateRepeaterWorkspace(JSON.parse(saved)) : legacy !== null ? validateRepeaterWorkspace({ version: 1, tabs: JSON.parse(legacy) }) : fresh()
  needsMigration = legacy !== null
 } catch { workspace = fresh(); storageError = 'Saved Repeater state could not be read. This workspace is kept for the current app session.' }
 const entry: Entry = { snapshot: { workspace, storageError }, listeners: new Set(), dirty: needsMigration }
 entries.set(projectId, entry)
 return entry
}
export function getRepeaterSnapshot(projectId: string) { return entryFor(projectId).snapshot }
function notify(entry: Entry) { entry.listeners.forEach(listener => listener()) }
export function flushRepeaterWorkspace(projectId: string) {
 const entry = entryFor(projectId)
 if (entry.timer) clearTimeout(entry.timer)
 entry.timer = undefined
 if (!entry.dirty) return
 let storageError = ''
 try {
  // Pending network work belongs to this running app, and is never replayed after a reload.
  const persisted = { ...entry.snapshot.workspace, tabs: entry.snapshot.workspace.tabs.map(({ sending: _sending, ...tab }) => tab) }
  localStorage.setItem(repeaterKey(projectId), JSON.stringify(persisted)); entry.dirty = false
 } catch { storageError = 'Repeater is kept for this app session, but changes could not be saved to browser storage.' }
 if (entry.snapshot.storageError !== storageError) { entry.snapshot = { ...entry.snapshot, storageError }; notify(entry) }
}
export function updateRepeaterWorkspace(projectId: string, change: (current: RepeaterWorkspace) => RepeaterWorkspace) {
 const entry = entryFor(projectId), workspace = change(entry.snapshot.workspace)
 if (workspace === entry.snapshot.workspace) return
 entry.snapshot = { ...entry.snapshot, workspace }; entry.dirty = true
 if (entry.timer) clearTimeout(entry.timer)
 entry.timer = setTimeout(() => flushRepeaterWorkspace(projectId), 150)
 notify(entry)
}
export function useRepeaterWorkspace(projectId: string) {
 const subscribe = useCallback((listener: () => void) => { const entry = entryFor(projectId); entry.listeners.add(listener); return () => { entry.listeners.delete(listener) } }, [projectId])
 const snapshot = useSyncExternalStore(subscribe, useCallback(() => getRepeaterSnapshot(projectId), [projectId]))
 const commit = useCallback((change: (current: RepeaterWorkspace) => RepeaterWorkspace) => updateRepeaterWorkspace(projectId, change), [projectId])
 useEffect(() => () => flushRepeaterWorkspace(projectId), [projectId])
 return { ...snapshot, commit }
}
if (typeof window !== 'undefined') window.addEventListener('pagehide', () => { for (const project of entries.keys()) flushRepeaterWorkspace(project) })
