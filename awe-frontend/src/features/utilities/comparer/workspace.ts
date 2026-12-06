import { getSettings } from '../../settings/preferences'
import { useCallback, useEffect, useRef, useState } from 'react'
import { makeId, type InputFormat } from '../decoder/engine'
import { defaultOptions, type CompareInput, type CompareOptions } from './engine'
export interface Comparison { id: string; name: string; left: CompareInput; right: CompareInput; options: CompareOptions; view: 'split' | 'unified' | 'fields'; changesOnly: boolean; wrap: boolean }
export interface ComparerWorkspace { version: 1; activeId: string; comparisons: Comparison[] }
const cache = new Map<string, ComparerWorkspace>(), statuses = new Map<string, string>()
export const comparerKey = (projectId = '') => `awe-comparer:v1:${projectId || 'global'}`
export const newComparison = (name = 'Comparison 1'): Comparison => ({ id: makeId(), name, left: { value: '', format: 'text', name: 'original.txt' }, right: { value: '', format: 'text', name: 'modified.txt' }, options: { ...defaultOptions }, view: 'split', changesOnly: true, wrap: getSettings().editor.wrap })
function fresh(): ComparerWorkspace { const pair = newComparison(); return { version: 1, activeId: pair.id, comparisons: [pair] } }
export function validateComparerWorkspace(value: unknown): ComparerWorkspace {
  if (!value || typeof value !== 'object') throw Error('Invalid Comparer workspace.')
  const workspace = value as ComparerWorkspace, ids = new Set<string>()
  if (workspace.version !== 1 || !Array.isArray(workspace.comparisons) || !workspace.comparisons.length || workspace.comparisons.length > 8) throw Error('Workspace must contain 1–8 comparisons.')
  const comparisons = workspace.comparisons.map(pair => {
    if (!pair || typeof pair.id !== 'string' || !pair.id || pair.id.length > 128 || ids.has(pair.id) || typeof pair.name !== 'string' || pair.name.length > 120) throw Error('Invalid comparison identity.')
    ids.add(pair.id)
    for (const side of [pair.left, pair.right]) if (!side || typeof side.value !== 'string' || side.value.length > 6 * 1048576 || !['text', 'hex', 'base64'].includes(side.format) || typeof side.name !== 'string' || side.name.length > 512) throw Error('Invalid comparison input.')
    const options = pair.options
    if (!options || !['auto', 'text', 'json', 'http', 'bytes'].includes(options.mode) || !['exact', 'trim', 'all'].includes(options.whitespace) || !['words', 'characters'].includes(options.highlight) || !Number.isInteger(options.context) || options.context < 0 || options.context > 20 || typeof options.ignoredHeaders !== 'string' || options.ignoredHeaders.length > 10000 || typeof options.ignoredPaths !== 'string' || options.ignoredPaths.length > 20000 || ['ignoreCase', 'normalizeEol', 'sortJson', 'httpJson'].some(key => typeof options[key as keyof CompareOptions] !== 'boolean') || typeof pair.wrap !== 'boolean' || typeof pair.changesOnly !== 'boolean' || !['split', 'unified', 'fields'].includes(pair.view)) throw Error('Invalid comparison settings.')
    return { id: pair.id, name: pair.name, left: { ...pair.left }, right: { ...pair.right }, options: { ...options }, view: pair.view, wrap: pair.wrap, changesOnly: pair.changesOnly }
  })
  return { version: 1, activeId: ids.has(workspace.activeId) ? workspace.activeId : comparisons[0].id, comparisons }
}
export function readComparer(key: string): ComparerWorkspace {
  if (cache.has(key)) return cache.get(key)!
  try { const raw = localStorage.getItem(key); if (raw) { const value = validateComparerWorkspace(JSON.parse(raw)); cache.set(key, value); return value } } catch { /* Missing or invalid optional browser storage. */ }
  const value = fresh(); cache.set(key, value); return value
}
function storeBrowser(key: string, value: ComparerWorkspace): boolean { cache.set(key, value); try { localStorage.setItem(key, JSON.stringify(value)); return true } catch { return false } }
export function useComparerWorkspace(key: string) {
  const [workspace, setWorkspace] = useState(() => readComparer(key)), current = useRef(workspace), sequence = useRef(0)
  const [status, setStatus] = useState(statuses.get(key) || 'Saved locally'), [storageError, setStorageError] = useState('')
  const [hydrating, setHydrating] = useState(() => Boolean(window.aweDesktop?.loadComparerWorkspace))
  const commit = useCallback((next: ComparerWorkspace) => {
    current.current = next; setWorkspace(next)
    const browserSaved = storeBrowser(key, next), id = ++sequence.current, save = window.aweDesktop?.saveComparerWorkspace
    const mark = (saved: boolean) => { const message = saved ? 'Saved locally' : 'Session only · export to keep'; statuses.set(key, message); setStatus(message) }
    if (!save) { mark(browserSaved); return }
    setStatus('Saving locally…')
    void save(key, next).then(reply => { if (!reply.saved) throw Error(); if (id === sequence.current) { mark(true); setStorageError('') } }).catch(() => { if (id === sequence.current) { mark(browserSaved); setStorageError('Desktop save failed. Export a workspace backup before restarting.') } })
  }, [key])
  useEffect(() => {
    const load = window.aweDesktop?.loadComparerWorkspace
    if (!load) return
    let disposed = false
    void load(key).then(raw => { if (disposed || raw == null) return; const value = validateComparerWorkspace(raw); current.current = value; setWorkspace(value); storeBrowser(key, value); setStatus('Saved locally') }).catch(() => { if (!disposed) setStorageError('Desktop workspace could not be read. Using the browser copy.') }).finally(() => { if (!disposed) setHydrating(false) })
    return () => { disposed = true }
  }, [key])
  return { workspace, current, commit, hydrating, status, storageError }
}
export function sideInput(value: string, format: InputFormat, name: string): CompareInput { return { value, format, name } }
