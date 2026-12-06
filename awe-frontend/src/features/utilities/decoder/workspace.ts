import { getSettings } from '../../settings/preferences'
import { makeId, makeStep, validateRecipe, type InputFormat, type Step } from './engine'

export interface BufferState { id: string; name: string; input: string; format: InputFormat; steps: Step[]; outputFormat: InputFormat; wrap: boolean; fileName: string }
export interface SavedRecipe { id: string; name: string; steps: Step[] }
export interface Workspace { version: 1; activeId: string; buffers: BufferState[]; recipes: SavedRecipe[] }
const memory = new Map<string, Workspace>()
const durable = new Map<string, boolean>()
export const markWorkspacePersisted = (key: string, saved: boolean) => { durable.set(key, saved) }
export const workspaceIsPersisted = (key: string) => durable.get(key) !== false
export const storageKey = (projectId: string) => `awe-decoder:v1:${projectId || 'global'}`
export const newBuffer = (name = 'Buffer 1'): BufferState => ({ id: makeId(), name, input: '', format: 'text', steps: [makeStep()], outputFormat: 'text', wrap: getSettings().editor.wrap, fileName: 'decoder-output.bin' })
export function newWorkspace(): Workspace { const buffer = newBuffer(); return { version: 1, activeId: buffer.id, buffers: [buffer], recipes: [] } }
export function validateWorkspace(value: unknown): Workspace {
  if (!value || typeof value !== 'object') throw Error('Invalid Decoder workspace.')
  const workspace = value as Workspace
  if (workspace.version !== 1 || !Array.isArray(workspace.buffers) || !workspace.buffers.length || workspace.buffers.length > 8 || !Array.isArray(workspace.recipes) || workspace.recipes.length > 50) throw Error('Workspace must contain 1–8 buffers and at most 50 saved recipes.')
  const ids = new Set<string>()
  const buffers = workspace.buffers.map(buffer => {
    if (!buffer || typeof buffer.id !== 'string' || !buffer.id || buffer.id.length > 128 || ids.has(buffer.id) || typeof buffer.name !== 'string' || buffer.name.length > 120 || typeof buffer.input !== 'string' || buffer.input.length > 24 * 1024 * 1024 || !['text', 'hex', 'base64'].includes(buffer.format) || !['text', 'hex', 'base64'].includes(buffer.outputFormat) || typeof buffer.wrap !== 'boolean' || typeof buffer.fileName !== 'string' || buffer.fileName.length > 512) throw Error('Invalid workspace buffer.')
    ids.add(buffer.id)
    return { id: buffer.id, name: buffer.name, input: buffer.input, format: buffer.format, steps: validateRecipe(buffer.steps), outputFormat: buffer.outputFormat, wrap: buffer.wrap, fileName: buffer.fileName }
  })
  const recipeIds = new Set<string>()
  const recipes = workspace.recipes.map(recipe => {
    if (!recipe || typeof recipe.id !== 'string' || recipeIds.has(recipe.id) || typeof recipe.name !== 'string' || recipe.name.length > 120) throw Error('Invalid saved recipe.')
    recipeIds.add(recipe.id)
    return { id: recipe.id, name: recipe.name, steps: validateRecipe(recipe.steps) }
  })
  return { version: 1, activeId: ids.has(workspace.activeId) ? workspace.activeId : buffers[0].id, buffers, recipes }
}
export function loadWorkspace(key: string): Workspace {
  if (memory.has(key)) return memory.get(key)!
  try { const raw = localStorage.getItem(key); if (raw) { const workspace = validateWorkspace(JSON.parse(raw)); memory.set(key, workspace); return workspace } } catch { /* Invalid or unavailable browser storage falls back to a fresh workspace. */ }
  const workspace = newWorkspace(); memory.set(key, workspace); return workspace
}
export function saveWorkspace(key: string, workspace: Workspace): boolean {
  memory.set(key, workspace)
  try { localStorage.setItem(key, JSON.stringify(workspace)); durable.set(key, true); return true } catch { durable.set(key, false); return false }
}
export const presets: Array<{ id: string; name: string; steps: Step[] }> = [
  { id: 'double-url-decode', name: 'Double URL decode', steps: [{ ...makeStep('url-decode'), repeat: 2 }] },
  { id: 'double-url-encode', name: 'Double URL encode', steps: [{ ...makeStep('url-encode'), repeat: 2 }] },
  { id: 'double-base64-decode', name: 'Double Base64 decode', steps: [{ ...makeStep(), repeat: 2 }] },
  { id: 'double-base64-encode', name: 'Double Base64 encode', steps: [{ ...makeStep('base64-encode'), repeat: 2 }] },
  { id: 'url-base64', name: 'URL decode → Base64 decode', steps: [makeStep('url-decode'), makeStep()] },
  { id: 'base64-gzip', name: 'Base64 decode → Gzip decompress', steps: [makeStep(), makeStep('gzip-decompress')] },
  { id: 'gzip-base64', name: 'Gzip compress → Base64 encode', steps: [makeStep('gzip-compress'), makeStep('base64-encode')] },
]
