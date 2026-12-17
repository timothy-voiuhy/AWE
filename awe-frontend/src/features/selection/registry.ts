import { itemTargets, type SelectionContext } from './model'
export interface ActionServices { command: (id: string, context: SelectionContext) => void | Promise<void> }
export interface SelectionAction {
  id: string
  label: string | ((context: SelectionContext) => string)
  group: 'open' | 'send' | 'copy' | 'tools' | 'review' | 'danger'
  order?: number
  surfaces?: readonly string[]
  kinds?: readonly string[]
  multiple?: boolean
  tool?: boolean
  featured?: boolean
  available?: (context: SelectionContext) => boolean | string
  execute: (context: SelectionContext, services: ActionServices) => void | Promise<void>
}
const groups = ['open', 'send', 'copy', 'tools', 'review', 'danger']
export function actionAvailability(action: SelectionAction, context: SelectionContext): boolean | string {
  if (!context.items.length) return false
  if (action.surfaces && !action.surfaces.includes(context.surface)) return false
  if (!action.multiple && context.items.length !== 1) return 'Select one item'
  if (action.kinds && context.items.some(item => !itemTargets(item, action.kinds).length)) return 'Selection contains unsupported target types'
  try { return action.available?.(context) ?? true } catch { return 'Action is unavailable' }
}
/** Registrations have unique owners; disposing an old registration cannot remove its replacement. */
export class SelectionActionRegistry {
  private actions = new Map<string, SelectionAction>()
  private listeners = new Set<() => void>()
  private snapshot: readonly SelectionAction[] = []
  subscribe = (listener: () => void) => { this.listeners.add(listener); return () => { this.listeners.delete(listener) } }
  getSnapshot = () => this.snapshot
  register(action: SelectionAction): () => void {
    if (this.actions.has(action.id)) throw new Error(`Selection action already registered: ${action.id}`)
    this.actions.set(action.id, action); this.changed()
    return () => { if (this.actions.get(action.id) === action) { this.actions.delete(action.id); this.changed() } }
  }
  private changed() {
    this.snapshot = [...this.actions.values()].sort((a, b) => groups.indexOf(a.group) - groups.indexOf(b.group) || (a.order ?? 0) - (b.order ?? 0) || a.id.localeCompare(b.id))
    this.listeners.forEach(listener => listener())
  }
  async execute(id: string, context: SelectionContext, services: ActionServices) {
    const action = this.actions.get(id)
    if (!action) throw new Error('This action is no longer available')
    const availability = actionAvailability(action, context)
    if (availability !== true) throw new Error(typeof availability === 'string' ? availability : 'This action is unavailable')
    await action.execute(context, services)
  }
}
export const selectionActions = new SelectionActionRegistry()
