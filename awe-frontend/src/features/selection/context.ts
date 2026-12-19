import { createContext, useContext } from 'react'
import type { SelectionContext, SelectionItem } from './model'

export interface SelectionActionsContext {
  open: (context: SelectionContext, anchor: HTMLElement, point?: { x: number; y: number }) => void
  reconcile: (projectId: string, surface: string, items: SelectionItem[]) => void
  dismiss: (projectId: string, surface: string) => void
  markServiceEntryPoint: (context: SelectionContext) => void
  linkCollaboratorReference: (context: SelectionContext) => void
}
export const ActionsContext = createContext<SelectionActionsContext | null>(null)
export function useSelectionActions() {
  const context = useContext(ActionsContext)
  if (!context) throw new Error('SelectionActionsProvider is required')
  return context
}
