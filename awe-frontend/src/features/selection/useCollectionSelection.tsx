import { useEffect, useState, type MouseEvent, type KeyboardEvent } from 'react'
import { useNavigationState } from '../navigation/useNavigationState'
import { validStringArray } from '../navigation/navigationStore'
import { nextSelection, SELECTION_LIMIT, type SelectionItem } from './model'
import { useSelectionActions } from './context'

export function useCollectionSelection(projectId: string, surface: string, items: SelectionItem[], scope = '', ready = true) {
  const actions = useSelectionActions()
  const [state, setState] = useNavigationState<{ scope: string; ids: string[]; anchor: string }>(JSON.stringify(['selection', projectId, surface]), { scope: '', ids: [], anchor: '' }, value => !!value && typeof value === 'object' && 'scope' in value && typeof value.scope === 'string' && 'ids' in value && validStringArray(value.ids) && value.ids.length <= SELECTION_LIMIT && 'anchor' in value && typeof value.anchor === 'string')
  const [notice, setNotice] = useState('')
  const identity = JSON.stringify([projectId, surface, scope]), ids = state.scope === identity ? new Set(state.ids) : new Set<string>()
  const order = items.map(item => item.id)
  const selected = items.filter(item => ids.has(item.id))
  const signature = JSON.stringify(order)
  useEffect(() => {
    if (!ready) return
    const visible = new Set<string>(JSON.parse(signature))
    setState(previous => {
      const next = previous.scope === identity ? previous.ids.filter(id => visible.has(id)) : []
      const anchor = previous.scope === identity && visible.has(previous.anchor) ? previous.anchor : ''
      return previous.scope === identity && next.length === previous.ids.length && anchor === previous.anchor ? previous : { scope: identity, ids: next, anchor }
    })
    setNotice('')
  }, [identity, signature, ready, setState]) // collection membership, not polling object identities
  const itemSignature = JSON.stringify(items)
  const { reconcile, dismiss } = actions
  useEffect(() => { reconcile(projectId, surface, JSON.parse(itemSignature)) }, [reconcile, projectId, surface, itemSignature])
  useEffect(() => () => dismiss(projectId, surface), [dismiss, projectId, surface, identity])
  function commit(next: Set<string>, anchor = state.scope === identity ? state.anchor : '') {
    if (next.size > SELECTION_LIMIT) { setNotice(`Select at most ${SELECTION_LIMIT} items. Narrow the current view first.`); return }
    setNotice(''); setState({ scope: identity, ids: [...next], anchor })
  }
  function select(id: string, event: { ctrlKey?: boolean; metaKey?: boolean; shiftKey?: boolean } = {}) {
    commit(nextSelection(order, ids, id, state.scope === identity ? state.anchor : '', { toggle: event.ctrlKey || event.metaKey, range: event.shiftKey }), event.shiftKey ? state.anchor : id)
  }
  function open(item: SelectionItem | null, element: HTMLElement, point?: { x: number; y: number }) {
    const selection = item && !ids.has(item.id) ? [item] : selected
    if (item && !ids.has(item.id)) { commit(new Set([item.id]), item.id) }
    if (selection.length) actions.open({ projectId, surface, items: structuredClone(selection) }, element, point)
  }
  function rowProps(item: SelectionItem) {
    return {
      'data-selection-id': item.id,
      'aria-selected': ids.has(item.id),
      onContextMenu: (event: MouseEvent<HTMLElement>) => { event.preventDefault(); open(item, event.currentTarget.querySelector<HTMLElement>('[data-selection-menu]') || event.currentTarget, { x: event.clientX, y: event.clientY }) },
      onKeyDown: (event: KeyboardEvent<HTMLElement>) => {
        if (event.key === ' ' && event.target === event.currentTarget) { event.preventDefault(); select(item.id, { ...event, ctrlKey: true }) }
        if (event.key === 'ContextMenu' || (event.shiftKey && event.key === 'F10')) { event.preventDefault(); event.stopPropagation(); open(item, event.currentTarget.querySelector<HTMLElement>('[data-selection-menu]') || event.currentTarget) }
      },
    }
  }
  function checkbox(item: SelectionItem) {
    return <input type="checkbox" aria-label={`Select ${item.label}`} checked={ids.has(item.id)} onClick={event => { event.stopPropagation(); select(item.id, { ctrlKey: true, shiftKey: event.shiftKey }) }} onChange={() => {}} />
  }
  function trigger(item: SelectionItem, label = `Actions for ${item.label}`) {
    return <button type="button" data-selection-menu aria-label={label} aria-haspopup="menu" onClick={event => { event.stopPropagation(); open(item, event.currentTarget) }}>⋮</button>
  }
  const toolbar = <div className="selection-toolbar" role="group" aria-label={`${surface} selection`}>
    <label><input type="checkbox" aria-label="Select all listed items" checked={!!items.length && selected.length === items.length} ref={input => { if (input) input.indeterminate = selected.length > 0 && selected.length < items.length }} onChange={event => commit(event.target.checked ? new Set(order) : new Set())} />Select listed</label>
    <span aria-live="polite">{selected.length} selected</span><button type="button" disabled={!selected.length} aria-haspopup="menu" onClick={event => open(null, event.currentTarget)}>Actions for selected</button>
    {!!selected.length && <button type="button" onClick={() => commit(new Set())}>Clear selection</button>}{notice && <span role="alert">{notice}</span>}
  </div>
  function collectionKeyDown(event: KeyboardEvent<HTMLElement>) {
    if ((event.target as HTMLElement).matches('input:not([type=checkbox]),textarea,select,[contenteditable=true]')) return
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'a') { event.preventDefault(); commit(new Set(order)) }
    if (event.key === 'Escape') commit(new Set())
  }
  return { selected, select, rowProps, checkbox, trigger, toolbar, collectionKeyDown }
}
