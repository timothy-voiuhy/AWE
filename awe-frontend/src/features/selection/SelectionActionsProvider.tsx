import { useCallback, useEffect, useRef, useState, useSyncExternalStore, type ReactNode } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useLocation, useNavigate } from 'react-router-dom'
import { api, type BrowserSession, type DockerTool, type StoredResult, type TrafficEntry } from '../../api/client'
import { desktop } from '../../api/desktop'
import { ContextMenu } from '../../components/ContextMenu'
import { builtinActions, targetLimit } from './builtins'
import { browserUrl, type SelectionContext, type SelectionItem } from './model'
import { actionAvailability, selectionActions, type SelectionAction } from './registry'
import { ToolActionDialog, type ToolSelection } from './ToolActionDialog'
import { ActionsContext } from './context'
import { ServiceNetworkPicker } from '../network/ServiceNetworkPicker'
import './selection.css'

interface MenuState { context: SelectionContext; anchor: HTMLElement; x: number; y: number }
interface ToolRegistration { id: string; label: string; transform_id: string; kinds: string[]; multiple: boolean; featured: boolean }
function toolRegistrations(tool: DockerTool): ToolRegistration[] {
  const registrations = tool.source_metadata?.selection_actions
  if (!Array.isArray(registrations)) return []
  return registrations.filter((value): value is ToolRegistration => !!value && typeof value === 'object' && typeof value.id === 'string' && typeof value.label === 'string' && typeof value.transform_id === 'string' && Array.isArray(value.kinds) && value.kinds.every((kind: unknown) => typeof kind === 'string'))
}
/** Execute independent writes with bounded concurrency and report partial failures. */
async function bulk<T>(items: readonly T[], action: (item: T) => Promise<unknown>) {
  let cursor = 0, succeeded = 0
  const failures: string[] = []
  await Promise.all(Array.from({ length: Math.min(4, items.length) }, async () => {
    while (cursor < items.length) {
      const item = items[cursor++]
      try { await action(item); succeeded++ } catch (error) { failures.push(error instanceof Error ? error.message : String(error)) }
    }
  }))
  if (failures.length) throw new Error(`${succeeded} succeeded; ${failures.length} failed. ${failures[0]}`)
  return succeeded
}
export function SelectionActionsProvider({ children }: { children: ReactNode }) {
  const [menu, setMenu] = useState<MenuState | null>(null)
  const [toolSelection, setToolSelection] = useState<ToolSelection | null>(null)
  const [serviceSelection, setServiceSelection] = useState<SelectionContext | null>(null)
  const [serviceEntrySelection, setServiceEntrySelection] = useState<SelectionContext | null>(null)
  const [toolView, setToolView] = useState(false), [search, setSearch] = useState('')
  const [notice, setNotice] = useState<{ message: string; error?: boolean } | null>(null)
  const [busy, setBusy] = useState(false), busyRef = useRef(false)
  const navigate = useNavigate(), location = useLocation(), qc = useQueryClient()
  const routeRef = useRef(location.pathname); routeRef.current = location.pathname
  const projectId = location.pathname.match(/^\/projects\/([^/]+)/)?.[1] || ''
  const auth = useQuery({ queryKey: ['auth', 'session'], queryFn: api.getSession, retry: false })
  const tools = useQuery({ queryKey: ['docker', 'tools'], queryFn: api.listDockerTools, enabled: !!projectId && !!auth.data })
  const registered = useSyncExternalStore(selectionActions.subscribe, selectionActions.getSnapshot)
  useEffect(() => { const disposers = builtinActions(!!desktop()).map(action => selectionActions.register(action)); return () => disposers.forEach(dispose => dispose()) }, [])
  useEffect(() => {
    const disposers: Array<() => void> = []
    for (const tool of tools.data || []) for (const registration of toolRegistrations(tool)) {
      const id = `tool:${tool.key}:${registration.id}`
      if (selectionActions.getSnapshot().some(action => action.id === id)) continue
      disposers.push(selectionActions.register({
        id, label: registration.label, group: 'tools', tool: true, featured: registration.featured === true, kinds: registration.kinds, multiple: registration.multiple === true,
        available: context => targetLimit(context, registration.kinds),
        execute: context => setToolSelection({ tool, transformId: registration.transform_id, label: registration.label, kinds: registration.kinds, context }),
      }))
    }
    return () => disposers.forEach(dispose => dispose())
  }, [tools.data])
  // A query-string change in Sitemap selects an inspector; it doesn't change the collection.
  useEffect(() => { setMenu(null); setToolSelection(null); setServiceSelection(null); setServiceEntrySelection(null); setNotice(null) }, [location.pathname])
  const dismiss = useCallback((project: string, surface: string) => {
    setMenu(previous => previous?.context.projectId === project && previous.context.surface === surface ? null : previous)
  }, [])
  const reconcile = useCallback((project: string, surface: string, items: SelectionItem[]) => {
    const current = new Map(items.map(item => [item.id, JSON.stringify(item)]))
    setMenu(previous => previous?.context.projectId === project && previous.context.surface === surface && previous.context.items.some(item => current.get(item.id) !== JSON.stringify(item)) ? null : previous)
  }, [])
  const open = useCallback((context: SelectionContext, anchor: HTMLElement, point?: { x: number; y: number }) => {
    const bounds = anchor.getBoundingClientRect()
    setNotice(null); setSearch(''); setToolView(false)
    setMenu({ context, anchor, x: point?.x ?? bounds.right, y: point?.y ?? bounds.bottom + 4 })
  }, [])
  function close(restore = false) { if (restore && menu?.anchor.isConnected) menu.anchor.focus({ preventScroll: true }); setMenu(null) }
  async function command(id: string, context: SelectionContext) {
    const { projectId: project, items } = context, first = items[0]
    const url = browserUrl(first), prefix = `/projects/${project}`, originRoute = routeRef.current
    if (id === 'service-network') { setServiceSelection(context); return }
    if (id === 'service-entry-point') { setServiceEntrySelection(context); return }
    if (id === 'collaborator-reference') { navigate(`${prefix}/collaborator`, { state: { collaboratorSource: { endpoint: url || '', capture_id: first.trafficId || '' } } }); return }
    if (id === 'copy') { await navigator.clipboard.writeText(items.flatMap(item => item.urls.length ? item.urls : [item.value]).join('\n')); return }
    if (id === 'open-web') { if (url) window.open(url, '_blank', 'noopener,noreferrer'); return }
    if (id === 'open-awe') {
      if (!url) throw new Error('Selection does not contain a web address')
      const session = await api.createBrowserSession(project)
      qc.setQueryData<BrowserSession[]>(['browser', project], current => [session, ...(current || []).filter(item => item.id !== session.id)])
      if (routeRef.current === originRoute) navigate(`${prefix}/browser?session=${encodeURIComponent(session.id)}`, { state: { browserNavigation: { projectId: project, sessionId: session.id, url } } })
      return
    }
    if (id === 'crawl') { if (url) navigate(`${prefix}/crawler`, { state: { crawlUrl: url } }); return }
    if (id === 'repeater' || id === 'intruder') {
      const detail = await api.getTraffic(project, first.trafficId!)
      if (routeRef.current === originRoute) navigate(`${prefix}/${id}`, { state: { request: { method: detail.method, url: String(detail.request.url ?? browserUrl(first)), headers: detail.request.headers ?? {}, body: String(detail.request.body ?? '') } } })
      return
    }
    if (id === 'review') {
      const reviewed = !items.every(item => item.result?.reviewed)
      await bulk(items, async item => {
        const result = item.result!
        const response = await api.setResultReviewed(project, { category: result.category, result_key: result.key, reviewed })
        qc.setQueriesData<StoredResult[]>({ queryKey: ['projects', project, 'results'] }, rows => rows?.map(row => row.category === result.category && row.result_key === result.key ? { ...row, reviewed: response.reviewed } : row))
      })
    } else if (id === 'remove-result') {
      if (!confirm(items.length === 1 ? 'Remove this result? This cannot be undone.' : `Remove these ${items.length} results? This cannot be undone.`)) return
      await bulk(items, async item => {
        const result = item.result!
        await api.deleteResult(project, { category: result.category, result_key: result.key, ...(result.sessionId ? { session_id: result.sessionId } : {}) })
        qc.setQueriesData<StoredResult[]>({ queryKey: ['projects', project, 'results'] }, rows => rows?.filter(row => row.category !== result.category || row.result_key !== result.key))
      })
    } else if (id === 'remove-traffic') {
      if (!confirm(`Delete ${items.length === 1 ? 'this captured request' : `these ${items.length} captured requests`}?`)) return
      await bulk(items, async item => {
        await api.deleteTraffic(project, item.trafficId!)
        qc.setQueryData<TrafficEntry[]>(['projects', project, 'traffic'], rows => rows?.filter(row => row.id !== item.trafficId))
        qc.removeQueries({ queryKey: ['projects', project, 'traffic', item.trafficId] })
      })
    } else if (id === 'evidence') {
      try { await bulk(items, item => api.createTrafficEvidence(project, item.trafficId!)) }
      finally { void qc.invalidateQueries({ queryKey: ['projects', project, 'evidence'] }) }
    }
    if (routeRef.current === originRoute) setNotice({ message: 'Action completed.' })
  }
  async function execute(action: SelectionAction) {
    if (!menu || busyRef.current) return
    const context = menu.context, originRoute = routeRef.current
    close(true); busyRef.current = true; setBusy(true)
    try { await selectionActions.execute(action.id, context, { command }) }
    catch (error) { if (routeRef.current === originRoute) setNotice({ message: error instanceof Error ? error.message : String(error), error: true }) }
    finally { busyRef.current = false; setBusy(false) }
  }
  const visible = menu ? registered.filter(action => actionAvailability(action, menu.context) !== false) : []
  const shown = visible.filter(action => toolView ? action.tool && String(typeof action.label === 'function' ? action.label(menu!.context) : action.label).toLowerCase().includes(search.toLowerCase()) : !action.tool || action.featured)
  let previousGroup = ''
  return <ActionsContext.Provider value={{ open, reconcile, dismiss, markServiceEntryPoint: setServiceEntrySelection, linkCollaboratorReference: context => { void command('collaborator-reference', context) } }}>{children}
    {notice && <div className={`selection-notice ${notice.error ? 'error' : 'success'}`} role={notice.error ? 'alert' : 'status'}>{notice.message}<button type="button" aria-label="Dismiss action notification" onClick={() => setNotice(null)}>×</button></div>}
    {menu && <ContextMenu x={menu.x} y={menu.y} anchor={menu.anchor} label={menu.context.surface === 'results' ? 'Result actions' : `${menu.context.surface === 'history' ? 'History' : menu.context.surface === 'sitemap' ? 'Sitemap' : menu.context.surface.charAt(0).toUpperCase() + menu.context.surface.slice(1)} actions`} onClose={close}>
      {toolView && <><button role="menuitem" type="button" onClick={() => { setToolView(false); setSearch('') }}>← All actions</button><input className="selection-tool-search" aria-label="Search tool actions" placeholder="Search tools…" value={search} onChange={event => setSearch(event.target.value)} /></>}
      {shown.map(action => {
        const availability = actionAvailability(action, menu.context), label = typeof action.label === 'function' ? action.label(menu.context) : action.label
        const separator = previousGroup && previousGroup !== action.group; previousGroup = action.group
        return <div className="selection-menu-entry" key={action.id}>{separator && <div role="separator" />}{action.id === 'open-web' && availability === true ? <a role="menuitem" tabIndex={-1} href={browserUrl(menu.context.items[0])!} target="_blank" rel="noopener noreferrer" onClick={() => close(true)}>{label}</a> : <button role="menuitem" type="button" tabIndex={-1} className={action.group === 'danger' ? 'danger' : ''} disabled={busy || availability !== true} title={typeof availability === 'string' ? availability : undefined} onClick={() => { if (action.id === 'tool-picker') setToolView(true); else void execute(action) }}>{label}</button>}</div>
      })}

      {toolView && !shown.length && <p className="muted">{tools.isFetching ? 'Loading tool actions…' : 'No matching tool actions.'}</p>}
      {toolView && tools.error && <div className="selection-menu-entry"><p className="error">{tools.error.message}</p><button role="menuitem" type="button" onClick={() => void tools.refetch()}>Retry loading tools</button></div>}
    </ContextMenu>}
    {toolSelection && <ToolActionDialog selection={toolSelection} onClose={() => setToolSelection(null)} />}
    {serviceSelection && <ServiceNetworkPicker project={serviceSelection.projectId} source={{ kind: 'selection', context: serviceSelection }} onClose={() => setServiceSelection(null)} />}
    {serviceEntrySelection && <ServiceNetworkPicker project={serviceEntrySelection.projectId} source={{ kind: 'selection', context: serviceEntrySelection }} entryPoint onClose={() => setServiceEntrySelection(null)} />}
    {busy && <span className="selection-live-status" role="status">Running selection action…</span>}
  </ActionsContext.Provider>
}
