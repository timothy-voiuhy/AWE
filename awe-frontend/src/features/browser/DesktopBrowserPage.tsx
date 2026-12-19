import { useEffect, useRef, useState, type FormEvent } from 'react'
import { Link, useParams, useSearchParams } from 'react-router-dom'
import { browserRequest, desktop, type DesktopTab } from '../../api/desktop'
import { OptionsMenu } from '../../components/OptionsMenu'
import { BrowserExtensions } from './BrowserExtensions'
import { useAppSettings } from '../settings/preferences'
import { TorToggle } from '../settings/TorToggle'
import { useBrowserNavigationRequest } from './browserNavigation'
import { browserAddress } from './browserAddress'
import { BrowserAddressInput } from './BrowserAddressInput'
import { useSelectionActions } from '../selection/context'
import { endpointSelection } from '../selection/model'

export function DesktopBrowserPage() {
  const { projectId = '' } = useParams()
  const selectionActions = useSelectionActions()
  const preferences = useAppSettings()
  const [params] = useSearchParams()
  const [tabs, setTabs] = useState<DesktopTab[]>([])
  const [active, setActive] = useState(params.get('session') || '')
  const [url, setUrl] = useState('')
  const [error, setError] = useState('')
  const [context, setContext] = useState(preferences.browser.defaultSession)
  const [download, setDownload] = useState('')
  const [zoom, setZoom] = useState(0)
  const [find, setFind] = useState('')
  const [snapshot, setSnapshot] = useState<{ id: string; src: string } | null>(null)
  const [extensionsOpen, setExtensionsOpen] = useState(false)
  const host = useRef<HTMLDivElement>(null)
  const controls = useRef<HTMLElement>(null)
  const focusNewTab = useRef('')
  const activeTab = useRef(active)
  const editedTab = useRef('')
  const addressTab = useRef(active)
  activeTab.current = active
  useEffect(() => setContext(preferences.browser.defaultSession), [preferences.browser.defaultSession])
  const requestedSession = params.get('session') || ''
  useEffect(() => { if (requestedSession) setActive(requestedSession) }, [requestedSession])
  const tab = tabs.find(row => row.id === active)
  useEffect(() => setZoom(tab?.zoomOffset || 0), [tab?.id, tab?.zoomOffset])
  const currentContext = tab?.context || 'default'
  async function refresh() { const rows = await browserRequest<DesktopTab[]>('list', { project: projectId }); setTabs(rows); setActive(current => rows.some(t => t.id === current) ? current : rows.find(t => t.active)?.id || rows[0]?.id || '') }
  async function execute(operation: string, values = {}) { try { opening.clear(); setError(''); await browserRequest(operation, { project: projectId, id: active, ...values }); await refresh() } catch (e) { setError((e as Error).message) } }
  const opening = useBrowserNavigationRequest(projectId, {
    onStart: request => { editedTab.current = ''; setActive(request.sessionId); setUrl(request.url); setError('') },
    onComplete: () => { void refresh().catch(e => setError(e.message)) },
  })
  useEffect(() => {
    setActive(params.get('session') || '')
    void refresh().catch(e => setError(e.message))
    return desktop()!.subscribe(value => {
      if (Array.isArray(value)) { const rows = value.filter(t => t.project_id === projectId); setTabs(rows); setActive(current => rows.some(row => row.id === current) ? current : rows.find(row => row.active)?.id || rows[0]?.id || '') }
      else if (value && typeof value === 'object' && 'activateTab' in value && 'project' in value && value.project === projectId) setActive(String(value.activateTab))
      else if (value && typeof value === 'object' && 'focusAddress' in value) focusAddress()
      else if (value && typeof value === 'object' && 'focusFind' in value) {
        const menu = controls.current?.querySelector('details')
        if (menu) menu.open = true
        controls.current?.querySelector<HTMLInputElement>('[aria-label="Find in page"]')?.focus()
      }
      else if (value && typeof value === 'object' && 'download' in value) {
        const item = value.download as {name: string; state?: string; received?: number; total?: number}
        setDownload(item.state ? `${item.name}: ${item.state}` : `${item.name}: ${Math.round((item.received || 0) / 1024)} / ${Math.round((item.total || 0) / 1024)} KB`)
      }
    })
    // Project changes reset native attachment; state updates arrive over IPC.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [projectId])
  const requestedNavigation = opening.pending || opening.error
  const currentAddress = requestedNavigation?.sessionId === active ? requestedNavigation.url : tab?.url === 'about:blank' ? '' : tab?.url || ''
  useEffect(() => {
    if (addressTab.current !== active) { addressTab.current = active; editedTab.current = '' }
    if (editedTab.current !== active || !active) setUrl(currentAddress)
  }, [active, currentAddress])
  useEffect(() => { if (active && focusNewTab.current === active && tab) { focusNewTab.current = ''; focusAddress() } }, [active, tab])
  useEffect(() => { setError('') }, [active, tab?.url, tab?.loading, tab?.error])
  useEffect(() => {
    const element = host.current
    if (!element || !active) { void desktop()!.invoke('hide').catch(() => {}); return }
    let disposed = false, overlayOpen = false, generation = 0
    const position = () => {
      const rect = element.getBoundingClientRect()
      const modal = document.querySelector('dialog[open], [role="dialog"], .page-options[open]')
      if (document.hidden) { overlayOpen = false; generation++; void desktop()!.invoke('hide').catch(() => {}); return }
      if (modal) {
        if (overlayOpen) return
        overlayOpen = true
        const current = ++generation
        // Native views sit above the renderer. Paint a preview before detaching
        // the live view so HTML menus can overlap the page without a white flash.
        void (async () => {
          try {
            const src = await browserRequest<string>('capture', { project: projectId, id: active })
            if (disposed || current !== generation) return
            if (src) {
              const preview = new Image(); preview.src = src; await preview.decode()
              if (disposed || current !== generation) return
              setSnapshot({ id: active, src })
              await new Promise<void>(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve())))
            }
            if (!disposed && current === generation) await desktop()!.invoke('hide')
          } catch (e) {
            if (!disposed && current === generation) { setError((e as Error).message); void desktop()!.invoke('hide').catch(() => {}) }
          }
        })()
        return
      }
      if (overlayOpen) { overlayOpen = false; generation++ }
      void browserRequest('show', { project: projectId, id: active, bounds: { x: rect.x, y: rect.y, width: rect.width, height: rect.height } }).then(() => {
        if (!disposed && !overlayOpen) setSnapshot(null)
      }).catch(e => { if (!disposed) setError(e.message) })
    }
    const resize = new ResizeObserver(position), mutations = new MutationObserver(position)
    resize.observe(element); mutations.observe(document.body, { childList: true, subtree: true, attributes: true, attributeFilter: ['open'] })
    window.addEventListener('resize', position); window.addEventListener('scroll', position, true); document.addEventListener('visibilitychange', position)
    position()
    return () => { disposed = true; generation++; resize.disconnect(); mutations.disconnect(); window.removeEventListener('resize', position); window.removeEventListener('scroll', position, true); document.removeEventListener('visibilitychange', position); void desktop()!.invoke('hide').catch(() => {}) }
  }, [active, projectId])
  async function create() {
    try { const row = await browserRequest<DesktopTab>('create', { project: projectId, context }); opening.clear(); focusNewTab.current = row.id; await refresh(); setActive(row.id) } catch (e) { setError((e as Error).message) }
  }
  function focusAddress() { const input = controls.current?.querySelector<HTMLInputElement>('[aria-label="Browser address"]'); input?.focus(); input?.select() }
  async function navigate(event: FormEvent) {
    event.preventDefault()
    const id = active, address = url
    try {
      const destination = browserAddress(address)
      editedTab.current = ''
      setUrl(destination)
      setError('')
      opening.clear()
      const row = await browserRequest<DesktopTab>('navigate', { project: projectId, id, url: destination })
      if (activeTab.current === id) setUrl(current => current === destination ? row.url : current)
      await refresh()
    } catch (e) { if (activeTab.current === id) setError((e as Error).message) }
  }
  function action(action: string, value?: string | number) { void execute('action', { action, value }) }
  return <main className="page feature-page browser-page desktop-browser-page">
    <section ref={controls} className="panel desktop-browser-controls" aria-label="Browser controls">
      <TorToggle key={active||'browser'} projectId={projectId} scope={active?`browser:${active}`:'browser'} label={active?'this browser tab':'new browser tabs'} actualMode={tab?.routing_mode} onApplied={async()=>{if(active)await browserRequest('refresh-routing',{project:projectId,id:active});await refresh()}}/>
      <button className="desktop-browser-icon" aria-label="Back" title="Back" disabled={!tab?.can_go_back} onClick={() => action('back')}><svg viewBox="0 0 24 24" aria-hidden="true"><path d="m12 5-7 7 7 7M5 12h14" /></svg></button>
      <button className="desktop-browser-icon" aria-label="Forward" title="Forward" disabled={!tab?.can_go_forward} onClick={() => action('forward')}><svg viewBox="0 0 24 24" aria-hidden="true"><path d="m12 5 7 7-7 7M5 12h14" /></svg></button>
      <button className="desktop-browser-icon" aria-label={tab?.loading ? 'Stop' : 'Reload'} title={tab?.loading ? 'Stop' : 'Reload'} disabled={!tab} onClick={() => action(tab?.loading ? 'stop' : 'reload')}><svg viewBox="0 0 24 24" aria-hidden="true">{tab?.loading ? <path d="M6 6h12v12H6z" /> : <path d="M20 7v5h-5M20 12a8 8 0 1 0-2.3 5.7" />}</svg></button>
      <select aria-label="Browser tabs" title={tab ? `${tab.title || 'New tab'} · ${currentContext}` : 'Browser tabs'} value={active} disabled={!tabs.length} onChange={e => setActive(e.target.value)}>
        {!tabs.length && <option value="">No tabs</option>}
        {tabs.map(row => <option key={row.id} value={row.id}>{row.title || 'New tab'}</option>)}
      </select>
      <form onSubmit={navigate}><BrowserAddressInput value={url} onChange={value => { editedTab.current = active; setUrl(value) }} onRestore={() => { editedTab.current = ''; setUrl(currentAddress) }} disabled={!tab}/></form>
      <button type="button" className="desktop-browser-icon" aria-label="Open new tab" title="New tab" onClick={() => void create()}><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 5v14M5 12h14" /></svg></button>
      <button type="button" className="desktop-browser-icon" aria-label="Close current tab" title="Close tab" disabled={!tab} onClick={() => void execute('close')}><svg viewBox="0 0 24 24" aria-hidden="true"><path d="m6 6 12 12M18 6 6 18" /></svg></button>
      <BrowserExtensions projectId={projectId} tabId={tab?.id || ''} open={extensionsOpen} onClose={() => setExtensionsOpen(false)} />
      <OptionsMenu label="Browser options">
        <button disabled={!endpointSelection(projectId, 'browser', tab?.url || '', active)} onClick={() => { const selected = endpointSelection(projectId, 'browser', tab?.url || '', active); if (selected) selectionActions.markServiceEntryPoint(selected) }}>Mark as service entry point…</button><button disabled={!endpointSelection(projectId, 'browser', tab?.url || '', active)} onClick={() => { const selected = endpointSelection(projectId, 'browser', tab?.url || '', active); if (selected) selectionActions.linkCollaboratorReference(selected) }}>Link Collaborator reference…</button>
        <Link to={`/projects/${projectId}/settings#browser-settings`}>Project browser preferences</Link>
        <Link to="/settings/browser">App browser preferences</Link>
        {tab && <div className="desktop-browser-current-session"><span>Current site session</span><strong>{currentContext}</strong></div>}
        <button disabled={!tab} onClick={() => action('storage')}>Session storage</button>
        <button disabled={!tab} onClick={() => setExtensionsOpen(true)}>Extensions</button>
        <hr />
        <label className="desktop-browser-option">Session for new tabs<input aria-label="Browser session" value={context} onChange={e => setContext(e.target.value)} /></label>
        <button onClick={() => void create()}>New tab</button>
        <button disabled={!tab} onClick={() => void execute('close')}>Close tab</button>
        <button disabled={!tab} onClick={() => void execute('reset', { context: tab?.context || context })}>Reset session</button>
        <hr />
        <button disabled={!tab} onClick={() => action('devtools')}>DevTools</button>
        <button disabled={!tab || zoom <= -5} onClick={() => { const next = Math.max(-5, zoom - 1); setZoom(next); action('zoom', next) }}>Zoom out</button>
        <button disabled={!tab || zoom >= 5} onClick={() => { const next = Math.min(5, zoom + 1); setZoom(next); action('zoom', next) }}>Zoom in</button>
        <label className="desktop-browser-option">Find in page<input aria-label="Find in page" placeholder="Find in page" value={find} disabled={!tab} onChange={e => { setFind(e.target.value); action('find', e.target.value) }}/></label>
      </OptionsMenu>
    </section>
    {(error || tab?.error || opening.error?.sessionId === active) && <p className="error" role="alert">{opening.error?.sessionId === active ? opening.error.message : error || tab?.error}</p>}
    {download && <p role="status">Download: {download}</p>}
    {active ? <div ref={host} className="desktop-browser-view" aria-label="Native browser content">{snapshot?.id === active && <img className="desktop-browser-preview" src={snapshot.src} alt="" aria-hidden="true" />}</div> : <div className="panel empty"><button onClick={() => void create()}>Open a browser tab</button></div>}
  </main>
}
