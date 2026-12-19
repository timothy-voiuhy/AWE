import { useEffect, useMemo, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useSearchParams } from 'react-router-dom'
import { useNavigationState } from '../navigation/useNavigationState'
import { validStringArray } from '../navigation/navigationStore'
import { api } from '../../api/client'
import { HttpMessageView } from '../testing/HttpMessageView'
import { serializeMessage } from '../testing/httpMessage'
import { proxyApi, type PendingRequest, type ProxyLog, type ProxySettings, type ProxyStatus } from './proxyApi'
import './proxy.css'

const tabs = ['activity', 'intercept', 'controls', 'logs'] as const
const clock = (value: string) => new Date(value).toLocaleString()
const lines = (text: string) => text.split('\n').map(line => line.trim()).filter(Boolean)

export default function ProxyPage() {
  const [params, setParams] = useSearchParams()
  const tab = tabs.find(value => value === params.get('tab')) || 'activity'
  const client = useQueryClient()
  const status = useQuery({ queryKey: ['proxy', 'status'], queryFn: proxyApi.status, refetchInterval: 2000, retry: false })
  const info = useQuery({ queryKey: ['proxy', 'info'], queryFn: api.getProxyInfo })
  const update = useMutation({ mutationFn: proxyApi.update, onSuccess: result => {
    client.setQueryData(['proxy', 'status'], result)
    void client.invalidateQueries({ queryKey: ['proxy', 'pending'] })
  } })
  const settings = status.data?.settings
  const online = Boolean(status.data?.online)
  const stats = status.data?.stats || {}
  const [notice, setNotice] = useState('')
  const endpoint = info.data ? `${info.data.scheme}://${info.data.host}:${info.data.port}` : ''
  return <main className="page feature-page proxy-page">
    <header className="proxy-header">
      <div><p className="eyebrow">Global network service</p><h1>Proxy</h1><p className="muted">Activity and runtime controls across all projects and connected devices.</p></div>
      <div className="proxy-header-actions"><span className={`proxy-status ${online ? settings?.paused || status.data?.maintenance ? 'paused' : 'online' : ''}`} role="status">{status.isPending ? 'Connecting…' : !online ? 'Unavailable' : status.data?.maintenance ? 'Maintenance' : settings?.paused ? 'Paused' : 'Listening'}</span>
        <button disabled={!online || !settings || update.isPending || status.data?.maintenance} onClick={() => update.mutate({ paused: !settings?.paused })}>{settings?.paused ? 'Resume traffic' : 'Pause traffic'}</button>
      </div>
    </header>
    <div className="proxy-connection-bar"><code>{endpoint || 'Proxy address unavailable'}</code><button disabled={!endpoint} onClick={() => void navigator.clipboard.writeText(endpoint).then(() => setNotice('Proxy address copied.')).catch(() => setNotice('Clipboard unavailable. Select and copy the address.'))}>Copy address</button><a href="/api/v1/proxy/certificate" download>Download CA certificate</a>{info.data?.username && <small>Authentication required · {info.data.username}</small>}</div>
    {notice && <p className="muted" role="status">{notice}</p>}
    {(status.isError || status.data?.error) && <p className="error" role="alert">{status.error?.message || status.data?.error}. The console reconnects automatically.</p>}
    {update.isError && <p className="error" role="alert">{update.error.message}</p>}
    {update.isSuccess && <p className="muted" role="status">Runtime settings applied.</p>}
    <section className="proxy-metrics" aria-label="Proxy statistics">
      {[['Active connections', 'active_connections'], ['Observed HTTP requests', 'observed_requests'], ['Stored HTTP captures', 'captured_requests'], ['Pending interception', 'pending_intercepts'], ['Capture queues · HTTP / WS', 'capture_queue_depth'], ['HTTP storage errors / drops', 'storage_errors']].map(([label, key]) => <article key={key}><span>{label}</span><strong>{online ? key === 'storage_errors' ? `${stats[key] || 0} / ${stats.dropped_requests || 0}` : key === 'capture_queue_depth' ? `${stats[key] || 0} / ${stats.websocket_queue_depth || 0}` : (stats[key] || 0).toLocaleString() : '—'}</strong></article>)}
    </section>
    <div className="proxy-run-note muted">Counters and controls apply to the current proxy run.{status.data?.listener?.protocols?.length ? ` Protocols: ${status.data.listener.protocols.join(' · ')}.` : ''}{status.data?.started_at ? ` Started ${clock(new Date(status.data.started_at * 1000).toISOString())}.` : ''}</div>
    <nav className="proxy-tabs" aria-label="Proxy sections">{tabs.map(value => <button key={value} aria-current={tab === value ? 'page' : undefined} onClick={() => setParams(value === 'activity' ? {} : { tab: value })}>{value === 'intercept' ? 'Intercept queue' : value[0].toUpperCase() + value.slice(1)}</button>)}</nav>
    <section className="proxy-content">
      {tab === 'activity' && <Activity />}
      {tab === 'intercept' && <Intercept online={online} settings={settings} busy={update.isPending} onToggle={() => update.mutate({ intercept_enabled: !settings?.intercept_enabled })} />}
      {tab === 'controls' && (settings ? <Controls key={JSON.stringify(settings)} settings={settings} busy={update.isPending} apply={patch => update.mutate(patch)} /> : <p className="empty">Connect to the proxy to change its settings.</p>)}
      {tab === 'logs' && <Logs online={online} />}
    </section>
  </main>
}

const ACTIVITY_PAGE_SIZE = 20

function Activity() {
  const [project, setProject] = useNavigationState('proxy:activity:project',''), [search, setSearch] = useNavigationState('proxy:activity:search',''), [selected, setSelected] = useNavigationState('proxy:activity:selected','')
  const [inspected, setInspected] = useState('')
  const [live, setLive] = useNavigationState('proxy:activity:live',true)
  const [cursors, setCursors] = useNavigationState('proxy:activity:cursors',[''],value=>validStringArray(value)&&value.length>0), [page, setPage] = useNavigationState('proxy:activity:page',0,value=>typeof value==='number'&&Number.isInteger(value)&&value>=0)
  const projects = useQuery({ queryKey: ['projects'], queryFn: api.listProjects })
  const traffic = useQuery({
    queryKey: ['proxy', 'activity', project, search, cursors[Math.min(page,cursors.length-1)]],
    queryFn: () => proxyApi.activityPage(project, search, cursors[Math.min(page,cursors.length-1)]),
    refetchInterval: live && page === 0 ? 2000 : false,
  })
  const rows = traffic.data?.items || []
  function resetPages() { setCursors(['']); setPage(0); setSelected('') }
  function nextPage() {
    const cursor = traffic.data?.next_cursor
    if (!cursor) return
    setCursors(current => [...current.slice(0, page + 1), cursor])
    setPage(current => current + 1)
  }
  return <div className="proxy-activity">
    <div className="proxy-toolbar">
      <label>Project<select value={project} onChange={event => { setProject(event.target.value); resetPages() }}><option value="">All projects and devices</option><option value="unassigned">Unassigned / external devices</option>{projects.data?.map(item => <option value={item.id} key={item.id}>{item.name}</option>)}</select></label>
      <label>Filter activity<input maxLength={200} placeholder="Host, path, method or status" value={search} onChange={event => { setSearch(event.target.value); resetPages() }} /></label>
      <button onClick={() => setLive(value => !value)}>{live ? 'Pause updates' : 'Resume updates'}</button>
      <button disabled={traffic.isFetching} onClick={() => void traffic.refetch()}>Refresh activity</button>
    </div>
    {traffic.isError && <p className="error" role="alert">{traffic.error.message}</p>}
    <div data-view-scroll={JSON.stringify(['proxy-activity',project,search,page])} data-view-ready={traffic.isSuccess} className="proxy-table-scroll"><table aria-label="Proxy traffic"><thead><tr><th>Method</th><th>Host</th><th>Path</th><th>Time</th><th>Status</th><th>Source</th></tr></thead><tbody>{rows.map(row => <tr key={row.id} className={selected === row.id ? 'selected' : ''}><td>{row.method}</td><td title={row.host}>{row.host}</td><td><button className="proxy-path" title={row.request.url ? String(row.request.url) : row.path} aria-haspopup="dialog" onClick={() => { setSelected(row.id); setInspected(row.id) }}>{row.path}</button></td><td><time dateTime={row.timestamp}>{clock(row.timestamp)}</time></td><td>{row.status_code}</td><td>{row.tool_source || 'Browser / device'}</td></tr>)}</tbody></table>{!rows.length && <p className="empty">{traffic.isPending ? 'Loading captures…' : 'No matching HTTP captures. Route a browser or device through the proxy with capture enabled.'}</p>}</div>
    <nav className="proxy-pagination" aria-label="Traffic pages">
      <span role="status">Page {page + 1}{rows.length ? ` · ${page * ACTIVITY_PAGE_SIZE + 1}–${page * ACTIVITY_PAGE_SIZE + rows.length}` : ''} · 20 per page</span>
      <button type="button" aria-label="Previous traffic page" title="Previous page" disabled={page === 0 || traffic.isFetching} onClick={() => setPage(current => current - 1)}><svg viewBox="0 0 24 24" aria-hidden="true"><path d="m15 18-6-6 6-6" /></svg></button>
      <button type="button" aria-label="Next traffic page" title="Next page" disabled={!traffic.data?.next_cursor || traffic.isFetching} onClick={nextPage}><svg viewBox="0 0 24 24" aria-hidden="true"><path d="m9 6 6 6-6 6" /></svg></button>
    </nav>
    {inspected && <CaptureDialog id={inspected} onClose={() => setInspected('')} />}
  </div>
}

function CaptureDialog({ id, onClose }: { id: string; onClose: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null)
  const detail = useQuery({ queryKey: ['proxy', 'capture', id], queryFn: () => proxyApi.capture(id) })
  useEffect(() => { if (!dialog.current?.open) dialog.current?.showModal() }, [])
  return <dialog ref={dialog} className="proxy-capture-dialog" aria-label="Capture details" onClose={onClose} onClick={event => {
    if (event.target !== event.currentTarget) return
    const rect = event.currentTarget.getBoundingClientRect()
    if (event.clientX < rect.left || event.clientX > rect.right || event.clientY < rect.top || event.clientY > rect.bottom) event.currentTarget.close()
  }}>
    <header><div><h2>Request / response</h2>{detail.data && <p>{detail.data.method} {String(detail.data.request.url || detail.data.host + detail.data.path)}</p>}</div><button type="button" aria-label="Close capture details" autoFocus onClick={() => dialog.current?.close()}>×</button></header>
    {detail.isPending && <p role="status">Loading messages…</p>}
    {detail.isError && <p className="error" role="alert">{detail.error.message}</p>}
    {detail.data && <div className="proxy-message-pair"><HttpMessageView label="Proxy request" value={serializeMessage(detail.data.request)} /><HttpMessageView label="Proxy response" value={serializeMessage(detail.data.response)} /></div>}
  </dialog>
}

function Controls({ settings, busy, apply }: { settings: ProxySettings; busy: boolean; apply: (patch: Partial<ProxySettings>) => void }) {
  const [capture, setCapture] = useState(settings.capture_enabled), [patterns, setPatterns] = useState(settings.capture_patterns.join('\n'))
  const [intercept, setIntercept] = useState(settings.intercept_patterns.join('\n')), [level, setLevel] = useState(settings.log_level)
  function save(patch: Partial<ProxySettings>) { apply(patch) }
  return <div className="proxy-controls">
    <p className="muted proxy-controls-note">Changes take effect immediately for every client and reset when the proxy restarts. Pausing traffic disconnects active HTTP and WebSocket streams. Capture filters control storage; they do not block forwarding or replace project scope.</p>
    <form onSubmit={event => { event.preventDefault(); save({ capture_enabled: capture, capture_patterns: lines(patterns) }) }}><fieldset disabled={busy}><legend>Traffic capture</legend><label className="proxy-check"><input type="checkbox" checked={capture} onChange={event => setCapture(event.target.checked)} />Store HTTP and WebSocket traffic</label><label>Capture host patterns<textarea value={patterns} onChange={event => setPatterns(event.target.value)} spellCheck={false} rows={5} /></label><small>Regular expressions, one per line. A dot (.) captures all hosts. An empty list captures none. Existing WebSocket captures resume storing frames when re-enabled.</small><button type="submit">Apply capture settings</button></fieldset></form>
    <form onSubmit={event => { event.preventDefault(); save({ intercept_patterns: lines(intercept) }) }}><fieldset disabled={busy}><legend>Request interception</legend><label>Intercept host patterns<textarea value={intercept} onChange={event => setIntercept(event.target.value)} spellCheck={false} rows={5} /></label><small>Empty applies no additional host restriction. Enable interception in the Intercept queue. Turning it off forwards waiting requests unchanged. Unresolved requests automatically forward after five minutes.</small><button type="submit">Apply interception filters</button></fieldset></form>
    <form onSubmit={event => { event.preventDefault(); save({ log_level: level }) }}><fieldset disabled={busy}><legend>Runtime logging</legend><label>Log verbosity<select value={level} onChange={event => setLevel(event.target.value)}>{['DEBUG', 'INFO', 'WARNING', 'ERROR'].map(value => <option key={value}>{value}</option>)}</select></label><small>INFO includes HTTP activity. The console retains the latest 2,000 log entries for this run. Logs show original URL credentials, query strings, and fragments. Full captures remain available in Activity.</small><button type="submit">Apply log level</button></fieldset></form>
  </div>
}

function Intercept({ online, settings, busy, onToggle }: { online: boolean; settings: ProxySettings | null | undefined; busy: boolean; onToggle: () => void }) {
  const client = useQueryClient()
  const pending = useQuery({ queryKey: ['proxy', 'pending'], queryFn: proxyApi.pending, enabled: online, refetchInterval: online ? 1000 : false, retry: false })
  const [selected, setSelected] = useState('')
  const resolve = useMutation({ mutationFn: ({ row, decision }: { row: PendingRequest; decision: 'forward' | 'drop' }) => proxyApi.resolve(row.id, decision), onSuccess: () => void client.invalidateQueries({ queryKey: ['proxy', 'pending'] }) })
  const row = pending.data?.find(item => item.id === selected) || pending.data?.[0]
  let body = ''
  if (row) { try { body = new TextDecoder().decode(Uint8Array.from(atob(row.body_b64), char => char.charCodeAt(0))) } catch { body = '[Binary body — forwarded unchanged]' } }
  return <div className="proxy-intercept"><div className="proxy-toolbar"><button disabled={!online || busy} onClick={onToggle}>{settings?.intercept_enabled ? 'Disable interception' : 'Enable interception'}</button><span className="muted">{online ? `${pending.data?.length || 0} requests waiting · ${settings?.intercept_in_scope_only ? 'Project scope filter enabled. ' : ''}Turning interception off forwards waiting requests.` : 'Proxy unavailable — reconnecting…'}</span></div>
    {(pending.isError || resolve.isError) && <p className="error" role="alert">{pending.error?.message || resolve.error?.message}</p>}
    <div className="proxy-intercept-layout"><aside aria-label="Waiting requests">{pending.data?.map(item => <button key={item.id} aria-pressed={row?.id === item.id} title={item.url} onClick={() => setSelected(item.id)}><b>{item.method}</b> {item.host}<small>{item.url}</small></button>)}{!pending.data?.length && <p className="empty">No requests waiting for a decision.</p>}</aside>{row && <section className="proxy-intercept-detail"><div className="proxy-toolbar"><button disabled={!online || resolve.isPending} onClick={() => resolve.mutate({ row, decision: 'forward' })}>Forward unchanged</button><button className="danger" disabled={!online || resolve.isPending} onClick={() => resolve.mutate({ row, decision: 'drop' })}>Drop request</button></div><HttpMessageView label="Intercepted request" value={serializeMessage({ method: row.method, url: row.url, headers: row.headers, body })} /></section>}</div>
  </div>
}

function Logs({ online }: { online: boolean }) {
  const [entries, setEntries] = useState<ProxyLog[]>([]), [live, setLive] = useState(true), [follow, setFollow] = useState(true)
  const [level, setLevel] = useState('ALL'), [search, setSearch] = useState(''), [error, setError] = useState(''), [notice, setNotice] = useState('')
  const cursor = useRef({ id: 0, session: '' }), scroll = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!live || !online) return
    let disposed = false
    let timer: ReturnType<typeof setTimeout>
    async function poll() {
      try {
        const result = await proxyApi.logs(cursor.current.id, cursor.current.session)
        if (disposed) return
        cursor.current = { id: result.cursor, session: result.session_id }
        setEntries(current => [...(result.reset ? [] : current), ...result.entries].slice(-1000))
        setError('')
        if (result.reset) setNotice('Proxy restarted. Showing logs for the new run.')
        else if (result.truncated) setNotice('Older entries expired from the proxy buffer. Showing available entries.')
      } catch (failure) { if (!disposed) setError(failure instanceof Error ? failure.message : 'Could not read logs') }
      if (!disposed) timer = setTimeout(() => void poll(), 1500)
    }
    void poll()
    return () => { disposed = true; clearTimeout(timer) }
  }, [live, online])
  const visible = useMemo(() => entries.filter(row => (level === 'ALL' || row.level === level) && `${row.source} ${row.message}`.toLowerCase().includes(search.toLowerCase())), [entries, level, search])
  useEffect(() => { if (follow && scroll.current) scroll.current.scrollTop = scroll.current.scrollHeight }, [visible, follow])
  const text = () => visible.map(row => `${row.timestamp} [${row.level}] ${row.source}: ${row.message}`).join('\n')
  function download() {
    const url = URL.createObjectURL(new Blob([text()], { type: 'text/plain;charset=utf-8' }))
    const anchor = document.createElement('a'); anchor.href = url; anchor.download = `awe-proxy-${new Date().toISOString().replace(/[:.]/g, '-')}.log`; anchor.click(); setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
  return <div className="proxy-logs"><div className="proxy-toolbar"><label>Level<select value={level} onChange={event => setLevel(event.target.value)}>{['ALL', 'DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL'].map(value => <option key={value}>{value}</option>)}</select></label><label>Search logs<input value={search} onChange={event => setSearch(event.target.value)} placeholder="Message or source" /></label><button onClick={() => setLive(value => !value)}>{live ? 'Pause log updates' : 'Resume log updates'}</button><label className="proxy-check"><input type="checkbox" checked={follow} onChange={event => setFollow(event.target.checked)} />Follow latest</label><button disabled={!visible.length} onClick={() => void navigator.clipboard.writeText(text()).then(() => setNotice('Visible logs copied.')).catch(() => setError('Clipboard unavailable. Download the logs instead.'))}>Copy logs</button><button disabled={!visible.length} onClick={download}>Download logs</button></div>
    <p className="muted">Current run only · showing {visible.length} of {entries.length} loaded entries (latest 1,000). Filters apply to copy and download.{!online ? ' Proxy unavailable; waiting to reconnect.' : ''}</p>
    {error && <p className="error" role="alert">{error}</p>}{notice && <p className="muted" role="status">{notice}</p>}
    <div ref={scroll} className="proxy-log-scroll" tabIndex={0} aria-label="Proxy runtime logs"><table><thead><tr><th>Time</th><th>Level</th><th>Source / message</th></tr></thead><tbody>{visible.map(row => <tr key={row.id} className={`proxy-log-${row.level.toLowerCase()}`}><td><time dateTime={row.timestamp}>{clock(row.timestamp)}</time></td><td>{row.level}</td><td><small>{row.source}</small><pre>{row.message}</pre></td></tr>)}</tbody></table>{!visible.length && <p className="empty">{online ? 'No matching log entries yet. INFO verbosity includes request activity.' : 'Connect to the proxy to read runtime logs.'}</p>}</div>
  </div>
}
