import { useEffect, useMemo, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useLocation, useNavigate, useParams, useSearchParams } from 'react-router-dom'

import { OptionsMenu } from '../../components/OptionsMenu'
import { api, TrafficEntry } from '../../api/client'
import { Spinner } from '../../components/Spinner'
import { useStoredState } from '../../hooks/useStoredState'
import { useNavigationState } from '../navigation/useNavigationState'
import { trafficSelection } from '../selection/model'
import { useCollectionSelection } from '../selection/useCollectionSelection'
import { SiteMapTree } from './SiteMapTree'
import { buildSiteTrees, requestBranchIds, setBranchExpanded, stringArray } from './sitemapState'
import { HttpMessageView } from '../testing/HttpMessageView'
import { serializeMessage } from '../testing/httpMessage'

function statusClass(status: number) { return status >= 500 ? 'status-5' : status >= 400 ? 'status-4' : status >= 300 ? 'status-3' : 'status-2' }
function bodyLength(item: TrafficEntry): number | null { const response = item.response as Record<string, unknown>; const length = response.body_length; if (typeof length === 'number') return length; const body = response.body; return typeof body === 'string' ? new TextEncoder().encode(body).length : null }

export function HttpHistoryPage() {
  const { projectId = '' } = useParams(); const navigate=useNavigate();const qc=useQueryClient(); const viewKey=(name:string)=>JSON.stringify(['history',projectId,name]);const [selectedId, setSelectedId] = useNavigationState(viewKey('selected'), ''); const [query, setQuery] = useNavigationState(viewKey('query'), '');const[filtersOpen,setFiltersOpen]=useNavigationState(viewKey('filters'),false);const[scopeOnly,setScopeOnly]=useNavigationState(viewKey('scope'),true);const[method,setMethod]=useNavigationState(viewKey('method'),'');const[statusGroup,setStatusGroup]=useNavigationState(viewKey('status'),'');const[minLength,setMinLength]=useNavigationState(viewKey('length'),0);const[type,setType]=useNavigationState(viewKey('type'),'');const[detailTab,setDetailTab]=useNavigationState<'request'|'response'|'render'>(viewKey('tab'),'request');const[notice,setNotice]=useState('')
  const traffic = useQuery({ queryKey: ['projects', projectId, 'traffic'], queryFn: () => api.listTraffic(projectId), refetchInterval: 5000 })
  const scope=useQuery({queryKey:['projects',projectId,'scope'],queryFn:()=>api.getScope(projectId)});const project=useQuery({queryKey:['projects',projectId],queryFn:()=>api.getProject(projectId)});const remove=useMutation({mutationFn:(id:string)=>api.deleteTraffic(projectId,id),onSuccess:(_,id)=>{setSelectedId('');qc.setQueryData<TrafficEntry[]>(['projects',projectId,'traffic'],old=>old?.filter(x=>x.id!==id))}});const saveEvidence=useMutation({mutationFn:(id:string)=>api.createTrafficEvidence(projectId,id),onSuccess:item=>{setNotice(`Saved evidence ${item.title}.`);void qc.invalidateQueries({queryKey:['projects',projectId,'evidence']})}})
  const rows = useMemo(()=>(traffic.data??[]).filter(item=>{const response=item.response as Record<string,unknown>;const headers=(response.headers??{}) as Record<string,unknown>;const ct=String(headers['content-type']??headers['Content-Type']??'');const itemType=ct.includes('text/event-stream')?'sse':ct.includes('text/x-component')?'rsc':'http';const length=bodyLength(item);if(query&&!`${item.method} ${item.host}${item.path} ${item.status_code} ${JSON.stringify(item.request)} ${JSON.stringify(item.response)}`.toLowerCase().includes(query.toLowerCase()))return false;if(method&&item.method!==method)return false;if(statusGroup&&Math.floor(item.status_code/100)!==Number(statusGroup))return false;if(type&&itemType!==type)return false;if(minLength&&(length===null||length<minLength))return false;if(scopeOnly&&!inScope(item.host,project.data?.target??'',scope.data))return false;return true}),[traffic.data,query,method,statusGroup,type,minLength,scopeOnly,scope.data,project.data?.target])
  const listReady = traffic.isSuccess && scope.isSuccess && project.isSuccess
  const initialRequestId = !selectedId && listReady ? rows[0]?.id || '' : ''
  const inspectedId = selectedId || initialRequestId
  // Commit the initial choice once. A live list must never drive the inspector ID.
  useEffect(() => {
    if (initialRequestId) setSelectedId(previous => previous || initialRequestId)
  }, [initialRequestId, setSelectedId])
  const current = rows.find(item => item.id === inspectedId)
  const detail = useQuery({
    queryKey: ['projects', projectId, 'traffic', inspectedId],
    queryFn: () => api.getTraffic(projectId, inspectedId),
    enabled: Boolean(inspectedId),
  })
  const active = detail.data ?? current
  const selectionItems = useMemo(() => rows.map(trafficSelection), [rows])
  const selection = useCollectionSelection(projectId, 'history', selectionItems, JSON.stringify([query, method, statusGroup, type, minLength, scopeOnly]), traffic.isSuccess && scope.isSuccess && project.isSuccess)
  function requestFor(item:TrafficEntry){const req=item.request as Record<string,unknown>;return{method:item.method,url:String(req.url??`https://${item.host}${item.path}`),headers:req.headers??{},body:String(req.body??'')}}function sendRepeater(item:TrafficEntry){navigate(`/projects/${projectId}/repeater`,{state:{request:requestFor(item)}})}function sendIntruder(item:TrafficEntry){navigate(`/projects/${projectId}/intruder`,{state:{request:requestFor(item)}})}
  function reset(){setQuery('');setMethod('');setStatusGroup('');setMinLength(0);setType('')}
  return <main className="page feature-page history-page"><PageHead projectId={projectId} eyebrow="Proxy" title="HTTP History" detail="Chronological requests captured by AWE's proxy." /><section className="panel history-toolbar"><div><strong>{traffic.isPending?'…':rows.length}</strong><span> requests</span></div><OptionsMenu label="History options"><button onClick={()=>setScopeOnly(x=>!x)}>{scopeOnly?'Show all requests':'Show in-scope requests'}</button><button onClick={()=>setFiltersOpen(x=>!x)}>{filtersOpen?'Hide filters':'Show filters'}</button><button onClick={()=>void traffic.refetch()}>Refresh</button></OptionsMenu></section>{notice&&<p className="success">{notice}</p>}{filtersOpen&&<section className="panel history-filters"><input value={query} onChange={e=>setQuery(e.target.value)} placeholder="Search URL, headers, or body…"/><select value={method} onChange={e=>setMethod(e.target.value)}><option value="">All methods</option>{['GET','POST','PUT','PATCH','DELETE','OPTIONS','HEAD'].map(x=><option key={x}>{x}</option>)}</select><select value={statusGroup} onChange={e=>setStatusGroup(e.target.value)}><option value="">All statuses</option>{[2,3,4,5].map(x=><option value={x} key={x}>{x}xx</option>)}</select><select value={type} onChange={e=>setType(e.target.value)}><option value="">All types</option><option value="http">HTTP</option><option value="sse">SSE</option><option value="rsc">RSC</option></select><label>Min response bytes<input type="number" min="0" value={minLength} onChange={e=>setMinLength(Number(e.target.value))}/></label><button onClick={reset}>Reset</button></section>}{traffic.isError&&<p className="error">Could not load HTTP history: {(traffic.error as Error).message}</p>}{saveEvidence.isError&&<p className="error">{saveEvidence.error.message}</p>}{selection.toolbar}<section className="history-workbench"><div data-view-scroll={JSON.stringify(['history-table',query,method,statusGroup,type,minLength,scopeOnly])} data-view-ready={traffic.isSuccess && scope.isSuccess && project.isSuccess} className="panel history-table-wrap" tabIndex={0} onKeyDown={selection.collectionKeyDown}><table><colgroup><col style={{width:40}}/><col style={{width:48}}/><col style={{width:80}}/><col/><col style={{width:320}}/><col style={{width:220}}/><col style={{width:80}}/><col style={{width:84}}/><col style={{width:48}}/></colgroup><thead><tr><th aria-label="Selection"/><th>#</th><th>Method</th><th>Host</th><th>Path</th><th>Time</th><th>Status</th><th>Length</th><th>Actions</th></tr></thead><tbody>{rows.map((item,index)=>{const length=bodyLength(item);return <tr {...selection.rowProps(selectionItems[index])} tabIndex={0} className={inspectedId===item.id?'selected':''} onClick={event=>{setSelectedId(item.id);selection.select(item.id,event)}} key={item.id}><td className="selection-checkbox">{selection.checkbox(selectionItems[index])}</td><td>{index+1}</td><td><b>{item.method}</b></td><td>{item.host}</td><td className="history-path"><code title={item.path}>{item.path}</code></td><td className="history-time"><time dateTime={item.timestamp} title={item.timestamp}>{new Date(item.timestamp).toLocaleString()}</time></td><td><i className={statusClass(item.status_code)}>{item.status_code}</i></td><td>{length===null?'—':length}</td><td>{selection.trigger(selectionItems[index])}</td></tr>})}</tbody></table>{traffic.isPending&&<div className="empty"><Spinner label="Loading requests…" /></div>}{!traffic.isPending&&!traffic.isError&&!rows.length&&<div className="empty">No requests match the active filters.</div>}</div><section className="panel history-detail">{active?<><header><div><b>{active.method} {active.host}{active.path}</b><span>{new Date(active.timestamp).toLocaleString()}</span></div><nav><button onClick={()=>sendRepeater(active)}>Send to Repeater</button><button onClick={()=>sendIntruder(active)}>Send to Intruder</button><button onClick={()=>saveEvidence.mutate(active.id)} disabled={saveEvidence.isPending}>Save evidence</button><button className="danger" onClick={()=>{if(confirm('Delete this captured request?'))remove.mutate(active.id)}}>Delete</button></nav></header><div className="history-detail-tabs">{(['request','response','render'] as const).map(tab=><button className={detailTab===tab?'selected':''} onClick={()=>setDetailTab(tab)} key={tab}>{tab}</button>)}</div>{detail.isPending?<div className="empty"><Spinner label="Loading transaction…" /></div>:detail.isError?<p className="error">Could not load transaction details: {(detail.error as Error).message}</p>:detailTab==='request'?formatMessage(active.request):detailTab==='response'?formatMessage(active.response):<ResponseRender item={active}/>}</>:inspectedId&&detail.isPending?<div className="empty"><Spinner label="Loading transaction…" /></div>:inspectedId&&detail.isError?<p className="error" role="alert">Could not load transaction details: {detail.error.message}</p>:<div className="empty">Select a request to inspect it.</div>}</section></section></main>
}

function inScope(host:string,target:string,scope?:Awaited<ReturnType<typeof api.getScope>>){const clean=(value:string)=>value.replace(/^https?:\/\//,'').split('/')[0].split(':')[0].toLowerCase().replace(/^\*\./,'');const h=clean(host);const excluded=scope?.entries.filter(x=>!x.in_scope).map(x=>clean(x.value))??[];if(excluded.some(x=>h===x||h.endsWith(`.${x}`)))return false;const included=scope?.entries.filter(x=>x.in_scope).map(x=>clean(x.value))??[];if(!included.length){const t=clean(target);return !t||h===t||h.endsWith(`.${t}`)}return included.some(x=>h===x||(scope?.include_subdomains&&h.endsWith(`.${x}`)))}
function formatMessage(value: Record<string, unknown>) { return <HttpMessageView value={serializeMessage(value)} label={value.method ? 'Request' : 'Response'} /> }
function ResponseRender({item}:{item:TrafficEntry}){const response=item.response as Record<string,unknown>;const body=String(response.body??'');const headers=(response.headers??{}) as Record<string,unknown>;const ct=String(headers['content-type']??headers['Content-Type']??'').toLowerCase();if(ct.includes('html'))return <iframe className="response-render" sandbox="" srcDoc={body} title="Sandboxed response preview"/>;if(ct.includes('json')||ct.includes('xml')||ct.includes('javascript')||ct.startsWith('text/'))return <HttpMessageView className="response-render-code" value={body} bodyOnly contentType={ct} label="Response body"/>;return <div className="empty">Rendering is unavailable for this content type.</div>}

export function SiteMapPage() {
  const { projectId = '' } = useParams()
  return <ProjectSiteMap key={projectId} projectId={projectId} />
}

function ProjectSiteMap({ projectId }: { projectId: string }) {
  const navigate = useNavigate(), location = useLocation(), qc = useQueryClient()
  const [searchParams, setSearchParams] = useSearchParams()
  const key = (name: string) => `awe-sitemap:${projectId}:${name}`
  const [expanded, setExpanded] = useStoredState<string[]>(key('expanded'), [], stringArray)
  const [rememberedRequest, setRememberedRequest] = useStoredState(key('request'), '')
  const [query, setQuery] = useStoredState(key('query'), '')
  const [method, setMethod] = useStoredState(key('method'), '')
  const [scopeOnly, setScopeOnly] = useStoredState(key('scope'), true)
  const [hideStatic, setHideStatic] = useStoredState(key('hide-static'), true)
  const [filtersOpen, setFiltersOpen] = useStoredState(key('filters'), false)
  const [detailTab, setDetailTab] = useStoredState<'request' | 'response' | 'render'>(key('detail-tab'), 'request', value => ['request', 'response', 'render'].includes(String(value)))
  const [notice, setNotice] = useState<{ message: string } | null>(null)
  useEffect(() => {
    if (!notice) return
    const timeout = window.setTimeout(() => setNotice(null), 5000)
    return () => window.clearTimeout(timeout)
  }, [notice])
  const treeRef = useRef<HTMLElement>(null), revealRow = useRef('')
  const requestedId = searchParams.get('request') || ''
  const selectedId = requestedId || rememberedRequest
  const traffic = useQuery({ queryKey: ['projects', projectId, 'traffic'], queryFn: () => api.listTraffic(projectId), refetchInterval: 5000 })
  const scope = useQuery({ queryKey: ['projects', projectId, 'scope'], queryFn: () => api.getScope(projectId) })
  const project = useQuery({ queryKey: ['projects', projectId], queryFn: () => api.getProject(projectId) })
  const detail = useQuery({ queryKey: ['projects', projectId, 'traffic', selectedId], queryFn: () => api.getTraffic(projectId, selectedId), enabled: Boolean(selectedId) })
  const active = detail.data || traffic.data?.find(entry => entry.id === selectedId)

  function selectRequest(id: string) {
    setRememberedRequest(id)
    setSearchParams(previous => { const next = new URLSearchParams(previous); if (id) next.set('request', id); else next.delete('request'); return next }, { replace: true, state: null })
  }
  const sync = useMutation({ mutationFn: () => api.syncTrafficResults(projectId), onSuccess: data => {
    setNotice({ message: `Synced ${Object.values(data.written_by_category).reduce((a, b) => a + b, 0)} new results.` })
    void qc.invalidateQueries({ queryKey: ['projects', projectId, 'results'] })
  } })
  const removeOne = useMutation({ mutationFn: (id: string) => api.deleteTraffic(projectId, id), onSuccess: () => { selectRequest(''); void traffic.refetch() } })
  const removeTree = useMutation({ mutationFn: (input: { host: string; path: string }) => api.deleteTrafficSubtree(projectId, input.host, input.path), onSuccess: () => { selectRequest(''); void traffic.refetch() } })
  const saveEvidence = useMutation({ mutationFn: (id: string) => api.createTrafficEvidence(projectId, id), onSuccess: item => {
    setNotice({ message: `Saved evidence ${item.title}.` })
    void qc.invalidateQueries({ queryKey: ['projects', projectId, 'evidence'] })
  } })
  const scopeChange = useMutation({ mutationFn: (input: { host: string; path: string; included: boolean }) => {
    const value = input.path ? `https://${input.host}/${input.path.replace(/^\//, '')}` : input.host
    return api.updateScope(projectId, { ...scope.data!, entries: [...scope.data!.entries, { value, entry_type: input.path ? 'url' : 'domain', in_scope: input.included }] })
  }, onSuccess: (_, input) => { setNotice({ message: `${input.path || input.host} marked ${input.included ? 'in' : 'out of'} scope.` }); void scope.refetch() } })
  function changeScope(host: string, path: string, included: boolean) {
    if (!scope.data) return
    const value = path ? `https://${host}/${path.replace(/^\//, '')}` : host
    if (!scope.data.entries.some(entry => entry.value === value && entry.entry_type === (path ? 'url' : 'domain') && entry.in_scope === included)) scopeChange.mutate({ host, path, included })
  }

  const entries = useMemo(() => {
    const latest = new Map<string, TrafficEntry>()
    const endpoint = (entry: TrafficEntry) => JSON.stringify([entry.host, entry.method, entry.path])
    for (const entry of traffic.data || []) if ((!entry.tool_source || entry.tool_source === 'crawler') && !latest.has(endpoint(entry))) latest.set(endpoint(entry), entry)
    // A direct link must inspect the exact capture, including an older duplicate
    // or a transaction outside the latest 5,000 summaries.
    if (active) latest.set(endpoint(active), active)
    return [...latest.values()].filter(entry =>
      (!scopeOnly || inScope(entry.host, project.data?.target || '', scope.data)) &&
      (!method || entry.method === method) &&
      (!hideStatic || !/\.(?:css|js|png|jpe?g|gif|svg|ico|woff2?|ttf|map)(?:[?#]|$)/i.test(entry.path)) &&
      (!query || `${entry.host}${entry.path} ${entry.method} ${JSON.stringify(entry.request)} ${JSON.stringify(entry.response)}`.toLowerCase().includes(query.toLowerCase())))
  }, [traffic.data, active, scopeOnly, scope.data, project.data?.target, method, hideStatic, query])
  const trees = useMemo(() => buildSiteTrees(entries), [entries])
  const selectionItems = useMemo(() => {
    const ordered: TrafficEntry[] = []
    function visit(node: (typeof trees)[number]['root']) {
      ordered.push(...node.entries)
      for (const child of [...node.children.values()].sort((a, b) => a.name.localeCompare(b.name))) visit(child)
    }
    for (const tree of trees) visit(tree.root)
    return ordered.map(trafficSelection)
  }, [trees])
  const selection = useCollectionSelection(projectId, 'sitemap', selectionItems, JSON.stringify([query, method, scopeOnly, hideStatic]), traffic.isSuccess && scope.isSuccess && project.isSuccess && (!selectedId || !detail.isPending))


  useEffect(() => {
    const explicitReveal = searchParams.get('reveal') === '1' || Boolean(location.state?.revealRequest)
    if (!requestedId || (!explicitReveal && requestedId === rememberedRequest) || !active || !scope.data || !project.data) return
    setExpanded(previous => [...new Set([...previous, ...requestBranchIds(active)])])
    setRememberedRequest(active.id)
    setQuery(''); setMethod(''); setDetailTab('request')
    if (/\.(?:css|js|png|jpe?g|gif|svg|ico|woff2?|ttf|map)(?:[?#]|$)/i.test(active.path)) setHideStatic(false)
    if (!inScope(active.host, project.data.target, scope.data)) setScopeOnly(false)
    revealRow.current = active.id
    // Consume the reveal instruction so reloads preserve subsequent manual collapses.
    const remaining = new URLSearchParams(location.search); remaining.delete('reveal')
    navigate(location.pathname + (remaining.size ? `?${remaining}` : '') + location.hash, { replace: true, state: null })
  }, [requestedId, rememberedRequest, active, scope.data, project.data, location, searchParams, navigate, setExpanded, setRememberedRequest, setQuery, setMethod, setDetailTab, setHideStatic, setScopeOnly])

  useEffect(() => {
    if (!revealRow.current) return
    const frame = requestAnimationFrame(() => {
      const tree = treeRef.current, row = tree?.querySelector<HTMLElement>(`[data-traffic-id="${CSS.escape(revealRow.current)}"]`)
      if (!tree || !row || !row.getClientRects().length) return
      tree.scrollTop += row.getBoundingClientRect().top - tree.getBoundingClientRect().top - tree.clientHeight / 2 + row.offsetHeight / 2
      row.focus({ preventScroll: true })
      revealRow.current = ''
    })
    return () => cancelAnimationFrame(frame)
  }, [expanded, entries, selectedId])

  function requestFor(item: TrafficEntry) {
    const request = item.request
    return { method: item.method, url: String(request.url || `https://${item.host}${item.path}`), headers: request.headers || {}, body: String(request.body || '') }
  }
  const error = sync.error || removeOne.error || removeTree.error || saveEvidence.error || scopeChange.error
  return <main className="page feature-page sitemap-page">
    <PageHead projectId={projectId} eyebrow="Attack surface" title="Site Map" detail="Hierarchical hosts, paths, and captured transactions." />
    <section className="panel sitemap-toolbar">
      <div className="sitemap-search"><span>⌕</span><input value={query} onChange={event => setQuery(event.target.value)} placeholder="Filter URL, host, method, status…" /></div>
      <span className="sitemap-count"><strong>{traffic.isPending ? '…' : entries.length}</strong> endpoints</span>
      <button className={scopeOnly ? 'toggle-active' : ''} onClick={() => setScopeOnly(value => !value)}>Scope: {scopeOnly ? 'ON' : 'OFF'}</button>
      <OptionsMenu label="Site map options"><button onClick={() => setFiltersOpen(value => !value)}>{filtersOpen ? 'Hide filters' : 'Show filters'}</button><button onClick={() => void Promise.all([traffic.refetch(), scope.refetch(), project.refetch()])}>Refresh</button><button onClick={() => sync.mutate()} disabled={sync.isPending}>{sync.isPending ? 'Syncing…' : 'Sync to Results'}</button></OptionsMenu>
    </section>
    {notice && <p className="success" role="status">{notice.message}</p>}
    {traffic.isError && <p className="error">Could not load the sitemap: {traffic.error.message}</p>}
    {error && <p className="error">{error.message}</p>}
    {filtersOpen && <section className="panel sitemap-filters"><input value={query} onChange={event => setQuery(event.target.value)} placeholder="Search hosts, paths, or headers…" /><select aria-label="Filter sitemap method" value={method} onChange={event => setMethod(event.target.value)}><option value="">All methods</option>{['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'].map(value => <option key={value}>{value}</option>)}</select><label><input type="checkbox" checked={hideStatic} onChange={event => setHideStatic(event.target.checked)} /> Hide static assets</label><button onClick={() => { setQuery(''); setMethod(''); setHideStatic(true) }}>Reset</button></section>}
    <section className="sitemap-workbench">
      <aside ref={treeRef} data-view-scroll={JSON.stringify(['sitemap-tree',query,method,scopeOnly,hideStatic])} data-view-ready={traffic.isSuccess && scope.isSuccess && project.isSuccess && (!selectedId || !detail.isPending)} className="panel sitemap-tree" aria-label="Sitemap tree" tabIndex={0} onKeyDown={selection.collectionKeyDown}>{selection.toolbar}
        {traffic.isPending && <div className="empty compact"><Spinner size="small" label="Loading endpoints…" /></div>}
        <SiteMapTree selection={selection} trees={trees} expanded={expanded} selected={selectedId} onExpand={(id, open) => setExpanded(previous => setBranchExpanded(previous, id, open))} onSelect={(entry, event) => { selectRequest(entry.id); selection.select(entry.id, event) }} onDelete={(host, path) => { if (confirm(`Delete ${path || host} and all descendants?`)) removeTree.mutate({ host, path }) }} onScope={changeScope} />
        {!traffic.isPending && !traffic.isError && !trees.length && <div className="empty compact">No captured endpoints match this view.</div>}
      </aside>
      <section className="panel sitemap-detail">
        {active ? <><header><div><b>{active.method} {active.host}{active.path}</b><i className={statusClass(active.status_code)}>{active.status_code}</i></div><nav><button onClick={() => navigate(`/projects/${projectId}/crawler`, { state: { crawlUrl: String(active.request.url || `https://${active.host}${active.path}`) } })}>Crawl from here</button><button onClick={() => navigate(`/projects/${projectId}/repeater`, { state: { request: requestFor(active) } })}>Send to Repeater</button><button onClick={() => navigate(`/projects/${projectId}/intruder`, { state: { request: requestFor(active) } })}>Send to Intruder</button><button onClick={() => saveEvidence.mutate(active.id)} disabled={saveEvidence.isPending}>Save evidence</button><button className="danger" onClick={() => { if (confirm('Delete this endpoint transaction?')) removeOne.mutate(active.id) }}>Delete entry</button></nav></header>
          <div className="history-detail-tabs">{(['request', 'response', 'render'] as const).map(tab => <button className={detailTab === tab ? 'selected' : ''} onClick={() => setDetailTab(tab)} key={tab}>{tab}</button>)}</div>
          <div className="sitemap-message" role="region" aria-label={detailTab === 'request' ? 'Captured request' : detailTab === 'response' ? 'Captured response' : 'Rendered response'} tabIndex={0}>
            {detail.isPending ? <div className="empty"><Spinner label="Loading transaction…" /></div> : detail.isError ? <p className="error" role="alert">Could not load transaction details: {detail.error.message}</p> : detailTab === 'request' ? formatMessage(active.request) : detailTab === 'response' ? formatMessage(active.response) : <ResponseRender item={active} />}
          </div></> : selectedId && detail.isPending ? <div className="empty"><Spinner label="Loading transaction…" /></div> : selectedId && detail.isError ? <div className="empty"><p className="error" role="alert">Could not load this captured request: {detail.error.message}</p><button onClick={() => void detail.refetch()}>Retry</button><button onClick={() => selectRequest('')}>Clear selection</button></div> : <div className="empty">Select an endpoint to inspect its captured transaction.</div>}
      </section>
    </section>
  </main>
}

export function NetworkPage() {
  const { projectId = '' } = useParams(); const navigate=useNavigate();
  const graph=useQuery({queryKey:['projects',projectId,'network'],queryFn:()=>api.getNetworkGraph(projectId),refetchInterval:5000}); const project=useQuery({queryKey:['projects',projectId],queryFn:()=>api.getProject(projectId)}); const scope=useQuery({queryKey:['projects',projectId,'scope'],queryFn:()=>api.getScope(projectId)});
  const [query,setQuery]=useState(()=>localStorage.getItem(`network-query-${projectId}`)||''); const [kind,setKind]=useState(''); const [selectedId,setSelectedId]=useState(''); const [scopeOnly,setScopeOnly]=useState(true); const [manualKind,setManualKind]=useState('subdomain'); const [manualLabel,setManualLabel]=useState(''); const [manualParent,setManualParent]=useState('');
  const nodes=useMemo(()=>{const all=graph.data?.nodes??[];return all.filter(n=>(!query||`${n.label} ${n.kind} ${JSON.stringify(n.data)}`.toLowerCase().includes(query.toLowerCase()))&&(!kind||n.kind===kind)&&(!scopeOnly||n.kind==='target'||n.kind==='ip'||n.kind==='port'||inScope(String(n.data.domain??n.data.host??n.label),project.data?.target??'',scope.data)))},[graph.data,query,kind,scopeOnly,scope.data,project.data?.target]);
  const selected=nodes.find(n=>n.id===selectedId)||nodes[0]; const edges=(graph.data?.edges??[]).filter(e=>e.source_id===selected?.id||e.target_id===selected?.id); const add=useMutation({mutationFn:()=>api.addNetworkManual(projectId,{kind:manualKind,label:manualLabel,parent_id:manualParent}),onSuccess:()=>{setManualLabel('');void graph.refetch()}});
  function saveQuery(value:string){setQuery(value);localStorage.setItem(`network-query-${projectId}`,value)}
  return <main className="page feature-page network-page"><PageHead projectId={projectId} eyebrow="Attack surface" title="Network" detail="Typed attack-surface graph from scan results, proxy traffic, and manual findings."/><section className="panel history-toolbar"><div><strong>{nodes.length}</strong><span> visible nodes · {graph.data?.edges.length??0} relationships</span></div><button className={scopeOnly?'toggle-active':''} onClick={()=>setScopeOnly(x=>!x)}>Scope: {scopeOnly?'ON':'OFF'}</button><input value={query} onChange={e=>saveQuery(e.target.value)} placeholder="Search nodes…"/><select value={kind} onChange={e=>setKind(e.target.value)}><option value="">All node types</option>{['target','subdomain','ip','port','tech','cdn','vuln','osint','endpoint','param','info','custom'].map(x=><option key={x}>{x}</option>)}</select><button onClick={()=>void graph.refetch()}>Refresh</button></section><section className="network-workbench"><section className="network-canvas panel"><div className="target-node"><b>{project.data?.target||'Project target'}</b><span>{graph.data?.nodes.filter(n=>n.kind==='subdomain').length??0} subdomains · {graph.data?.nodes.filter(n=>n.kind==='vuln').length??0} vulnerabilities</span></div><div className="host-nodes">{nodes.filter(n=>n.kind!=='target').map(node=><button className={`network-host ${selected?.id===node.id?'selected':''}`} onClick={()=>setSelectedId(node.id)} key={node.id}><span className="node-line"/><b>{node.label}</b><small>{node.kind} · {(graph.data?.edges??[]).filter(e=>e.source_id===node.id||e.target_id===node.id).length} links</small><div>{Boolean(node.data.severity)&&<i className="status-5">{String(node.data.severity)}</i>}{Boolean(node.data.status_code)&&<i className={statusClass(Number(node.data.status_code))}>{String(node.data.status_code)}</i>}</div></button>)}</div>{!nodes.length&&<div className="empty">No graph nodes match the active filters.</div>}</section><section className="panel network-detail">{selected?<><header><div><b>{selected.label}</b><span>{selected.kind} · {edges.length} relationships</span></div>{Boolean(selected.data.url)&&<button onClick={()=>navigate(`/projects/${projectId}/repeater`,{state:{request:{method:String(selected.data.method||'GET'),url:String(selected.data.url),headers:{},body:''}}})}>Send to Repeater</button>}</header><div className="history-detail-tabs"><b>Relationships</b>{edges.map(e=><span key={`${e.source_id}-${e.target_id}-${e.kind}`}>{e.kind}: {e.source_id===selected.id?e.target_id:e.source_id}</span>)}</div><pre>{JSON.stringify(selected.data,null,2)}</pre></>:<div className="empty">Select a graph node to inspect it.</div>}<form className="network-manual" onSubmit={e=>{e.preventDefault();if(manualLabel.trim())add.mutate()}}><b>Manual graph entry</b><select value={manualKind} onChange={e=>setManualKind(e.target.value)}>{['subdomain','ip','port','tech','vuln','osint','endpoint','cdn','custom'].map(x=><option key={x}>{x}</option>)}</select><input value={manualLabel} onChange={e=>setManualLabel(e.target.value)} placeholder="Label"/><input value={manualParent} onChange={e=>setManualParent(e.target.value)} placeholder="Parent node ID (optional)"/><button disabled={add.isPending}>Add</button></form></section></section></main>
}

function PageHead({ projectId, eyebrow, title, detail }: { projectId: string; eyebrow: string; title: string; detail: string }) { return <><header className="page-header"><div><p className="eyebrow">{eyebrow}</p><h1>{title}</h1><p className="muted">{detail}</p></div></header></> }
function TrafficDetail({ item }: { item?: TrafficEntry }) { if (!item) return <div className="panel empty">Select a request to inspect it.</div>; return <section className="panel traffic-detail"><header><b>{item.method} {item.host}{item.path}</b><i className={statusClass(item.status_code)}>{item.status_code}</i></header><div><article><span>Request</span><HttpMessageView value={serializeMessage(item.request)} label="Request"/></article><article><span>Response</span><HttpMessageView value={serializeMessage(item.response)} label="Response"/></article></div></section> }
