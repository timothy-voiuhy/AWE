import { useEffect, useRef, useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useParams } from 'react-router-dom'
import { HttpMessageView } from './HttpMessageView'
import { TorToggle } from '../settings/TorToggle'
import { decodeSSE, sseApi, type SSEEvent, type SSEPending, type SSESessionInput } from './sseApi'
import './sse.css'

const message = (error: unknown) => error instanceof Error ? error.message : 'Request failed'
const fresh: SSESessionInput = { url:'', method:'GET', headers:[], body:'', last_event_id:'', auto_reconnect:false, retry_ms:3000, max_reconnects:10, verify_tls:true, intercept_events:false }

export function SSEPage() {
  const { projectId = '' } = useParams()
  return <SSEWorkspace key={projectId} projectId={projectId} />
}

function SSEWorkspace({ projectId }: { projectId: string }) {
  const cache = useQueryClient(), viewport = useRef<HTMLDivElement>(null)
  const [selected, setSelected] = useState(''), [before, setBefore] = useState(0), [filter, setFilter] = useState('')
  const [liveView, setLiveView] = useState(true), [heartbeats, setHeartbeats] = useState(false), [follow, setFollow] = useState(true)
  const [expanded, setExpanded] = useState(new Set<string>())
  const [draft, setDraft] = useState<SSESessionInput>(fresh), [headers, setHeaders] = useState('[]'), [error, setError] = useState('')
  const connections = useQuery({ queryKey:['sse',projectId,'connections'], queryFn:()=>sseApi.list(projectId), refetchInterval:3000 })
  const detail = useQuery({ queryKey:['sse',projectId,selected,'detail'], queryFn:()=>sseApi.get(projectId,selected), enabled:!!selected, refetchInterval:liveView?2000:false })
  const events = useQuery({ queryKey:['sse',projectId,selected,'events',before], queryFn:()=>sseApi.events(projectId,selected,before), enabled:!!selected, refetchInterval:liveView&&!before?1500:false })
  const owned = detail.data?.project_id === projectId
  const runtime = useQuery({ queryKey:['sse',projectId,selected,'live'], queryFn:()=>sseApi.live(projectId,selected), enabled:!!selected&&owned, refetchInterval:1000 })
  function refresh() { return cache.invalidateQueries({queryKey:['sse',projectId]}) }
  const connect = useMutation({ mutationFn:(payload:SSESessionInput)=>sseApi.start(projectId,payload), onSuccess: row=>{setSelected(row.id);setBefore(0);setExpanded(new Set());void refresh()} })
  const stop = useMutation({ mutationFn:()=>sseApi.stop(projectId,selected), onSuccess:refresh })
  const intercept = useMutation({ mutationFn:()=>sseApi.intercept(projectId,selected,!runtime.data?.intercept_enabled), onSuccess:refresh })
  const visible = (events.data?.items || []).filter(event => (heartbeats || event.kind==='event') && `${event.event} ${event.last_event_id} ${event.data} ${event.comments.join(' ')}`.toLowerCase().includes(filter.toLowerCase()))
  useEffect(()=>{if(follow&&!before&&viewport.current) viewport.current.scrollTop=viewport.current.scrollHeight},[events.data,follow,before])
  function choose(id:string) {setSelected(id);setBefore(0);setExpanded(new Set());setFilter('');setError('')}
  function submit(event:FormEvent) {
    event.preventDefault();setError('')
    try {
      const parsed: unknown=JSON.parse(headers)
      if(!Array.isArray(parsed)||parsed.some(pair=>!Array.isArray(pair)||pair.length!==2||pair.some(value=>typeof value!=='string'))) throw Error('Headers must be a JSON array of [name, value] pairs.')
      connect.mutate({...draft,headers:parsed})
    } catch(cause) {setError(message(cause))}
  }
  function reuse() {
    const row=detail.data
    if(!row)return
    let body=''
    try { if(row.request_body_truncated)throw Error('Captured request body is truncated. Enter a complete body before starting a new stream.'); if(row.request_body_b64)body=new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(atob(row.request_body_b64),char=>char.charCodeAt(0))) }
    catch(cause){setError(message(cause));return}
    setDraft({...fresh,url:row.url,method:row.method,last_event_id:row.last_event_id,body})
    setHeaders(JSON.stringify(row.request_headers||[],null,2));setError('')
  }
  return <main className="page feature-page sse-page">
    <header className="page-header"><div><p className="eyebrow">Manual testing</p><h1>Server-sent events</h1><p className="muted">Inspect event streams, resume live requests, and control individual events.</p></div></header>
    <section className="sse-workbench">
      <aside className="panel sse-connections"><header><b>Connections</b><button onClick={()=>void connections.refetch()}>Refresh</button></header>
        {connections.isError&&<p className="error" role="alert">{message(connections.error)}</p>}
        {connections.data?.map(row=><button key={row.id} aria-pressed={selected===row.id} onClick={()=>choose(row.id)}><b>{row.method} {row.host}</b><span>{row.path}</span><small>{row.status} · {row.event_count} records · {row.source}</small><time>{new Date(row.opened_at).toLocaleString()}</time></button>)}
        {!connections.data?.length&&<p className="empty">{connections.isPending?'Loading streams…':'SSE browser traffic appears here. You can also start a stream below.'}</p>}
      </aside>
      <section className="panel sse-inspector"><header><div><b>Events</b><span>{selected?runtime.data?.active?detail.data?.status||'Connected':'Stored':'Select a stream'}</span></div><div><button disabled={!selected} onClick={()=>setLiveView(value=>!value)}>{liveView?'Pause view':'Resume view'}</button><button disabled={!expanded.size} onClick={()=>setExpanded(new Set())}>Collapse all</button>{selected&&<a href={sseApi.exportUrl(projectId,selected)} download>Export NDJSON</a>}</div></header>
        {detail.data&&<><div className="sse-stream-summary"><code>{detail.data.url}</code><span>{detail.data.response_status||'—'} {detail.data.http_version||''} · {detail.data.event_count} records{detail.data.reconnect_count?` · ${detail.data.reconnect_count} reconnects`:''}</span><div><button onClick={reuse}>Use request & resume ID</button><button disabled={!owned||!runtime.data?.active||intercept.isPending} aria-pressed={!!runtime.data?.intercept_enabled} onClick={()=>intercept.mutate()}>{runtime.data?.intercept_enabled?'Release event interception':'Intercept events'}</button><button className="danger" disabled={!owned||!runtime.data?.active||stop.isPending} onClick={()=>stop.mutate()}>Stop stream</button></div></div>
          {detail.data.error&&<p className="error" role="alert">{detail.data.error}</p>}{!!detail.data.dropped_events&&<p className="muted">{detail.data.dropped_events} records were not retained. Exports contain the retained records.</p>}
          <details className="sse-response-headers"><summary>Request and response headers</summary><HttpMessageView value={JSON.stringify({request:detail.data.request_headers,response:detail.data.response_headers},null,2)} bodyOnly headersOnly language="json" label="SSE headers"/></details>
        </>}
        {[detail.error,events.error,runtime.error,stop.error,intercept.error].filter(Boolean).map((cause,index)=><p className="error" role="alert" key={index}>{message(cause)}</p>)}
        {runtime.data?.pending&&<PendingEvent key={runtime.data.pending.id} projectId={projectId} connectionId={selected} pending={runtime.data.pending} onResolved={refresh}/>}
        <div className="sse-event-tools"><input aria-label="Filter SSE events" placeholder="Filter event type, ID or data…" value={filter} onChange={event=>setFilter(event.target.value)}/><label><input type="checkbox" checked={heartbeats} onChange={event=>setHeartbeats(event.target.checked)}/>Heartbeats & controls</label><label><input type="checkbox" checked={follow} onChange={event=>setFollow(event.target.checked)}/>Follow latest</label></div>
        <div className="sse-events" ref={viewport} aria-label="SSE event list">{visible.map(event=><EventRow key={event.id} event={event} open={expanded.has(event.id)} onToggle={open=>setExpanded(current=>{const next=new Set(current);if(open)next.add(event.id);else next.delete(event.id);return next})}/>)}
          {!visible.length&&<div className="empty">{selected?events.isPending?'Loading events…':'No matching events in this page. Heartbeats and controls can be shown above.':'Select a captured stream or start a live connection.'}</div>}
        </div><nav className="sse-pagination" aria-label="SSE event pages"><span>{visible.length} shown · up to 100 per page</span><button disabled={!events.data?.next_before||events.isFetching} onClick={()=>{setBefore(events.data!.next_before!);setExpanded(new Set())}}>Older events</button><button disabled={!before} onClick={()=>{setBefore(0);setExpanded(new Set())}}>Latest events</button></nav>
      </section>
    </section>
    <form className="panel sse-compose" onSubmit={submit}><header><div><b>Live request</b><p className="muted">Streams keep running when you leave this page. Use Stop stream to end one.</p></div><div><TorToggle projectId={projectId} scope="sse" label="SSE testing" disabled={connect.isPending||!!runtime.data?.active}/><button disabled={connect.isPending||!draft.url.trim()}>{connect.isPending?'Starting…':'Connect stream'}</button></div></header>
      <div className="sse-request-line"><select aria-label="SSE request method" value={draft.method} onChange={event=>setDraft({...draft,method:event.target.value})}>{['GET','POST','PUT','PATCH','DELETE','OPTIONS'].map(method=><option key={method}>{method}</option>)}</select><input required aria-label="SSE URL" placeholder="https://target.example/events" value={draft.url} onChange={event=>setDraft({...draft,url:event.target.value})}/></div>
      <div className="sse-request-editors"><div className="http-message-field"><span>Headers · JSON pairs</span><HttpMessageView bodyOnly headersOnly language="json" value={headers} onChange={setHeaders} label="SSE request headers"/></div><div className="http-message-field"><span>Body</span><HttpMessageView bodyOnly value={draft.body} onChange={body=>setDraft({...draft,body})} label="SSE request body"/></div></div>
      <div className="sse-options"><label>Last-Event-ID<input value={draft.last_event_id} onChange={event=>setDraft({...draft,last_event_id:event.target.value})}/></label><label>Retry delay (ms)<input type="number" min={250} max={60000} value={draft.retry_ms} onChange={event=>setDraft({...draft,retry_ms:Number(event.target.value)})}/></label><label>Max reconnects<input type="number" min={0} max={100} value={draft.max_reconnects} onChange={event=>setDraft({...draft,max_reconnects:Number(event.target.value)})}/></label><label className="sse-check"><input type="checkbox" checked={draft.auto_reconnect} onChange={event=>setDraft({...draft,auto_reconnect:event.target.checked})}/>Auto reconnect</label><label className="sse-check"><input type="checkbox" checked={draft.verify_tls} onChange={event=>setDraft({...draft,verify_tls:event.target.checked})}/>Verify TLS</label><label className="sse-check"><input type="checkbox" checked={draft.intercept_events} onChange={event=>setDraft({...draft,intercept_events:event.target.checked})}/>Intercept from first event</label></div>
      {(error||connect.isError)&&<p className="error" role="alert">{error||message(connect.error)}</p>}
    </form>
  </main>
}

function EventRow({event,open,onToggle}:{event:SSEEvent;open:boolean;onToggle:(open:boolean)=>void}) {
  const [view,setView]=useState('data')
  return <details className="sse-event" open={open} onToggle={event=>onToggle(event.currentTarget.open)}><summary role="button" aria-expanded={open} aria-label={`SSE event ${event.sequence}`}><b>{event.kind==='event'?event.event:event.kind}</b><span>{event.data.slice(0,160)||event.comments.join(' ').slice(0,160)||'(Control record)'}</span><small>#{event.sequence} · {event.byte_length} B · {event.decision}</small></summary>{open&&<><div className="sse-event-meta"><span>ID: {event.last_event_id||'(empty)'}</span><time>{new Date(event.timestamp).toLocaleString()}</time>{event.retry!==null&&<span>retry: {event.retry} ms</span>}</div>{event.truncated&&<p className="muted">Captured preview is truncated. The original stream continued; this record cannot be replayed as a complete event.</p>}<nav aria-label={`Event ${event.sequence} view`}><button type="button" aria-pressed={view==='data'} onClick={()=>setView('data')}>Data</button><button type="button" aria-pressed={view==='raw'} onClick={()=>setView('raw')}>Raw SSE</button>{event.delivered_b64!==undefined&&<button type="button" aria-pressed={view==='delivered'} onClick={()=>setView('delivered')}>Delivered</button>}</nav><HttpMessageView bodyOnly value={view==='raw'?decodeSSE(event.raw_b64):view==='delivered'?decodeSSE(event.delivered_b64||''):event.data||event.comments.join('\n')} label="SSE event payload"/></>}</details>
}

function PendingEvent({projectId,connectionId,pending,onResolved}:{projectId:string;connectionId:string;pending:SSEPending;onResolved:()=>Promise<unknown>}) {
  const [data,setData]=useState(pending.data),[event,setEvent]=useState(pending.event),[id,setId]=useState(pending.last_event_id)
  const resolve=useMutation({mutationFn:({decision,edited}:{decision:'forward'|'drop';edited?:boolean})=>sseApi.decide(projectId,connectionId,{decision_id:pending.id,decision,...(edited?{data,event,event_id:id}:{})}),onSuccess:onResolved})
  return <section className="sse-pending" aria-label="Paused SSE event"><header><b>Event paused</b><small>Unresolved events forward unchanged after five minutes.</small></header><div className="sse-pending-fields"><label>Event type<input value={event} onChange={e=>setEvent(e.target.value)}/></label><label>Event ID<input value={id} onChange={e=>setId(e.target.value)}/></label></div><HttpMessageView bodyOnly value={data} onChange={setData} label="Paused SSE data"/><footer><button disabled={resolve.isPending} onClick={()=>resolve.mutate({decision:'forward'})}>Forward unchanged</button><button disabled={resolve.isPending} onClick={()=>resolve.mutate({decision:'forward',edited:true})}>Forward edited</button><button disabled={resolve.isPending} className="danger" onClick={()=>resolve.mutate({decision:'drop'})}>Drop event</button></footer>{resolve.isError&&<p className="error" role="alert">{message(resolve.error)}</p>}</section>
}
