import { FormEvent, useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { useLocation, useParams } from 'react-router-dom'
import { api } from '../../api/client'
import { HttpMessageView } from './HttpMessageView'

function Head({ id, title, detail }: { id:string;title:string;detail:string }) { return <><header className="page-header"><div><p className="eyebrow">Manual testing</p><h1>{title}</h1><p className="muted">{detail}</p></div></header></> }
function errorText(error: unknown) { return error instanceof Error ? error.message : 'Request failed' }

export function IntruderPage() {
  const {projectId=''}=useParams();const location=useLocation();const incoming=(location.state as {request?:{method?:string;url?:string;headers?:unknown;body?:string}}|null)?.request; const[method,setMethod]=useState(incoming?.method||'GET');const[url,setUrl]=useState(incoming?.url||'');const[headers,setHeaders]=useState(JSON.stringify(incoming?.headers??{Accept:'*/*'},null,2));const[body,setBody]=useState(incoming?.body||'');const[payloads,setPayloads]=useState('admin\ntest\nbackup');const[error,setError]=useState('')
  const run=useMutation({mutationFn:()=>{let parsed:Record<string,string>;try{parsed=JSON.parse(headers)}catch{throw new Error('Headers must be valid JSON')}return api.runIntruder(projectId,{method,url,headers:parsed,body,payloads:payloads.split('\n').map(x=>x.trim()).filter(Boolean),placeholder:'§payload§'})}})
  function submit(e:FormEvent){e.preventDefault();setError('');if(!url.includes('§payload§')&&!body.includes('§payload§')){setError('Add §payload§ to the URL or body.');return}run.mutate()}
  return <main className="page feature-page"><Head id={projectId} title="Intruder" detail="Run a bounded payload attack against a scoped request."/><form className="intruder-layout" onSubmit={submit}><section className="panel attack-editor"><div className="request-line"><select value={method} onChange={e=>setMethod(e.target.value)}>{['GET','POST','PUT','PATCH','DELETE'].map(x=><option key={x}>{x}</option>)}</select><input value={url} onChange={e=>setUrl(e.target.value)} placeholder="https://target.test/users/§payload§"/></div><div className="http-message-field http-headers-field"><span>Headers (JSON)</span><HttpMessageView value={headers} onChange={setHeaders} bodyOnly headersOnly language="json" label="Request headers JSON"/></div><label>Body<textarea value={body} onChange={e=>setBody(e.target.value)} placeholder={'{"username":"§payload§"}'}/></label></section><aside className="panel payload-editor"><label>Payloads — one per line<textarea value={payloads} onChange={e=>setPayloads(e.target.value)}/></label><span>{payloads.split('\n').filter(Boolean).length} / 100 payloads</span><button disabled={run.isPending}>{run.isPending?'Running…':'Start attack'}</button></aside></form>{(error||run.isError)&&<p className="error">{error||errorText(run.error)}</p>}{run.data&&<section className="panel result-table"><header><b>Attack results</b><span>{run.data.length} requests</span></header><div className="table-scroll"><table><thead><tr><th>#</th><th>Payload</th><th>Status</th><th>Length</th><th>Time</th><th>Error</th></tr></thead><tbody>{run.data.map(row=><tr key={row.sequence}><td>{row.sequence}</td><td><code>{row.payload}</code></td><td>{row.status_code||'—'}</td><td>{row.length}</td><td>{row.elapsed_ms} ms</td><td>{row.error}</td></tr>)}</tbody></table></div></section>}</main>
}

export { WebSocketsPage } from './WebSocketsPage'

export { InterceptPage } from './InterceptPage'
