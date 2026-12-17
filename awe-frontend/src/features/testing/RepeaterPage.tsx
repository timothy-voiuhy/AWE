import { FormEvent, useEffect, useMemo, useRef } from 'react'
import { useMutation } from '@tanstack/react-query'
import { useLocation, useNavigate, useParams } from 'react-router-dom'
import { api, type RepeaterRequestMessage, type RepeaterRequestPayload, type RepeaterResponse, type RepeaterResponseMessage } from '../../api/client'
import { OptionsMenu } from '../../components/OptionsMenu'
import { createClientId } from './httpCodeView'
import { HttpMessageView } from './HttpMessageView'
import { serializeMessage } from './httpMessage'
import { newRequestTab as fresh, useRepeaterWorkspace, type RequestTab } from './repeaterWorkspace'
import { RepeaterRedirects } from './RepeaterRedirects'
import { TorToggle } from '../settings/TorToggle'
import { canFollowRedirect, mergeRedirectResponse, serializeRepeaterRequest } from './repeaterRedirects'
import { useSelectionActions } from '../selection/context'
import { endpointSelection } from '../selection/model'

function normalizeHeaders(value:unknown):Record<string,string>{if(!value||typeof value!=='object')return{};return Object.fromEntries(Object.entries(value as Record<string,unknown>).map(([k,v])=>[k,Array.isArray(v)?v.join(', '):String(v)]))}
const rawRequest=serializeRepeaterRequest
function parseRaw(raw:string,current:RequestTab):RequestTab{const normalized=raw.replace(/\r\n/g,'\n');const [head,...rest]=normalized.split('\n\n');const lines=head.split('\n');const [method,path]=lines.shift()?.split(/\s+/)??[];const headers:Record<string,string>={};lines.forEach(line=>{const i=line.indexOf(':');if(i>0)headers[line.slice(0,i).trim()]=line.slice(i+1).trim()});const host=headers.Host||headers.host;delete headers.Host;delete headers.host;const base=current.url?new URL(current.url).origin:host?`https://${host}`:'';return{...current,method:method||current.method,url:path&&base?new URL(path,base).toString():current.url,headers,body:rest.join('\n\n')}}
function rawResponse(response:RepeaterResponseMessage){return serializeMessage({...response})}

export function RepeaterPage(){
 const {projectId=''}=useParams()
 return <RepeaterWorkspacePage key={projectId} projectId={projectId}/>
}
function RepeaterWorkspacePage({projectId}:{projectId:string}){
 const selectionActions=useSelectionActions()
 const location=useLocation(), navigate=useNavigate()
 const incoming=(location.state as {request?:{method?:string;url?:string;headers?:unknown;body?:string}}|null)?.request
 const tabbarRef=useRef<HTMLDivElement>(null), consumed=useRef('')
 const {workspace,commit,storageError}=useRepeaterWorkspace(projectId)
 const {tabs,activeId}=workspace, active=tabs.find(tab=>tab.id===activeId)??tabs[0]
 const requestMode=active.requestMode, responseMode=active.responseMode, raw=active.rawDraft??rawRequest(active), headersDraft=active.headersDraft??JSON.stringify(active.headers,null,2), error=active.error||''
 function patchTab(id:string,patch:Partial<RequestTab>){commit(current=>current.tabs.some(tab=>tab.id===id)?{...current,tabs:current.tabs.map(tab=>tab.id===id?{...tab,...patch}:tab)}:current)}
 function update(patch:Partial<RequestTab>){patchTab(active.id,{...patch,...(requestMode==='structured'&&['method','url','headers','body'].some(key=>Object.hasOwn(patch,key))?{rawDraft:undefined}:{})})}
 function setActiveId(id:string){commit(current=>({...current,activeId:id}))}
 function setRaw(value:string){update({rawDraft:value})}
 function setHeadersDraft(value:string){update({headersDraft:value})}
 function setError(value:string){update({error:value})}
 function setRequestMode(value:RequestTab['requestMode']){update({requestMode:value})}
 function setResponseMode(value:RequestTab['responseMode']){update({responseMode:value})}
 useEffect(()=>{
  if(!incoming||consumed.current===location.key)return
  consumed.current=location.key
  const tab:RequestTab={...fresh(),name:`${incoming.method||'GET'} ${(()=>{try{return new URL(incoming.url||'').pathname}catch{return'incoming'}})()}`,method:incoming.method||'GET',url:incoming.url||'',headers:normalizeHeaders(incoming.headers),body:incoming.body||''}
  commit(current=>({...current,tabs:[...current.tabs,tab],activeId:tab.id}))
  navigate(location.pathname,{replace:true,state:null})
 },[incoming,location.key,location.pathname,navigate,commit])
 const send=useMutation({mutationFn:(work:{id:string;payload:RepeaterRequestPayload;previous?:RepeaterResponse})=>api.sendRepeater(projectId,work.payload,`repeater:${work.id}`),onSuccess:(response,work)=>patchTab(work.id,{response:work.previous?mergeRedirectResponse(work.previous,response):response,sending:false,error:'',redirectExchangeIndex:undefined}),onError:(cause,work)=>patchTab(work.id,{sending:false,error:cause.message})})
 function loadRequest(request:RepeaterRequestMessage){update({...request,headersDraft:JSON.stringify(request.headers,null,2),rawDraft:undefined,error:''})}
 function followRedirect(){const response=active.response;if(!response||!canFollowRedirect(response,active.maxRedirects??10)||!response.redirect_request||active.sending)return;const next=response.redirect_request;patchTab(active.id,{method:next.method,url:next.url,headers:next.headers,body:next.body,headersDraft:JSON.stringify(next.headers,null,2),rawDraft:undefined,sending:true,error:''});send.mutate({id:active.id,payload:{...next,follow_redirects:active.followRedirects??false,max_redirects:active.maxRedirects??10},previous:response})}
 function dropRedirect(){if(!active.response||active.sending)return;patchTab(active.id,{error:'',response:{...active.response,redirect_status:'dropped',redirect_request:null,redirect_message:'Redirect dropped. No follow-up request was sent.'}})}
 function add(tab=fresh()){commit(current=>({...current,tabs:[...current.tabs,tab],activeId:tab.id}))}
 function close(id:string){void api.forgetTabRouting(projectId,`repeater:${id}`).catch(error=>console.warn('Closed tab routing cleanup:',error.message));commit(current=>{const index=current.tabs.findIndex(tab=>tab.id===id);if(index<0)return current;const next=current.tabs.filter(tab=>tab.id!==id);if(!next.length){const tab=fresh();return{version:1,tabs:[tab],activeId:tab.id}}return{...current,tabs:next,activeId:current.activeId===id?next[Math.max(0,index-1)].id:current.activeId}})}
 function submit(e:FormEvent){e.preventDefault();setError('');try{const request=requestMode==='raw'?parseRaw(raw,active):{...active,headers:normalizeHeaders(JSON.parse(headersDraft))};if(!request.url){setError('Enter a URL');return}update({...request,headersDraft:JSON.stringify(request.headers,null,2),sending:true,error:''});send.mutate({id:active.id,payload:{method:request.method,url:request.url,headers:request.headers,body:request.body,follow_redirects:active.followRedirects??false,max_redirects:active.maxRedirects??10}})}catch{setError('Check the request URL and headers before sending.')}}
 function applyRaw(){try{const next=parseRaw(raw,active);update({...next,name:`${next.method} ${new URL(next.url).pathname}`,headersDraft:JSON.stringify(next.headers,null,2),requestMode:'structured',error:''})}catch{setError('Raw request needs a valid request line, Host header, and URL.')}}
 function markEntryPoint(){try{const request=requestMode==='raw'?parseRaw(raw,active):active;const selected=endpointSelection(projectId,'repeater',request.url,active.id);if(!selected)throw Error('Enter a valid HTTP(S) request URL');selectionActions.markServiceEntryPoint(selected)}catch(cause){setError(cause instanceof Error?cause.message:String(cause))}}
 function updateBody(body:string){
  try {
   const headers=normalizeHeaders(JSON.parse(headersDraft))
   const length=Object.keys(headers).find(key=>key.toLowerCase()==='content-length')
   if(length){headers[length]=String(new TextEncoder().encode(body).length);update({body,headers});setHeadersDraft(JSON.stringify(headers,null,2));return}
  }catch{/* Keep an unfinished header draft editable. Sending still validates it. */}
  update({body})
 }
 const response=active.redirectExchangeIndex===undefined?active.response:active.response?.history?.[active.redirectExchangeIndex]??active.response
 const contentType=useMemo(()=>Object.entries(response?.headers??{}).find(([key])=>key.toLowerCase()==='content-type')?.[1]??'',[response]);
 return <main className="page feature-page repeater-page">
  <div className="repeater-tabbar" ref={tabbarRef} onContextMenu={event => {
    event.preventDefault()
    const menu = tabbarRef.current?.querySelector<HTMLDetailsElement>('.page-options')
    menu?.setAttribute('open', '')
    menu?.querySelector<HTMLElement>('summary')?.focus()
  }}>
    <nav className="repeater-tabs" aria-label="Request tabs">{tabs.map(tab => <button className={tab.id === active.id ? 'selected' : ''} onClick={() => setActiveId(tab.id)} key={tab.id}><span>{tab.name}</span><i onClick={event => { event.stopPropagation(); close(tab.id) }}>×</i></button>)}</nav>
    <TorToggle key={active.id} projectId={projectId} scope={`repeater:${active.id}`} label="this Repeater tab" disabled={active.sending}/>
    <button type="button" className="repeater-send" aria-label="Send request" onClick={submit} disabled={active.sending}>{active.sending ? 'Sending…' : '▶ Send'}</button>
    <OptionsMenu label="Tab options"><button type="button" onClick={markEntryPoint}>Mark as service entry point…</button><hr/><label className="repeater-redirect-option"><input type="checkbox" aria-label="Automatically follow redirects" checked={active.followRedirects??false} disabled={active.sending} onChange={event=>update({followRedirects:event.target.checked})}/>Automatically follow redirects</label><label className="repeater-redirect-option">Redirect limit<input type="number" aria-label="Redirect limit" min={1} max={20} value={active.maxRedirects??10} disabled={active.sending} onChange={event=>update({maxRedirects:Math.max(1,Math.min(20,Number(event.target.value)||10))})}/></label><hr/><button type="button" onClick={() => add()}>New tab</button><button type="button" onClick={()=>add({...active,id:createClientId(),name:`${active.name} copy`,response:undefined,sending:false,error:'',redirectExchangeIndex:undefined})}>Duplicate tab</button><hr/><button type="button" onClick={()=>navigate(`/projects/${projectId}/intruder`,{state:{request:{method:active.method,url:active.url,headers:active.headers,body:active.body}}})}>Send to Intruder</button><button type="button" onClick={()=>navigator.clipboard.writeText(rawRequest(active))}>Copy request</button></OptionsMenu>
  </div>
  {storageError&&<p className="error" role="alert">{storageError}</p>}{error&&<p className="error" role="alert">{error}</p>}<section className="repeater-workbench"><article className="panel repeater-pane"><header><b>Request</b><nav><button className={requestMode==='structured'?'selected':''} onClick={()=>setRequestMode('structured')}>Structured</button><button className={requestMode==='raw'?'selected':''} onClick={()=>setRequestMode('raw')}>Message</button></nav></header>{requestMode==='structured'?<><div className="repeater-line"><select value={active.method} onChange={e=>update({method:e.target.value})}>{['GET','POST','PUT','PATCH','DELETE','HEAD','OPTIONS'].map(x=><option key={x}>{x}</option>)}</select><input value={active.url} onChange={e=>update({url:e.target.value,name:`${active.method} ${(()=>{try{return new URL(e.target.value).pathname}catch{return' request'}})()}`})} placeholder="https://target.example/api"/></div><div className="http-message-field http-headers-field"><span>Headers (JSON)</span><HttpMessageView value={headersDraft} bodyOnly headersOnly language="json" label="Request headers JSON" onChange={value=>{setHeadersDraft(value);try{update({headers:normalizeHeaders(JSON.parse(value))});setError('')}catch{setError('Headers must be valid JSON')}}}/></div><div className="http-message-field http-body-field"><span>Body</span><HttpMessageView value={active.body} onChange={updateBody} bodyOnly contentType={Object.entries(active.headers).find(([key])=>key.toLowerCase()==='content-type')?.[1]} label="Request body"/></div></>:<><HttpMessageView key={active.id} className="raw-http-editor" value={raw} onChange={setRaw} label="HTTP message" /><button onClick={applyRaw}>Apply raw request</button></>}</article><article className="panel repeater-pane response-pane"><header><div><b>Response</b>{response&&<span>{response.status_code} {response.reason} · {response.elapsed_ms} ms{response.body_truncated?' · truncated':''}</span>}</div><nav><button className={responseMode==='raw'?'selected':''} onClick={()=>setResponseMode('raw')}>Message</button><button className={responseMode==='render'?'selected':''} onClick={()=>setResponseMode('render')}>Render</button></nav></header><RepeaterRedirects key={active.id} response={active.response} sourceUrl={active.url} maxRedirects={active.maxRedirects??10} selectedIndex={active.redirectExchangeIndex} busy={Boolean(active.sending)} onSelect={index=>update({redirectExchangeIndex:index})} onFollow={followRedirect} onDrop={dropRedirect} onLoadRequest={loadRequest}/>{!response?<div className="empty">Send the request to inspect its response.</div>:responseMode==='raw'?<HttpMessageView value={rawResponse(response)} label="Response"/>:contentType.includes('html')?<iframe sandbox="" srcDoc={response.body} title="Sandboxed response"/>:<div className="empty">Rendering is available for HTML responses.</div>}</article></section></main>
}
