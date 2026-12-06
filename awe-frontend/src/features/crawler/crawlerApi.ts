import { request } from '../../api/client'

export interface CrawlRun {
  id:string; name:string; status:string; message:string; last_error:string; created_at:string; stop_reason:string
  requests_sent:number; elapsed_seconds:number; states:number; responses:number; skipped:number; auth_recoveries:number
  tasks:Record<string,number>; options:{mode:string; personas:{name:string}[]; max_requests:number; max_seconds:number; seeds:string[]}
}
export interface CrawlRow {
  id:number; url?:string; source?:string; target?:string; persona?:number; method?:string; status?:number|string
  kind?:string; protocol?:string; reason?:string; title?:string; level?:string; message?:string; error?:string; depth?:number; attempts?:number
  data?:Record<string,unknown>; timestamp?:string
}
export type Dataset = 'states'|'edges'|'requests'|'tasks'|'events'
export interface CrawlPage { items:CrawlRow[]; total:number; offset:number; limit:number }
export interface CrawlRequest {url:string;method:string;status:number;headers:string[][];request_headers:string[][];request_body:string;body:string;encoding?:string;http_version?:string;truncated?:boolean}
export interface RecorderView {id:string;url:string;image:string;width:number;height:number;steps_count:number}
const root = (project:string) => `/projects/${encodeURIComponent(project)}/crawler`
const run = (project:string,id:string) => `${root(project)}/runs/${encodeURIComponent(id)}`
export const crawlerApi = {
  runs:(project:string)=>request<CrawlRun[]>(`${root(project)}/runs`),
  capabilities:(project:string)=>request<{browser:boolean;proxy_enabled:boolean;message:string}>(`${root(project)}/capabilities`),
  record:(project:string,url:string,dependency_hosts:string[])=>request<RecorderView>(`${root(project)}/recorders`,{method:'POST',body:JSON.stringify({url,dependency_hosts})}),
  recorderCommand:<T,>(project:string,id:string,command:Record<string,unknown>)=>request<T>(`${root(project)}/recorders/${id}/command`,{method:'POST',body:JSON.stringify(command)}),
  closeRecorder:(project:string,id:string)=>request<void>(`${root(project)}/recorders/${id}`,{method:'DELETE'}),
  create:(project:string,options:Record<string,unknown>)=>request<CrawlRun>(`${root(project)}/runs`,{method:'POST',body:JSON.stringify(options)}),
  control:(project:string,id:string,action:string,options:Record<string,unknown>={})=>request<CrawlRun>(`${run(project,id)}/${action}`,{method:'POST',body:JSON.stringify(options)}),
  remove:(project:string,id:string)=>request<void>(run(project,id),{method:'DELETE'}),
  page:(project:string,id:string,dataset:Dataset,offset:number,search:string,persona:string)=>request<CrawlPage>(`${run(project,id)}/${dataset}?${new URLSearchParams({offset:String(offset),limit:'20',search,...(persona?{persona}: {})})}`),
  detail:(project:string,id:string,requestId:number)=>request<CrawlRow&{data:CrawlRequest}>(`${run(project,id)}/requests/${requestId}`),
  export:async(project:string,id:string,format:string,bodies:boolean)=>{
    const response=await fetch(`/api/v1${run(project,id)}/export?format=${format}&include_bodies=${bodies}`,{credentials:'include'})
    if(!response.ok) throw Error('Crawl export failed')
    const url=URL.createObjectURL(await response.blob()), link=document.createElement('a')
    link.href=url;link.download=`crawl-${id}.${format==='urls'?'txt':format}`;link.click();setTimeout(()=>URL.revokeObjectURL(url),1000)
  },
  compare:(project:string,left:string,right:string)=>request<Record<string,{url:string;method:string;before_status:number;after_status:number}[]>>(`${root(project)}/compare?${new URLSearchParams({left,right})}`),
  screenshot:(project:string,id:string,state:number)=>`/api/v1${run(project,id)}/screenshots/${state}`,
}
