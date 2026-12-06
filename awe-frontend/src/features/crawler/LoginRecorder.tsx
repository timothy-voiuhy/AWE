import { useEffect,useRef,useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { crawlerApi,type RecorderView } from './crawlerApi'

export function LoginRecorder({projectId,start,onSaved,onClose}:{projectId:string;start:string;onSaved:(persona:Record<string,unknown>)=>void;onClose:()=>void}){
  const [url,setUrl]=useState(start),[hosts,setHosts]=useState(''),[view,setView]=useState<RecorderView|null>(null)
  const [selector,setSelector]=useState(''),[frame,setFrame]=useState(''),[value,setValue]=useState(''),[action,setAction]=useState('fill'),[secret,setSecret]=useState(true)
  const [assertion,setAssertion]=useState(''),[error,setError]=useState('')
  const ref=useRef<HTMLDialogElement>(null),identifier=useRef('')
  useEffect(()=>{ref.current?.showModal();return()=>{if(identifier.current)void crawlerApi.closeRecorder(projectId,identifier.current).catch(()=>{})}},[projectId])
  const startRecording=useMutation({mutationFn:()=>crawlerApi.record(projectId,url,hosts.split(',').map(host=>host.trim()).filter(Boolean)),onSuccess:result=>{identifier.current=result.id;setView(result)}})
  const command=useMutation({mutationFn:async(payload:Record<string,unknown>)=>{
    const result=await crawlerApi.recorderCommand<Record<string,unknown>>(projectId,identifier.current,payload)
    if(payload.operation==='pick')setSelector(String(result.selector||''))
    else if(payload.operation==='save')onSaved({...result,success_selector:assertion})
    else setView(previous=>({...previous!,...result}))
  }})
  const busy=startRecording.isPending||command.isPending
  return <dialog className="crawler-dialog crawler-recorder" ref={ref} onCancel={onClose}><header><h2>Record login workflow</h2><button aria-label="Close login recorder" onClick={onClose}>×</button></header><div className="crawler-dialog-scroll crawler-form">
    {!view?<><p>Operate a private Chromium session through AWE. Pick a control in the page preview, then fill or activate it. Recorded actions and browser storage are added to the crawl persona when saved.</p><label>Login start URL<input value={url} onChange={event=>setUrl(event.target.value)}/></label><label>Identity provider / dependency hosts (comma separated)<input value={hosts} onChange={event=>setHosts(event.target.value)} placeholder="login.example.test"/></label><button disabled={busy||!url} onClick={()=>startRecording.mutate()}>Open login page</button></>:<><p>{view.url} · {view.steps_count} recorded actions · session expires after ten minutes (one minute idle).</p><img className="crawler-recorder-preview" src={view.image} alt="Login page preview; click to select a control" onClick={event=>{if(busy)return;const rect=event.currentTarget.getBoundingClientRect();command.mutate({operation:'pick',x:Math.floor((event.clientX-rect.left)*view.width/rect.width),y:Math.floor((event.clientY-rect.top)*view.height/rect.height)})}}/>
      <div className="crawler-recorder-controls"><label>Action<select value={action} onChange={event=>setAction(event.target.value)}>{['fill','click','press','select','check','navigate','wait_visible','wait','scroll'].map(kind=><option key={kind}>{kind}</option>)}</select></label><label>CSS selector<input value={selector} onChange={event=>setSelector(event.target.value)}/></label><label>Frame (optional)<input value={frame} onChange={event=>setFrame(event.target.value)} placeholder="index:1"/></label><label>Value<input type={secret?'password':'text'} value={value} onChange={event=>setValue(event.target.value)}/></label><label><input type="checkbox" checked={secret} onChange={event=>setSecret(event.target.checked)}/> Hide value</label><button disabled={busy} onClick={()=>{setError('');command.mutate({operation:'action',action:{action,selector,frame,value}})}}>Perform action</button></div><label>Login success selector<input value={assertion} onChange={event=>setAssertion(event.target.value)} placeholder="#account-menu"/></label><p>Choose a visible element that confirms login. Recorded fill values are private credentials; they are encrypted when the crawl starts.</p></>}
    {(error||startRecording.error||command.error)&&<p className="error" role="alert">{error||startRecording.error?.message||command.error?.message}</p>}
    </div><footer><button onClick={onClose}>Cancel</button>{view&&<button disabled={busy||!assertion.trim()} onClick={()=>command.mutate({operation:'save'})}>Use recorded login</button>}</footer></dialog>
}
