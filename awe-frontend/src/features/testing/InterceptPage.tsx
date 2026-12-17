import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useParams } from 'react-router-dom'
import { api, type InterceptRequest } from '../../api/client'
import { OptionsMenu } from '../../components/OptionsMenu'
import { HttpMessageView } from './HttpMessageView'
import { proxyApi } from '../proxy/proxyApi'
import { decodeInterceptBody, interceptBodyPayload, interceptMessage, parseInterceptHeaders, parseInterceptMessage } from './interceptMessage'
import './intercept.css'

const errorText = (error: unknown) => error instanceof Error ? error.message : 'Request failed'
type Decision = Parameters<typeof api.resolveIntercept>[2]

export function InterceptPage() {
  const { projectId = '' } = useParams()
  return <InterceptWorkspace key={projectId} projectId={projectId} />
}

function InterceptWorkspace({ projectId }: { projectId: string }) {
  const cache = useQueryClient()
  const [patternDraft, setPatternDraft] = useState('')
  const status = useQuery({ queryKey: ['proxy', 'status'], queryFn: proxyApi.status, refetchInterval: 2000, retry: false })
  const settings = status.data?.settings
  const enabled = settings?.intercept_enabled ?? false
  const scopedHere = !!settings?.intercept_in_scope_only && settings.intercept_project_id === projectId
  const scopedElsewhere = !!settings?.intercept_in_scope_only && settings.intercept_project_id !== projectId
  const available = !status.isError && !!status.data?.online && !!settings
  const stateLabel = status.isPending ? 'Connecting…' : !available ? 'Unavailable' : enabled ? 'On' : 'Off'
  const patternDialog = useRef<HTMLDialogElement>(null)
  const [selected, setSelected] = useState<InterceptRequest | null>(null)
  const [headers, setHeaders] = useState('[]'), [body, setBody] = useState(''), [raw, setRaw] = useState('')
  const [mode, setMode] = useState<'structured' | 'message'>('structured'), [error, setError] = useState('')
  const pending = useQuery({ queryKey: ['intercept', projectId], queryFn: () => api.listPendingIntercepts(projectId), refetchInterval: 1000 })
  useEffect(() => {
    if (selected && pending.isSuccess && !pending.data.some(item => item.id === selected.id)) setSelected(null)
  }, [pending.data, pending.isSuccess, selected])
  const configure = useMutation({
    mutationFn: proxyApi.update,
    onMutate: () => cache.cancelQueries({ queryKey: ['proxy', 'status'] }),
    onSuccess: result => {
      cache.setQueryData(['proxy', 'status'], result)
      void cache.invalidateQueries({ queryKey: ['proxy', 'pending'] })
      void cache.invalidateQueries({ queryKey: ['intercept'] })
    },
    onSettled: () => cache.invalidateQueries({ queryKey: ['proxy', 'status'] }),
  })
  const resolve = useMutation({
    mutationFn: ({ id, payload }: { id: string; payload: Decision }) => api.resolveIntercept(projectId, id, payload),
    onSuccess: (_, { id }) => { setSelected(current => current?.id === id ? null : current); void cache.invalidateQueries({ queryKey: ['intercept', projectId] }) },
  })
  function choose(item: InterceptRequest) {
    setSelected(item); setHeaders(JSON.stringify(item.headers, null, 2)); setBody(decodeInterceptBody(item.body_b64))
    setMode('structured'); setRaw(''); setError(''); resolve.reset()
  }
  function changeMode(next: typeof mode) {
    if (!selected || next === mode) return
    try {
      if (next === 'message') setRaw(interceptMessage(selected, parseInterceptHeaders(headers), body))
      else {
        const parsed = parseInterceptMessage(raw, selected)
        setHeaders(JSON.stringify(parsed.headers, null, 2)); setBody(parsed.body)
      }
      setMode(next); setError('')
    } catch (cause) { setError(errorText(cause)) }
  }
  function decide(decision: Decision['decision']) {
    if (!selected) return
    setError('')
    try {
      if (decision === 'drop') { resolve.mutate({ id: selected.id, payload: { decision, headers: [], body_b64: '' } }); return }
      const parsed = mode === 'message' ? parseInterceptMessage(raw, selected) : { headers: parseInterceptHeaders(headers), body }
      resolve.mutate({ id: selected.id, payload: { decision, headers: parsed.headers, body_b64: interceptBodyPayload(selected, parsed.body) } })
    } catch (cause) { setError(errorText(cause)) }
  }
  function openPatterns() { setPatternDraft(settings?.intercept_patterns.join('\n') || ''); patternDialog.current?.showModal() }
  function closePatterns() { patternDialog.current?.close(); configure.reset() }
  let contentType = ''
  try { contentType = parseInterceptHeaders(headers).find(([name]) => name.toLowerCase() === 'content-type')?.[1] || '' } catch { /* Keep invalid drafts editable. */ }
  return <main className="page feature-page intercept-page">
    <header className="page-header"><div><p className="eyebrow">Manual testing</p><h1>Intercept</h1><p className="muted">Pause, edit, forward, or drop live proxy requests.</p></div></header>
    <section className="intercept-grid">
      <div className="panel intercept-queue">
        <header><div className="intercept-queue-heading"><b>Pending requests</b><span>{pending.data?.length ?? 0} queued · {available ? enabled ? 'intercepting' : 'off' : stateLabel.toLowerCase()}</span></div>
          <div className="intercept-header-actions"><span className={available && enabled ? 'live-dot active' : 'live-dot'} aria-label={available ? enabled ? 'Intercepting' : 'Intercept off' : stateLabel}>{stateLabel}</span><button className={available && enabled ? 'danger' : ''} onClick={() => configure.mutate({ intercept_enabled: !enabled })} disabled={!available || configure.isPending}>{!available ? status.isPending ? 'Checking intercept…' : 'Intercept unavailable' : enabled ? 'Disable' : 'Enable intercept'}</button><button className="intercept-scope-toggle" aria-pressed={scopedHere} title="Intercept only URLs allowed by this project's scope, including exclusions" disabled={!available || configure.isPending} onClick={() => configure.mutate(scopedHere ? { intercept_in_scope_only: false } : { intercept_in_scope_only: true, intercept_project_id: projectId })}>In scope only</button><OptionsMenu label="Intercept options"><button onClick={openPatterns} disabled={!available || configure.isPending}>Configure host patterns</button><button onClick={() => void pending.refetch()}>Refresh pending requests</button></OptionsMenu></div>
        </header>
        {scopedHere && <p className="intercept-scope-note">Only this project's in-scope sites are intercepted. Host patterns apply as an additional filter.</p>}
        {scopedElsewhere && <p className="intercept-scope-note">Interception is scoped to another project. Select “In scope only” to use this project's scope.</p>}
        {pending.data?.map(item => <button className={selected?.id === item.id ? 'selected' : ''} onClick={() => choose(item)} key={item.id} disabled={resolve.isPending}><b>{item.method}</b><span>{item.host}</span><small>{item.url}</small></button>)}
        {pending.isError && <p className="error" role="alert">{errorText(pending.error)}</p>}
        {(status.isError || status.data?.error) && <p className="error" role="alert">{status.error?.message || status.data?.error}. Reconnecting to the proxy…</p>}
      </div>
      <div className="panel intercept-editor">{selected ? <>
        <header className="intercept-request-header"><b>Request</b><nav aria-label="Request view"><button aria-pressed={mode === 'structured'} onClick={() => changeMode('structured')}>Structured</button><button aria-pressed={mode === 'message'} onClick={() => changeMode('message')}>Message</button></nav></header>
        <h3>{selected.method} {selected.url}</h3>
        {mode === 'structured' ? <>
          <div className="http-message-field http-headers-field"><span>Headers (JSON pairs)</span><HttpMessageView key={`${selected.id}-headers`} value={headers} onChange={value => { setHeaders(value); setError('') }} bodyOnly headersOnly language="json" label="Request headers JSON" /></div>
          <div className="http-message-field http-body-field"><span>Body</span><HttpMessageView key={`${selected.id}-body`} value={body} onChange={value => { setBody(value); setError('') }} bodyOnly contentType={contentType} label="Request body" /></div>
        </> : <>
          <HttpMessageView key={selected.id} value={raw} onChange={value => { setRaw(value); setError('') }} label="HTTP message" />
          <div className="intercept-message-actions"><small className="muted">Edit headers and body. The request method and destination stay fixed.</small><button onClick={() => changeMode('structured')}>Apply raw request</button></div>
        </>}
        {(error || resolve.isError) && <p className="error" role="alert">{error || errorText(resolve.error)}</p>}
        <footer><button disabled={resolve.isPending} onClick={() => decide('forward')}>Forward</button><button className="danger" disabled={resolve.isPending} onClick={() => decide('drop')}>Drop</button></footer>
      </> : <div className="empty">Waiting for an intercepted request.</div>}</div>
    </section>
    <dialog ref={patternDialog} className="intercept-pattern-dialog" aria-labelledby="intercept-pattern-title"><section><header><div><b id="intercept-pattern-title">Host patterns</b><span>One regular expression per line. Leave empty to apply no additional host restriction.</span></div><button type="button" aria-label="Close host patterns" onClick={closePatterns}>×</button></header><label>Host patterns<textarea value={patternDraft} onChange={event => setPatternDraft(event.target.value)} placeholder="example\\.com$" autoFocus /></label>{configure.isError && <p className="error">{errorText(configure.error)}</p>}<footer><button type="button" className="subtle" onClick={closePatterns}>Cancel</button><button type="button" onClick={() => configure.mutate({ intercept_patterns: patternDraft.split('\n').map(value => value.trim()).filter(Boolean) }, { onSuccess: () => patternDialog.current?.close() })} disabled={!available || configure.isPending}>{configure.isPending ? 'Saving…' : 'Save patterns'}</button></footer></section></dialog>
    {configure.isError && !patternDialog.current?.open && <p className="error" role="alert">{errorText(configure.error)}</p>}
  </main>
}
