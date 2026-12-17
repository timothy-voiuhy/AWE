import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useParams } from 'react-router-dom'

import { OptionsMenu } from '../../components/OptionsMenu'
import { useNavigationState } from '../navigation/useNavigationState'
import { staticAnalysisApi as api, type AnalysisSettings, type AnalysisStatus, type AnalysisFilters, type Observation } from './staticAnalysisApi'
import './static-analysis.css'
import { TechnologyProvidersDialog } from './TechnologyProvidersDialog'

const categories = [
  ['', 'All observations'], ['technologies', 'Technologies'], ['reflections', 'Reflections'], ['url-inputs', 'URL-taking inputs'],
  ['javascript', 'JavaScript'], ['discovery', 'Endpoints & parameters'], ['disclosures', 'Disclosures'], ['configuration', 'Configuration'],
]
const initial: AnalysisFilters = { search: '', category: '', status: '', confidence: '', kind: '', page: 1 }

function download(data: unknown) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }))
  const link = document.createElement('a')
  link.href = url; link.download = 'static-analysis.json'; link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export function StaticAnalysisPage() {
  const { projectId = '' } = useParams(), client = useQueryClient()
  const [filters, setFilters] = useNavigationState<AnalysisFilters>(JSON.stringify(['static-analysis', projectId, 'filters']), initial,
    value => !!value && typeof value === 'object' && Object.keys(initial).every(key => typeof (value as Record<string, unknown>)[key] === typeof initial[key as keyof AnalysisFilters]))
  const [selected, setSelected] = useNavigationState<string>(JSON.stringify(['static-analysis', projectId, 'selected']), '', value => typeof value === 'string')
  const [options, setOptions] = useState(false)
  const [technologyProviders, setTechnologyProviders] = useState(false)
  const prefix = ['static-analysis', projectId]
  const status = useQuery({ queryKey: [...prefix, 'status'], queryFn: () => api.status(projectId), refetchInterval: 3000 })
  const generation = status.data?.generation || ''
  const findings = useQuery({ queryKey: [...prefix, 'findings', generation, filters], queryFn: () => api.findings(projectId, filters), enabled: !!generation, refetchInterval: 5000 })
  const detail = useQuery({ queryKey: [...prefix, 'detail', generation, selected], queryFn: () => api.finding(projectId, selected), enabled: !!generation && !!selected, retry: false })
  const refresh = () => client.invalidateQueries({ queryKey: prefix })
  const control = useMutation({ mutationFn: async (command: 'pause' | 'resume' | 'reanalyze' | 'clear') => {
    if (command === 'reanalyze') return api.reanalyze(projectId)
    if (command === 'clear') return api.clear(projectId)
    if (!status.data) throw Error('Analysis settings are unavailable')
    return api.configure(projectId, { ...status.data.settings, enabled: command === 'resume' })
  }, onSuccess: (data, command) => {
    client.setQueryData([...prefix, 'status'], data)
    if (command === 'clear' || command === 'reanalyze') setSelected('')
    void refresh()
  } })
  const exportFile = useMutation({ mutationFn: () => api.export(projectId, filters.category, filters.kind), onSuccess: download })
  const change = (updates: Partial<AnalysisFilters>) => setFilters(previous => ({ ...previous, ...updates, page: 1 }))
  const current = status.data, pageCount = Math.max(1, Math.ceil((findings.data?.total || 0) / 50))
  return <main className="page feature-page static-analysis-page">
    <header className="analysis-toolbar"><h1>Static analysis</h1><span className={`analysis-worker ${current?.settings.enabled ? 'enabled' : ''}`} role="status">{current ? current.worker_running || !current.settings.enabled ? current.phase : 'Worker stopped' : 'Loading…'}</span><span className="muted">In-scope captures · passive</span><div className="analysis-toolbar-actions">
      <button disabled={!current || control.isPending} onClick={() => control.mutate(current?.settings.enabled ? 'pause' : 'resume')}>{current?.settings.enabled ? 'Pause' : 'Resume'}</button>
      <OptionsMenu label="Static analysis options" floating>
        <button onClick={() => setOptions(true)} disabled={!current}>Analysis settings</button>
        <button onClick={() => setTechnologyProviders(true)}>Technology providers</button>
        <button disabled={control.isPending} onClick={() => control.mutate('reanalyze')}>Re-analyze saved traffic</button>
        <button disabled={exportFile.isPending} onClick={() => exportFile.mutate()}>Export observations</button>
        <Link to={`/projects/${projectId}/settings`}>Project scope</Link>
        <Link to={`/projects/${projectId}/network/docs?doc=static-analysis`}>Analysis guide</Link>
        <button className="danger" disabled={control.isPending} onClick={() => { if (confirm('Clear saved analysis and pause processing? Captured traffic is retained.')) control.mutate('clear') }}>Clear and pause</button>
      </OptionsMenu>
    </div></header>
    {(status.error || control.error || exportFile.error) && <p className="error" role="alert">{(status.error || control.error || exportFile.error)?.message}</p>}
    {current && <div className="analysis-coverage" aria-label="Analysis coverage"><span><b>{current.processed}</b> analyzed</span><span><b>{current.observation_count}</b> observations</span><span><b>{current.partial}</b> partial</span><span><b>{current.skipped}</b> skipped</span><span><b>{current.failed}</b> failed</span>{current.last_processed_at && <span className="muted">Last capture {new Date(current.last_processed_at).toLocaleTimeString()}</span>}</div>}
    {current?.last_error && <p className="error" role="alert">{current.last_error}</p>}
    {!!current?.limited && <p className="error">Storage limit reached: {current.limited} observations omitted. Export and clear saved analysis to free capacity.</p>}
    {!!current?.last_warnings.length && <details className="analysis-warnings"><summary>Latest capture has partial coverage</summary>{current.last_warnings.map(warning => <p key={warning}>{warning}</p>)}</details>}
    <section className="analysis-workbench">
      <nav className="analysis-categories" aria-label="Analysis categories">{categories.map(([id, label]) => <button key={id} className={filters.category === id ? 'selected' : ''} onClick={() => change({ category: id })}><span>{label}</span><small>{id ? findings.data?.category_counts[id] || 0 : Object.values(findings.data?.category_counts || {}).reduce((a, b) => a + b, 0)}</small></button>)}</nav>
      <section className="analysis-results" aria-label="Static observations">
        <div className="analysis-filters"><input aria-label="Search observations" placeholder="Search observations…" value={filters.search} onChange={event => change({ search: event.target.value })} />
          <select aria-label="Review status" value={filters.status} onChange={event => change({ status: event.target.value })}><option value="">All statuses</option><option value="new">New</option><option value="reviewed">Reviewed</option><option value="dismissed">Dismissed</option></select>
          <select aria-label="Confidence" value={filters.confidence} onChange={event => change({ confidence: event.target.value })}><option value="">Any confidence</option>{['high', 'medium', 'low'].map(value => <option key={value}>{value}</option>)}</select>
          <select aria-label="Observation type" value={filters.kind} onChange={event => change({ kind: event.target.value })}><option value="">All types</option>{[['technology', 'Technologies'], ['endpoint', 'Endpoints'], ['parameter', 'Parameters'], ['reflection', 'Reflections'], ['url-input', 'URL inputs'], ['dom-flow', 'DOM flow leads'], ['request-url-control', 'Client URL control'], ['credential', 'Credentials'], ['source-map', 'Source maps'], ['stack-trace', 'Stack traces'], ['internal-address', 'Internal addresses'], ['cookie-flags', 'Cookie attributes'], ['cors', 'CORS']].map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select>
          <button onClick={() => setFilters(initial)}>Reset filters</button>
        </div>
        <div className="analysis-table-scroll" data-view-scroll={JSON.stringify(['static-analysis', projectId, filters])} data-view-ready={findings.isSuccess}>
          {findings.error && <p className="error" role="alert">{findings.error.message}</p>}
          {!findings.isSuccess && !findings.error && <p className="empty">Loading observations…</p>}
          {findings.isSuccess && !findings.data.items.length && <p className="empty">No observations match. Captured in-scope traffic is analyzed in the background.</p>}
          {!!findings.data?.items.length && <table className="analysis-table"><thead><tr><th>Observation</th><th>Confidence</th><th>Seen</th><th>Review</th></tr></thead><tbody>{findings.data.items.map(item => <tr key={item.id} className={selected === item.id ? 'selected' : ''} onClick={() => setSelected(item.id)}><td><button className="analysis-observation" onClick={() => setSelected(item.id)}><b>{item.title}</b><code>{item.method} {item.url}</code><small>{item.kind} · {item.severity}</small></button></td><td>{item.confidence}</td><td title={`${item.count} distinct captures`}>{item.count}</td><td>{item.status}</td></tr>)}</tbody></table>}
        </div>
        <footer className="analysis-pagination"><span>{findings.data?.total || 0} observations</span><button aria-label="Previous observations" disabled={filters.page <= 1} onClick={() => setFilters(previous => ({ ...previous, page: previous.page - 1 }))}>‹</button><span>Page {filters.page} / {pageCount}</span><button aria-label="Next observations" disabled={filters.page >= pageCount} onClick={() => setFilters(previous => ({ ...previous, page: previous.page + 1 }))}>›</button></footer>
      </section>
      <aside className="analysis-detail" data-view-scroll={JSON.stringify(['static-analysis-detail', projectId, selected])} data-view-ready={!selected || detail.isSuccess} aria-label="Observation details">
        {!selected && <p className="empty">Select an observation to inspect its evidence.</p>}
        {selected && detail.isPending && <p className="empty">Loading evidence…</p>}
        {detail.error && <p className="error" role="alert">{detail.error.message}</p>}
        {selected && detail.data && <ObservationDetail key={`${projectId}:${selected}:${generation}`} projectId={projectId} observation={detail.data} onRefresh={refresh} onClose={() => setSelected('')} />}
      </aside>
    </section>
    {options && current && <AnalysisOptions key={projectId} projectId={projectId} status={current} onClose={() => setOptions(false)} onSaved={data => { client.setQueryData([...prefix, 'status'], data); setOptions(false); void refresh() }} />}
    {technologyProviders && <TechnologyProvidersDialog key={projectId} project={projectId} onClose={() => setTechnologyProviders(false)} />}
  </main>
}

function ObservationDetail({ projectId, observation, onRefresh, onClose }: { projectId: string; observation: Observation; onRefresh: () => Promise<unknown>; onClose: () => void }) {
  const [notes, setNotes] = useState(observation.notes), [status, setStatus] = useState(observation.status)
  const review = useMutation({ mutationFn: () => api.review(projectId, observation.id, status, notes), onSuccess: onRefresh })
  const evidence = useMutation({ mutationFn: () => api.evidence(projectId, observation.id) })
  return <><header><h2>{observation.title}</h2><button aria-label="Close observation" onClick={onClose}>×</button></header>
    <p>{observation.description}</p><p className="muted">{observation.confidence} confidence · {observation.severity} · {observation.count} captures</p>
    <code className="analysis-url">{observation.method} {observation.url}</code>
    <h3>Details</h3><pre>{JSON.stringify(observation.details, null, 2)}</pre>
    <h3>Captured evidence</h3><p className="muted">Locations refer to decoded captured text. Excerpts show original captured values.</p>
    {observation.evidence?.map((sample, index) => <section className="analysis-evidence" key={`${sample.capture_id}:${sample.section}:${sample.offset}:${index}`}><div><b>{sample.section}</b><span>Line {sample.line}, column {sample.column} · offset {sample.offset}</span></div><pre>{sample.snippet}</pre><Link to={`/projects/${projectId}/sitemap?request=${encodeURIComponent(sample.capture_id)}&reveal=1`}>Open captured request ↗</Link></section>)}
    <div className="analysis-review"><label>Review status<select value={status} onChange={event => setStatus(event.target.value as Observation['status'])}><option value="new">New</option><option value="reviewed">Reviewed</option><option value="dismissed">Dismissed</option></select></label><label>Notes<textarea maxLength={10000} rows={4} value={notes} onChange={event => setNotes(event.target.value)} /></label><div><button disabled={review.isPending} onClick={() => review.mutate()}>Save review</button><button disabled={evidence.isPending} onClick={() => evidence.mutate()}>Save to evidence</button></div>
      {review.isSuccess && <span role="status">Review saved</span>}{evidence.isSuccess && <Link to={`/projects/${projectId}/network/evidence`}>Saved to evidence ↗</Link>}
      {(review.error || evidence.error) && <p className="error" role="alert">{(review.error || evidence.error)?.message}</p>}
    </div>
  </>
}

function AnalysisOptions({ projectId, status, onClose, onSaved }: { projectId: string; status: AnalysisStatus; onClose: () => void; onSaved: (status: AnalysisStatus) => void }) {
  const ref = useRef<HTMLDialogElement>(null), [settings, setSettings] = useState<AnalysisSettings>(status.settings)
  useEffect(() => { ref.current?.showModal() }, [])
  const save = useMutation({ mutationFn: () => api.configure(projectId, settings), onSuccess: onSaved })
  return <dialog className="analysis-options" ref={ref} onCancel={onClose} aria-labelledby="analysis-options-title" onClick={event => { if (event.target === event.currentTarget) onClose() }}><form onSubmit={event => { event.preventDefault(); save.mutate() }}>
    <header><h2 id="analysis-options-title">Analysis settings</h2><button type="button" aria-label="Close settings" onClick={onClose}>×</button></header>
    <div className="analysis-options-body"><p>Only existing, in-scope HTTP captures are analyzed. No requests are generated and application JavaScript is never executed.</p>
      <label>Delay between captures (milliseconds)<input type="number" min={250} max={60000} required value={settings.delay_ms} onChange={event => setSettings(previous => ({ ...previous, delay_ms: Number(event.target.value) }))} /></label>
      <label>Maximum bytes per message body<input type="number" min={16384} max={2097152} required value={settings.max_body_bytes} onChange={event => setSettings(previous => ({ ...previous, max_body_bytes: Number(event.target.value) }))} /></label>
      <p className="muted">Changing rules or body limits re-analyzes saved captures while preserving reviews and notes. Disabled rules do not produce observations.</p>
      <fieldset><legend>Rules</legend>{status.rules.map(rule => <label className="analysis-rule" key={rule.id}><input type="checkbox" checked={!settings.disabled_rules.includes(rule.id)} onChange={event => setSettings(previous => ({ ...previous, disabled_rules: event.target.checked ? previous.disabled_rules.filter(id => id !== rule.id) : [...previous.disabled_rules, rule.id] }))} /><span><b>{rule.name}</b><small>{rule.description}</small></span></label>)}</fieldset>
      <p className="muted">Engine {status.engine_version} · {status.max_findings.toLocaleString()} stored observations per project · up to 20 evidence samples each. Large, binary, malformed or budget-limited messages have limited coverage.</p>
      {save.error && <p className="error" role="alert">{save.error.message}</p>}
    </div><footer><button type="button" onClick={onClose}>Cancel</button><button type="submit" disabled={save.isPending}>Save settings</button></footer>
  </form></dialog>
}
