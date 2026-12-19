import { useEffect, useRef, useState, type ReactNode } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useLocation, useNavigate, useParams } from 'react-router-dom'
import { OptionsMenu } from '../../components/OptionsMenu'
import { useNavigationState } from '../navigation/useNavigationState'
import { serviceNetworksApi } from '../network/serviceNetworksApi'
import { collaboratorApi as api, emptyCorrelation, initialFilters, type CollaboratorSource, type Correlation, type CorrelationInput, type Filters, type InboxStatus, type Interaction, type Provider } from './collaboratorApi'
import './collaborator.css'

type View = 'interactions' | 'providers' | 'correlations'
type Dialog = 'import' | 'provider' | 'correlation' | 'settings' | ''
const protocols = ['dns', 'http', 'https', 'smtp', 'tls', 'other']
const date = (value: string) => new Date(value).toLocaleString()
function download(data: unknown) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }))
  const anchor = document.createElement('a'); anchor.href = url; anchor.download = 'collaborator-interactions.json'; anchor.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export function CollaboratorPage() {
  const { projectId = '' } = useParams(), client = useQueryClient(), location = useLocation(), navigate = useNavigate()
  const key = (name: string) => JSON.stringify(['collaborator', projectId, name])
  const [view, setView] = useNavigationState<View>(key('view'), 'interactions', value => ['interactions', 'providers', 'correlations'].includes(String(value)))
  const [filters, setFilters] = useNavigationState<Filters>(key('filters'), initialFilters, value => !!value && typeof value === 'object' && Object.keys(initialFilters).every(k => typeof (value as Record<string, unknown>)[k] === typeof initialFilters[k as keyof Filters]))
  const [selected, setSelected] = useNavigationState(key('selected'), '', value => typeof value === 'string')
  const [selectedProvider, setSelectedProvider] = useNavigationState(key('provider'), 'manual')
  const [selectedCorrelation, setSelectedCorrelation] = useNavigationState(key('correlation'), '')
  const [dialog, setDialog] = useState<Dialog>(''), [source, setSource] = useState<CollaboratorSource | null>(null)
  const [notice, setNotice] = useState('')
  const prefix = ['collaborator', projectId]
  const status = useQuery({ queryKey: [...prefix, 'status'], queryFn: () => api.status(projectId), refetchInterval: 5000 })
  const providers = useQuery({ queryKey: [...prefix, 'providers'], queryFn: () => api.providers(projectId) })
  const correlations = useQuery({ queryKey: [...prefix, 'correlations'], queryFn: () => api.correlations(projectId), refetchInterval: 10000 })
  const rows = useQuery({ queryKey: [...prefix, 'interactions', filters], queryFn: () => api.interactions(projectId, filters), enabled: view === 'interactions', refetchInterval: 5000 })
  const detail = useQuery({ queryKey: [...prefix, 'interaction', selected], queryFn: () => api.interaction(projectId, selected), enabled: view === 'interactions' && !!selected, refetchInterval: 5000, retry: false })
  const refresh = () => client.invalidateQueries({ queryKey: prefix })
  const exported = useMutation({ mutationFn: () => api.export(projectId, filters), onSuccess: download })
  const incomingSource = location.state?.collaboratorSource as CollaboratorSource | undefined
  useEffect(() => {
    if (!incomingSource || typeof incomingSource.endpoint !== 'string') return
    setSource(incomingSource); setDialog('correlation')
    navigate(location.pathname, { replace: true, state: { ...location.state, collaboratorSource: undefined } })
  }, [incomingSource, location.pathname, location.state, navigate])
  function change(values: Partial<Filters>) { setView('interactions'); setFilters(old => ({ ...old, ...values, page: 1 })) }
  function close() { setDialog(''); setSource(null) }
  const currentProvider = providers.data?.find(row => row.id === selectedProvider)
  const currentCorrelation = correlations.data?.find(row => row.id === selectedCorrelation)
  const pages = Math.max(1, Math.ceil((rows.data?.total || 0) / 50))
  return <main className="page feature-page collaborator-page">
    <header className="collaborator-toolbar"><h1>Collaborator</h1><span className="muted">{status.data?.total ?? '…'} interactions · {status.data?.unmatched ?? '…'} unassigned</span><div>
      <button onClick={() => setDialog('correlation')}>Register reference</button><button onClick={() => setDialog('import')}>Import interactions</button>
      <OptionsMenu label="Collaborator options" floating><button onClick={() => setDialog('provider')}>Register provider</button><button onClick={() => setDialog('settings')} disabled={!status.data}>Retention settings</button><button onClick={() => exported.mutate()} disabled={exported.isPending || view !== 'interactions'}>Export current page</button><button onClick={() => void refresh()}>Refresh inbox</button><Link to={`/projects/${projectId}/network/docs?doc=collaborator`}>Collaborator guide</Link></OptionsMenu>
    </div></header>
    {notice && <p role="status" className="collaborator-notice">{notice}<button aria-label="Dismiss Collaborator notification" onClick={() => setNotice('')}>×</button></p>}
    {(status.error || providers.error || correlations.error || exported.error) && <p className="error" role="alert">{(status.error || providers.error || correlations.error || exported.error)?.message}</p>}
    <section className="collaborator-workbench">
      <nav className="collaborator-categories" aria-label="Collaborator categories">
        <button className={view === 'interactions' && !filters.protocol && !filters.unmatched ? 'selected' : ''} onClick={() => change({ protocol: '', unmatched: false })}>All interactions <small>{status.data?.total || 0}</small></button>
        {protocols.map(protocol => <button key={protocol} className={view === 'interactions' && filters.protocol === protocol ? 'selected' : ''} onClick={() => change({ protocol, unmatched: false })}>{protocol.toUpperCase()}<small>{status.data?.protocol_counts[protocol] || 0}</small></button>)}
        <button className={view === 'interactions' && filters.unmatched ? 'selected' : ''} onClick={() => change({ protocol: '', unmatched: true, correlation_id: '' })}>Unassigned<small>{status.data?.unmatched || 0}</small></button>
        <hr /><button className={view === 'providers' ? 'selected' : ''} onClick={() => setView('providers')}>Providers</button><button className={view === 'correlations' ? 'selected' : ''} onClick={() => setView('correlations')}>References</button>
      </nav>
      <section className="collaborator-results" aria-label="Collaborator results">
        {view === 'interactions' ? <>
          <div className="collaborator-filters"><input aria-label="Search interactions" placeholder="Search interactions…" maxLength={300} value={filters.search} onChange={event => change({ search: event.target.value })} />
            <select aria-label="Interaction provider" value={filters.provider_id} onChange={event => change({ provider_id: event.target.value })}><option value="">All providers</option>{providers.data?.map(provider => <option key={provider.id} value={provider.id}>{provider.name}</option>)}</select>
            <select aria-label="Interaction review filter" value={filters.review_status} onChange={event => change({ review_status: event.target.value })}><option value="">All statuses</option>{['new', 'reviewed', 'dismissed'].map(value => <option key={value}>{value}</option>)}</select>
            <select aria-label="Interaction reference filter" value={filters.correlation_id} onChange={event => change({ correlation_id: event.target.value, unmatched: false })}><option value="">All references</option>{correlations.data?.map(row => <option key={row.id} value={row.id}>{row.label}</option>)}</select>
            <button onClick={() => setFilters(initialFilters)}>Reset filters</button>
          </div>
          <div className="collaborator-table-scroll" data-view-scroll={key(JSON.stringify(filters))} data-view-ready={rows.isSuccess}>
            {rows.error && <p className="error" role="alert">{rows.error.message}</p>}
            {rows.isPending && <p className="empty">Loading interactions…</p>}
            {rows.isSuccess && !rows.data.items.length && <p className="empty">No interactions match. Import existing provider observations to populate this inbox.</p>}
            {!!rows.data?.items.length && <table><thead><tr><th>Interaction</th><th>Protocol</th><th>Review</th></tr></thead><tbody>{rows.data.items.map(row => <tr key={row.id} className={row.id === selected ? 'selected' : ''}><td><button className="collaborator-row" onClick={() => setSelected(row.id)}><b>{row.summary || row.external_id}</b><code>{row.external_reference || 'Unassigned reference'}</code><small>{row.provider_name} · {date(row.occurred_at)}</small></button></td><td>{row.protocol.toUpperCase()}</td><td>{row.status}</td></tr>)}</tbody></table>}
          </div><footer className="collaborator-pagination"><span>{rows.data?.total || 0} interactions</span><button aria-label="Previous interactions" disabled={filters.page <= 1} onClick={() => setFilters(old => ({ ...old, page: old.page - 1 }))}>‹</button><span>Page {filters.page} / {pages}</span><button aria-label="Next interactions" disabled={filters.page >= pages} onClick={() => setFilters(old => ({ ...old, page: old.page + 1 }))}>›</button></footer>
        </> : <div className="collaborator-table-scroll" data-view-scroll={key(view)} data-view-ready={view === 'providers' ? providers.isSuccess : correlations.isSuccess}>
          {view === 'providers' ? <><div className="collaborator-list-heading"><h2>Providers</h2><button onClick={() => setDialog('provider')}>Register provider</button></div>{providers.data?.map(row => <button key={row.id} className={`collaborator-card ${selectedProvider === row.id ? 'selected' : ''}`} onClick={() => setSelectedProvider(row.id)}><b>{row.name}</b><small>{row.enabled ? 'Imports enabled' : 'Imports disabled'}</small><code>{row.id}</code></button>)}</> : <><div className="collaborator-list-heading"><h2>References</h2><button onClick={() => setDialog('correlation')}>Register reference</button></div>{correlations.isSuccess && !correlations.data.length && <p className="empty">Register a provider's external reference to link its observations.</p>}{correlations.data?.map(row => <button key={row.id} className={`collaborator-card ${selectedCorrelation === row.id ? 'selected' : ''}`} onClick={() => setSelectedCorrelation(row.id)}><b>{row.label}</b><code>{row.external_reference}</code><small>{row.interaction_count || 0} interactions</small></button>)}</>}
        </div>}
      </section>
      <aside className="collaborator-detail" aria-label="Collaborator details" data-view-scroll={key(`detail:${view}:${selected}`)} data-view-ready={view !== 'interactions' || !selected || detail.isSuccess}>
        {view === 'interactions' && <>{!selected && <p className="empty">Select an interaction to inspect its evidence.</p>}{selected && detail.isPending && <p className="empty">Loading interaction…</p>}{detail.error && <p className="error" role="alert">{detail.error.message}<button onClick={() => void detail.refetch()}>Retry</button></p>}{detail.data && <InteractionDetail key={`${projectId}:${selected}`} project={projectId} row={detail.data} correlations={correlations.data || []} onRefresh={refresh} onClose={() => setSelected('')} />}</>}
        {view === 'providers' && (currentProvider ? <ProviderEditor key={`${projectId}:${currentProvider.id}`} project={projectId} row={currentProvider} onSaved={refresh} /> : <p className="empty">Select a provider.</p>)}
        {view === 'correlations' && (currentCorrelation ? <CorrelationEditor key={`${projectId}:${currentCorrelation.id}`} project={projectId} row={currentCorrelation} providers={providers.data || []} onSaved={refresh} onView={() => change({ correlation_id: currentCorrelation.id, provider_id: '', protocol: '', unmatched: false })} /> : <p className="empty">Select a reference to inspect or update its source links.</p>)}
      </aside>
    </section>
    {dialog && <Modal title={{ import: 'Import interactions', provider: 'Register provider', correlation: 'Register reference', settings: 'Retention settings' }[dialog]} onClose={close}>
      {dialog === 'import' && <ImportForm key={projectId} project={projectId} providers={providers.data || []} onImported={message => { setNotice(message); close(); void refresh() }} />}
      {dialog === 'provider' && <NewProvider project={projectId} onSaved={row => { setSelectedProvider(row.id); setView('providers'); close(); void refresh() }} />}
      {dialog === 'correlation' && <CorrelationEditor key={projectId} project={projectId} source={source} providers={providers.data || []} onSaved={() => { setNotice('Reference registered. Exact matching imports are linked automatically.'); close(); return refresh() }} />}
      {dialog === 'settings' && status.data && <RetentionForm project={projectId} status={status.data} onSaved={refresh} />}
    </Modal>}
  </main>
}

function Modal({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => { ref.current?.showModal() }, [])
  return <dialog className="collaborator-dialog" ref={ref} aria-label={title} onCancel={onClose} onClick={event => { if (event.target === event.currentTarget) onClose() }}><header><h2>{title}</h2><button aria-label={`Close ${title}`} onClick={onClose}>×</button></header><div className="collaborator-dialog-body">{children}</div></dialog>
}

function InteractionDetail({ project, row, correlations, onRefresh, onClose }: { project: string; row: Interaction; correlations: Correlation[]; onRefresh: () => Promise<unknown>; onClose: () => void }) {
  const [base, setBase] = useState(row), [notes, setNotes] = useState(row.notes), [status, setStatus] = useState(row.status), [correlation, setCorrelation] = useState(row.correlation_id)
  const review = useMutation({ mutationFn: () => api.review(project, base, status, notes, correlation), onSuccess: data => { setBase(data); void onRefresh() } })
  const evidence = useMutation({ mutationFn: () => api.evidence(project, row.id) })
  const remove = useMutation({ mutationFn: () => api.remove(project, row), onSuccess: () => { onClose(); void onRefresh() } })
  const source = row.correlation
  return <><header><h2>{row.summary || row.external_id}</h2><button aria-label="Close interaction" onClick={onClose}>×</button></header>
    <p className="muted">Imported provider observation · {row.protocol.toUpperCase()}</p>
    <dl><dt>Provider at import</dt><dd>{row.provider_name} <code>{row.provider_id}</code></dd><dt>External ID</dt><dd><code>{row.external_id}</code></dd><dt>External reference</dt><dd><code>{row.external_reference || 'None supplied'}</code></dd><dt>Observed at</dt><dd>{date(row.occurred_at)}</dd><dt>Imported at</dt><dd>{date(row.received_at)}</dd><dt>Remote address</dt><dd>{row.remote_address || 'Not supplied'}</dd></dl>
    <p>Interaction evidence requires contextual review before making a vulnerability finding.</p>
    {source && <section className="collaborator-source"><h3>{source.label}</h3>{source.endpoint && <code>{source.endpoint}</code>}{source.capture_id && <Link to={`/projects/${project}/sitemap?request=${encodeURIComponent(source.capture_id)}&reveal=1`}>Open captured request ↗</Link>}{source.service_network_id && <Link to={`/projects/${project}/network?investigation=${encodeURIComponent(source.service_network_id)}`}>Open service network ↗</Link>}</section>}
    <h3>Request / query evidence</h3><pre>{row.request || 'Not supplied'}</pre><h3>Response evidence</h3><pre>{row.response || 'Not supplied'}</pre><h3>Provider details</h3><pre>{JSON.stringify(row.details, null, 2)}</pre>
    {row.revision !== base.revision && <p role="status">This interaction changed. Your draft is preserved. <button onClick={() => { setBase(row); setNotes(row.notes); setStatus(row.status); setCorrelation(row.correlation_id) }}>Reload saved review</button></p>}
    <form className="collaborator-form" onSubmit={event => { event.preventDefault(); review.mutate() }}><label>Review status<select aria-label="Review status" value={status} onChange={event => setStatus(event.target.value as Interaction['status'])}>{['new', 'reviewed', 'dismissed'].map(value => <option key={value}>{value}</option>)}</select></label>
      <label>Linked reference<select aria-label="Linked reference" value={correlation} onChange={event => setCorrelation(event.target.value)}><option value="">Unassigned</option>{correlations.filter(item => item.provider_id === row.provider_id).map(item => <option key={item.id} value={item.id}>{item.label}</option>)}</select></label>
      <label>Review notes<textarea rows={5} maxLength={10000} value={notes} onChange={event => setNotes(event.target.value)} /></label><div className="collaborator-actions"><button disabled={review.isPending}>Save review</button><button type="button" disabled={evidence.isPending} onClick={() => evidence.mutate()}>Save to evidence</button><button type="button" className="danger" disabled={remove.isPending} onClick={() => { if (confirm('Permanently delete this interaction? Saved evidence is retained.')) remove.mutate() }}>Delete interaction</button></div>
      {review.isSuccess && <p role="status">Review saved</p>}{evidence.data && <Link to={`/projects/${project}/network/evidence?evidence=${evidence.data.id}`}>Open saved evidence ↗</Link>}{(review.error || evidence.error || remove.error) && <p className="error" role="alert">{(review.error || evidence.error || remove.error)?.message}</p>}
    </form>
  </>
}

function NewProvider({ project, onSaved }: { project: string; onSaved: (row: Provider) => void }) {
  const [name, setName] = useState(''), [description, setDescription] = useState('')
  const save = useMutation({ mutationFn: () => api.createProvider(project, name, description), onSuccess: onSaved })
  return <form className="collaborator-form" onSubmit={event => { event.preventDefault(); save.mutate() }}><label>Provider name<input required maxLength={120} value={name} onChange={event => setName(event.target.value)} /></label><label>Description<textarea maxLength={2000} rows={3} value={description} onChange={event => setDescription(event.target.value)} /></label><p>Adapters submit existing observations through the authenticated event import contract.</p><button disabled={save.isPending || !name.trim()}>Register provider</button>{save.error && <p className="error" role="alert">{save.error.message}</p>}</form>
}

function ProviderEditor({ project, row, onSaved }: { project: string; row: Provider; onSaved: () => Promise<unknown> }) {
  const [base, setBase] = useState(row), [name, setName] = useState(row.name), [description, setDescription] = useState(row.description), [enabled, setEnabled] = useState(row.enabled)
  const save = useMutation({ mutationFn: () => api.saveProvider(project, base, { name, description, enabled }), onSuccess: data => { setBase(data); void onSaved() } })
  return <><h2>{row.name}</h2><code>{row.id}</code><p>Disabling imports preserves existing records and source attribution.</p><form className="collaborator-form" onSubmit={event => { event.preventDefault(); save.mutate() }}><label>Provider name<input required maxLength={120} value={name} onChange={event => setName(event.target.value)} /></label><label>Description<textarea maxLength={2000} rows={4} value={description} onChange={event => setDescription(event.target.value)} /></label><label className="collaborator-checkbox"><input type="checkbox" checked={enabled} onChange={event => setEnabled(event.target.checked)} />Enable imports</label><button disabled={save.isPending}>Save provider</button>{save.isSuccess && <p role="status">Provider saved</p>}{save.error && <p className="error" role="alert">{save.error.message}</p>}{row.revision !== base.revision && <button type="button" onClick={() => { setBase(row); setName(row.name); setDescription(row.description); setEnabled(row.enabled) }}>Reload provider</button>}</form></>
}

function CorrelationEditor({ project, row, providers, source, onSaved, onView }: { project: string; row?: Correlation; providers: Provider[]; source?: CollaboratorSource | null; onSaved: () => Promise<unknown>; onView?: () => void }) {
  const [base, setBase] = useState(row), [values, setValues] = useState<CorrelationInput>(() => row ? { provider_id: row.provider_id, external_reference: row.external_reference, label: row.label, endpoint: row.endpoint, capture_id: row.capture_id, service_network_id: row.service_network_id, notes: row.notes } : { ...emptyCorrelation(), ...source })
  const networks = useQuery({ queryKey: ['projects', project, 'service-networks'], queryFn: () => serviceNetworksApi.list(project) })
  const save = useMutation({ mutationFn: () => base ? api.saveCorrelation(project, base, values) : api.createCorrelation(project, values), onSuccess: data => { setBase(data); void onSaved() } })
  const field = (name: keyof CorrelationInput, value: string) => setValues(old => ({ ...old, [name]: value }))
  return <form className="collaborator-form" onSubmit={event => { event.preventDefault(); save.mutate() }}>{row && <h2>{row.label}</h2>}<label>Provider<select aria-label="Provider" required disabled={!!row} value={values.provider_id} onChange={event => field('provider_id', event.target.value)}>{providers.map(provider => <option key={provider.id} value={provider.id}>{provider.name}</option>)}</select></label><label>External reference<input required disabled={!!row} maxLength={256} value={values.external_reference} onChange={event => field('external_reference', event.target.value)} /></label><label>Reference label<input required maxLength={200} value={values.label} onChange={event => field('label', event.target.value)} /></label><label>Source endpoint<input type="url" maxLength={4096} value={values.endpoint} onChange={event => field('endpoint', event.target.value)} /></label><label>Captured request ID<input maxLength={128} value={values.capture_id} onChange={event => field('capture_id', event.target.value)} /></label><label>Service network<select aria-label="Service network" value={values.service_network_id} onChange={event => field('service_network_id', event.target.value)}><option value="">No service network</option>{values.service_network_id && !networks.data?.some(item => item.id === values.service_network_id) && <option value={values.service_network_id}>Unavailable network ({values.service_network_id})</option>}{networks.data?.map(network => <option key={network.id} value={network.id}>{network.name}</option>)}</select></label>{networks.error && <p className="error" role="alert">{networks.error.message}</p>}<label>Reference notes<textarea rows={4} maxLength={10000} value={values.notes} onChange={event => field('notes', event.target.value)} /></label><p className="muted">References match exactly within one provider. No hostname or timing-based attribution is inferred.</p><div className="collaborator-actions"><button disabled={save.isPending}>{row ? 'Save reference' : 'Register reference'}</button>{onView && <button type="button" onClick={onView}>View interactions</button>}</div>{save.isSuccess && <p role="status">Reference saved</p>}{save.error && <p className="error" role="alert">{save.error.message}</p>}{row && base && row.revision !== base.revision && <button type="button" onClick={() => { setBase(row); setValues({ provider_id: row.provider_id, external_reference: row.external_reference, label: row.label, endpoint: row.endpoint, capture_id: row.capture_id, service_network_id: row.service_network_id, notes: row.notes }) }}>Reload reference</button>}</form>
}

const sample = JSON.stringify({ format: 'awe-collaborator-events', version: 1, events: [{ external_id: 'import-001', external_reference: 'reference-001', protocol: 'dns', occurred_at: '2026-12-18T10:00:00Z', summary: 'Imported DNS observation', request: '', details: {} }] }, null, 2)
function ImportForm({ project, providers, onImported }: { project: string; providers: Provider[]; onImported: (message: string) => void }) {
  const [provider, setProvider] = useState('manual'), [text, setText] = useState(''), [fileError, setFileError] = useState('')
  const activeProvider = providers.find(item => item.id === provider && item.enabled)?.id || providers.find(item => item.enabled)?.id || ''
  const upload = useMutation({ mutationFn: async () => {
    if (new TextEncoder().encode(text).length > 4194304) throw Error('Import is limited to 4 MiB')
    let value: unknown
    try { value = JSON.parse(text) } catch { throw Error('Enter a valid JSON event batch') }
    return api.ingest(project, activeProvider, value)
  }, onSuccess: data => onImported(`Imported ${data.inserted} interactions; ${data.duplicates} duplicates skipped.`) })
  return <form className="collaborator-form" onSubmit={event => { event.preventDefault(); upload.mutate() }}><label>Import provider<select aria-label="Import provider" value={activeProvider} onChange={event => setProvider(event.target.value)}>{providers.filter(item => item.enabled).map(item => <option key={item.id} value={item.id}>{item.name}</option>)}</select></label><label>JSON file<input type="file" accept=".json,application/json" onChange={event => {
    const file = event.target.files?.[0]; setFileError('')
    if (!file) return
    if (file.size > 4194304) { setFileError('Import is limited to 4 MiB'); return }
    void file.text().then(setText).catch(() => setFileError('Could not read file'))
  }} /></label><label>Event batch JSON<textarea spellCheck={false} rows={13} value={text} onChange={event => setText(event.target.value)} /></label><p>Up to 200 events and 4 MiB per batch. External IDs must remain stable across retries. Conflicting IDs reject the entire batch.</p><details><summary>Event contract example</summary><pre>{sample}</pre></details><button disabled={upload.isPending || !text.trim() || !activeProvider}>Import interactions</button>{(upload.error || fileError) && <p className="error" role="alert">{upload.error?.message || fileError}</p>}</form>
}

function RetentionForm({ project, status, onSaved }: { project: string; status: InboxStatus; onSaved: () => Promise<unknown> }) {
  const [base, setBase] = useState(status), [days, setDays] = useState(status.settings.retention_days)
  const save = useMutation({ mutationFn: () => api.configure(project, base, days), onSuccess: data => { setBase(data); void onSaved() } })
  const prune = useMutation({ mutationFn: () => api.prune(project, base), onSuccess: () => void onSaved() })
  return <form className="collaborator-form" onSubmit={event => { event.preventDefault(); save.mutate() }}><p>{status.total.toLocaleString()} / {status.max_events.toLocaleString()} interactions · {(status.bytes / 1048576).toFixed(2)} / {status.max_bytes / 1048576} MiB of imported evidence.</p><label>Retention period in days<input type="number" required min={1} max={3650} value={days} onChange={event => setDays(Number(event.target.value))} /></label><p>Retention uses import time. Changing this setting does not delete records. Pruning permanently removes eligible inbox records; saved evidence remains.</p><button disabled={save.isPending}>Save retention settings</button><button type="button" className="danger" disabled={!status.expired || prune.isPending} onClick={() => { if (confirm(`Permanently remove imports older than ${base.settings.retention_days} days?`)) prune.mutate() }}>Prune expired imports ({status.expired})</button>{save.isSuccess && <p role="status">Retention settings saved</p>}{prune.data && <p role="status">Deleted {prune.data.deleted} expired interactions</p>}{(save.error || prune.error) && <p className="error" role="alert">{(save.error || prune.error)?.message}</p>}</form>
}
