import { useEffect, useMemo, useRef } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useParams, useSearchParams } from 'react-router-dom'

import { api, type StoredResult } from '../../api/client'
import { useNavigationState } from '../navigation/useNavigationState'
import { resultSelection } from '../selection/model'
import { useCollectionSelection } from '../selection/useCollectionSelection'
import { OptionsMenu } from '../../components/OptionsMenu'
import { Spinner } from '../../components/Spinner'
import { SubdomainImportPanel } from './SubdomainImportPanel'
import './results-scope.css'

const knownCategories: Array<[string, string]> = [
  ['subdomain', 'Subdomain Enum'],
  ['dns', 'DNS Records'],
  ['portscan', 'Port Scan'],
  ['http', 'Live HTTP Hosts'],
  ['technology', 'Technologies'],
  ['crawl', 'Endpoints / Crawl'],
  ['params', 'Parameters'],
  ['fuzz', 'Directory Fuzz'],
  ['vuln', 'Vulnerabilities'],
  ['osint', 'OSINT / Cloud'],
]

type Category = string
type Column = { label: string; fields: string[] }

const schemas: Partial<Record<Category, Column[]>> = {
  subdomain: [{ label: 'Domain', fields: ['domain'] }, { label: 'IP Address(es)', fields: ['ip_addresses', 'ip'] }],
  dns: [{ label: 'Name', fields: ['name'] }, { label: 'Type', fields: ['record_type', 'type'] }, { label: 'Value', fields: ['value'] }],
  portscan: [{ label: 'Host', fields: ['host'] }, { label: 'Port', fields: ['port'] }, { label: 'Protocol', fields: ['protocol'] }, { label: 'Service', fields: ['service'] }, { label: 'Version', fields: ['version'] }, { label: 'State', fields: ['state'] }],
  http: [{ label: 'URL', fields: ['url'] }, { label: 'Status', fields: ['status_code', 'status'] }, { label: 'Title', fields: ['title'] }, { label: 'Technologies', fields: ['technologies', 'tech'] }],
  technology: [{ label: 'Technology', fields: ['name', 'technology'] }, { label: 'Version', fields: ['version'] }, { label: 'Endpoint', fields: ['url'] }, { label: 'Categories', fields: ['categories'] }, { label: 'Confidence', fields: ['confidence'] }],
  crawl: [{ label: 'URL', fields: ['url'] }, { label: 'Method', fields: ['method'] }, { label: 'Status', fields: ['status_code', 'status'] }, { label: 'Parameters', fields: ['parameters', 'params'] }],
  params: [{ label: 'Parameter', fields: ['name'] }, { label: 'Endpoint', fields: ['endpoint', 'url'] }, { label: 'Method', fields: ['method'] }, { label: 'Type', fields: ['param_type', 'type'] }, { label: 'Example', fields: ['example_value', 'value'] }],
  fuzz: [{ label: 'Base URL', fields: ['url'] }, { label: 'Path', fields: ['path'] }, { label: 'Status', fields: ['status_code', 'status'] }, { label: 'Length', fields: ['content_length', 'length'] }, { label: 'Words', fields: ['words'] }, { label: 'Lines', fields: ['lines'] }, { label: 'Redirect', fields: ['redirect_url'] }],
  vuln: [{ label: 'Severity', fields: ['severity'] }, { label: 'Name', fields: ['name'] }, { label: 'URL', fields: ['url'] }, { label: 'Template', fields: ['template_id'] }, { label: 'Tags', fields: ['tags'] }],
  osint: [{ label: 'Type', fields: ['result_type', 'type'] }, { label: 'Value', fields: ['value'] }, { label: 'Provider', fields: ['provider'] }, { label: 'Extra', fields: ['extra'] }],
}

const staticAsset = /\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|mp[34]|webm)(?:[?#]|$)/i

function displayValue(value: unknown): string {
  if (value === null || value === undefined || value === '') return '—'
  if (Array.isArray(value)) return value.map(displayValue).join(', ')
  if (typeof value === 'object') return JSON.stringify(value)
  return String(value)
}

function fieldValue(result: StoredResult, fields: string[]): string {
  for (const field of fields) {
    if (result.data[field] !== undefined && result.data[field] !== '') return displayValue(result.data[field])
  }
  return '—'
}

function csvCell(value: string): string {
  return `"${value.replaceAll('"', '""')}"`
}

export function ResultsPage() {
  const { projectId = '' } = useParams()
  const [searchParams] = useSearchParams()
  const queryClient = useQueryClient()
  const viewKey = (name: string) => JSON.stringify(['results', projectId, name])
  const [category, setCategory] = useNavigationState<Category>(viewKey('category'), 'http')
  const [sessionId, setSessionId] = useNavigationState(viewKey('session'), searchParams.get('session') || 'all')
  const [source, setSource] = useNavigationState(viewKey('source'), 'combined')
  const [search, setSearch] = useNavigationState(viewKey('search'), '')
  const [hideStatic, setHideStatic] = useNavigationState(viewKey('hide-static'), true)
  const [scopeFilter, setScopeFilter] = useNavigationState<'all' | 'in' | 'out' | 'unknown'>(viewKey('scope'), 'all', value => ['all', 'in', 'out', 'unknown'].includes(String(value)))
  const importDialog = useRef<HTMLDialogElement>(null)
  const sessions = useQuery({
    queryKey: ['projects', projectId, 'sessions'],
    queryFn: () => api.listSessions(projectId),
    enabled: Boolean(projectId),
  })
  const results = useQuery({
    queryKey: ['projects', projectId, 'results', sessionId],
    queryFn: () => sessionId === 'all' ? api.listProjectResults(projectId) : api.listResults(projectId, sessionId),
    enabled: Boolean(projectId),
    staleTime: 0,
    refetchOnMount: 'always',
  })
  const scopedResults = useMemo(() => (results.data || []).filter(item => scopeFilter === 'all' || (scopeFilter === 'in' ? item.in_scope === true : scopeFilter === 'out' ? item.in_scope === false : item.in_scope == null)), [results.data, scopeFilter])
  const categories = useMemo(() => {
    const known = new Set(knownCategories.map(([key]) => key))
    const extra = [...new Set(results.data?.map((item) => item.category) ?? [])]
      .filter((key) => !known.has(key))
      .sort()
      .map((key): [string, string] => [key, key.replaceAll('_', ' ').replace(/\b\w/g, (letter) => letter.toUpperCase())])
    return [...knownCategories, ...extra]
  }, [results.data])

  const counts = useMemo(() => Object.fromEntries(categories.map(([key]) => [key, scopedResults.filter((item) => item.category === key).length])), [categories, scopedResults])
  const requestedSession = searchParams.get('session')
  const currentSession = useRef(sessionId); currentSession.current = sessionId
  useEffect(() => { if (requestedSession && requestedSession !== currentSession.current) { setSessionId(requestedSession); setSource('combined') } }, [requestedSession, setSessionId, setSource])

  const categoryResults = useMemo(() => scopedResults.filter((item) => item.category === category), [category, scopedResults])
  const sources = useMemo(() => {
    const sourceCounts = new Map<string, number>()
    categoryResults.forEach((item) => item.sources.forEach((itemSource) => sourceCounts.set(itemSource, (sourceCounts.get(itemSource) ?? 0) + 1)))
    return [...sourceCounts.entries()].sort((a, b) => b[1] - a[1])
  }, [categoryResults])
  const filtered = useMemo(() => {
    const query = search.trim().toLowerCase()
    return categoryResults.filter((item) => {
      if (source !== 'combined' && !item.sources.includes(source)) return false
      if (hideStatic && (category === 'crawl' || category === 'params')) {
        const assetTarget = displayValue(item.data.url ?? item.data.endpoint ?? '')
        if (staticAsset.test(assetTarget)) return false
      }
      return !query || `${item.result_key} ${JSON.stringify(item.data)} ${item.sources.join(' ')}`.toLowerCase().includes(query)
    })
  }, [category, categoryResults, hideStatic, search, source])
  const selectionItems = useMemo(() => filtered.map(item => resultSelection(item, sessionId)), [filtered, sessionId])
  const selection = useCollectionSelection(projectId, 'results', selectionItems, JSON.stringify([category, sessionId, source, search, hideStatic, scopeFilter]), results.isSuccess)
  const columns = schemas[category] ?? [{ label: 'Result', fields: [] }]

  function exportCsv() {
    const header = [...columns.map((column) => column.label), 'Sources']
    const rows = filtered.map((item) => [...columns.map((column) => column.fields.length ? fieldValue(item, column.fields) : item.result_key), item.sources.join(', ')])
    const csv = [header, ...rows].map((row) => row.map((cell) => csvCell(cell)).join(',')).join('\n')
    const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }))
    const link = document.createElement('a')
    link.href = url
    link.download = `awe-${category}-results.csv`
    link.click()
    URL.revokeObjectURL(url)
  }

  return <main className="page results-page">
    <div className="results-toolbar panel">
      <select aria-label="Result session" value={sessionId} onChange={(event) => { setSessionId(event.target.value); setSource('combined') }}><option value="all">All results</option>{sessions.data?.map((session) => <option value={session.id} key={session.id}>{session.name} · {new Date(session.started_at).toLocaleString()}</option>)}</select>
      <input aria-label="Search results" value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search the current category…" />
      <select className="result-scope-filter" aria-label="Result scope" value={scopeFilter} onChange={event => { setScopeFilter(event.target.value as typeof scopeFilter); setSource('combined') }}><option value="all">All scopes</option><option value="in">In scope only</option><option value="out">Out of scope only</option><option value="unknown">Unknown scope</option></select>
      {(category === 'crawl' || category === 'params') && <label className="result-toggle"><input type="checkbox" checked={hideStatic} onChange={(event) => setHideStatic(event.target.checked)} /> Hide static assets</label>}
      <div className="results-header-actions"><span className="result-total">{scopeFilter !== 'all' ? `${scopedResults.length} of ` : ''}{results.data?.length ?? 0} unique</span><OptionsMenu label="Results options"><button type="button" onClick={() => importDialog.current?.showModal()}>Import subdomains</button><button type="button" onClick={exportCsv} disabled={!filtered.length}>Export CSV</button><button type="button" onClick={() => void queryClient.invalidateQueries({ queryKey: ['projects', projectId, 'results'] })}>Refresh results</button></OptionsMenu></div>
    </div>
    <dialog ref={importDialog} className="results-import-dialog" aria-labelledby="results-import-title" onClick={event => { if (event.target === event.currentTarget) importDialog.current?.close() }}>
      <SubdomainImportPanel projectId={projectId} compact headingId="results-import-title" onClose={() => importDialog.current?.close()} />
    </dialog>
    {results.isError && <p className="error">Results could not be loaded. Check the backend and MongoDB connection.</p>}
    <section className="results-browser">
      <aside className="panel result-categories" aria-label="Result categories"><b>Categories</b>{categories.map(([key, label]) => <button className={category === key ? 'selected' : ''} onClick={() => { setCategory(key); setSource('combined') }} key={key}><span>{label}</span><em>{counts[key]}</em></button>)}</aside>
      <div className="panel result-content">
        <div className="result-source-tabs"><button className={source === 'combined' ? 'selected' : ''} onClick={() => setSource('combined')}>Combined <span>{categoryResults.length}</span></button>{sources.map(([itemSource, count]) => <button className={source === itemSource ? 'selected' : ''} onClick={() => setSource(itemSource)} key={itemSource}>{itemSource.replaceAll('_', ' ')} <span>{count}</span></button>)}</div>
        {selection.toolbar}
        <div className="result-stats"><strong>{filtered.length}</strong> shown · {categoryResults.length} unique · {sources.length} sources</div>
        {results.isFetching && <div className="empty compact"><Spinner size="small" label="Loading results…" /></div>}
        {!results.isFetching && filtered.length === 0 && <div className="empty">No results match this view.</div>}
        {filtered.length > 0 && <div data-view-scroll={JSON.stringify(['results-table', category, sessionId, source, search, hideStatic, scopeFilter])} data-view-ready={results.isSuccess} className="result-data-table" role="region" aria-label="Results table" tabIndex={0} onKeyDown={selection.collectionKeyDown}><table><thead><tr><th className="selection-checkbox" aria-label="Selection" />{columns.map((column) => <th key={column.label}>{column.label}</th>)}<th>Sources</th><th className="result-actions-column">Actions</th></tr></thead><tbody>{filtered.map((item, index) => <tr {...selection.rowProps(selectionItems[index])} tabIndex={0} className={item.reviewed ? 'result-reviewed' : ''} key={`${item.category}-${item.result_key}`} title={item.result_key} onClick={event => selection.select(selectionItems[index].id, event)}><td className="selection-checkbox">{selection.checkbox(selectionItems[index])}</td>{columns.map((column) => <td key={column.label}><code className={category === 'vuln' && column.label === 'Severity' ? `severity-${fieldValue(item, column.fields).toLowerCase()}` : ''}>{column.fields.length ? fieldValue(item, column.fields) : item.result_key}</code></td>)}<td>{item.sources.join(', ') || '—'}</td><td className="result-row-actions">{item.reviewed && <span title="Reviewed">✓</span>}{selection.trigger(selectionItems[index])}</td></tr>)}</tbody></table></div>}
      </div>
    </section>
  </main>
}
