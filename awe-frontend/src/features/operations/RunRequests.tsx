import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { request } from '../../api/client'
import type { RunArtifact } from '../../api/runtime'
import { requestMatches, requestReports, requestText, type RequestRecord } from './requestTrace'
import './run-requests.css'

const pageSize = 50
const states = { sent: 'Sent', not_sent: 'Not sent', send_failed_or_partial: 'Send failed; delivery uncertain' }

export function RunRequests({ projectId, runId, artifacts, active, truncated, onRefresh, refreshing }: {
  projectId: string; runId: string; artifacts: RunArtifact[]; active: boolean; truncated?: boolean
  onRefresh: () => void; refreshing: boolean
}) {
  const reports = requestReports(artifacts)
  const [reportId, setReportId] = useState('')
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(0)
  const artifact = reports.find(item => item.id === reportId) || reports[0]
  const base = `/projects/${encodeURIComponent(projectId)}/runs/${encodeURIComponent(runId)}/artifacts`
  const report = useQuery({
    queryKey: ['run-request-report', projectId, runId, artifact?.id, artifact?.sha256],
    queryFn: () => request<{ requests: RequestRecord[] }>(`${base}/${encodeURIComponent(artifact!.id)}`),
    enabled: !!artifact,
    refetchInterval: active ? 2000 : false,
  })
  const records = Array.isArray(report.data?.requests) ? report.data.requests : []
  const visible = records.filter(record => requestMatches(record, search))
  const currentPage = Math.min(page, Math.max(0, Math.ceil(visible.length / pageSize) - 1))
  const offset = currentPage * pageSize

  return <section className="run-requests" aria-label="Request trace">
    <div className="run-section-heading"><div><b>Requests</b><p>Recorded transport requests, including controls and failed attempts.</p></div><button className="subtle" onClick={onRefresh} disabled={refreshing}>{refreshing ? 'Collecting…' : 'Refresh requests'}</button></div>
    <p className="muted">Query values, supplied header values, and bodies are redacted. Generated framing headers are shown. Paths remain visible.</p>
    {truncated && <p className="error" role="alert">Artifact collection reached its size limit. Some request reports may be missing.</p>}
    {reports.length > 1 && <label>Request report<select value={artifact?.id || ''} onChange={event => { setReportId(event.target.value); setPage(0) }}>{reports.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}</select></label>}
    {!artifact ? <div className="runtime-empty"><b>No request report collected</b><p>{active ? 'Reports appear as targets finish. Refresh requests to collect the latest output.' : 'Refresh requests to collect any available report. Older runs may have no saved request report.'}</p></div> : <>
      <div className="runtime-toolbar"><input aria-label="Search requests" placeholder="Find a URL, method, status, or request ID…" value={search} onChange={event => { setSearch(event.target.value); setPage(0) }} /><a className="button-link subtle" href={`/api/v1${base}/${encodeURIComponent(artifact.id)}`}>Download request report</a></div>
      {report.isError ? <p className="error" role="alert">Could not load requests: {report.error.message}</p> : report.isPending ? <p className="muted">Loading requests…</p> : <>
        <p className="muted" role="status">{visible.length} of {records.length} requests{visible.length ? ` · showing ${offset + 1}–${Math.min(offset + pageSize, visible.length)}` : ''}</p>
        {!visible.length && <div className="runtime-empty"><b>{search ? 'No matching requests' : 'No requests recorded'}</b><p>{search ? 'Try another search.' : 'The run may have stopped before sending a request.'}</p></div>}
        <div className="run-request-list">{visible.slice(offset, offset + pageSize).map(record => <details className="run-request" key={record.id}>
          <summary><span className="run-request-method">{record.method}</span><code>{record.url}</code><span>{record.status ?? 'No response'}</span><small>{record.elapsed_ms === undefined ? '—' : `${record.elapsed_ms} ms`}</small></summary>
          <div className="run-request-details"><dl><div><dt>Request ID</dt><dd>{record.id}</dd></div><div><dt>Purpose</dt><dd>{record.purpose}</dd></div><div><dt>Probe ID</dt><dd>{record.probe_id}</dd></div><div><dt>Delivery</dt><dd>{record.request_trace ? states[record.request_trace.state] : 'Not recorded by this version'}</dd></div>{record.request_trace && <div><dt>Started</dt><dd><time dateTime={record.request_trace.started_at}>{record.request_trace.started_at}</time></dd></div>}{record.response_bytes !== undefined && <div><dt>Response bytes</dt><dd>{record.response_bytes}</dd></div>}</dl>
            {record.error && <p className="error">{record.error}</p>}
            <pre aria-label={`Request ${record.id}`}>{requestText(record)}</pre>
            {record.request_trace?.body_bytes ? <p className="muted">Body SHA-256: <code>{record.request_body_sha256}</code></p> : null}
          </div>
        </details>)}</div>
        {visible.length > pageSize && <div className="run-output-footer"><button className="subtle" disabled={currentPage === 0} onClick={() => setPage(currentPage - 1)}>Previous requests</button><span>Page {currentPage + 1} of {Math.ceil(visible.length / pageSize)}</span><button className="subtle" disabled={offset + pageSize >= visible.length} onClick={() => setPage(currentPage + 1)}>Next requests</button></div>}
      </>}
    </>}
  </section>
}
