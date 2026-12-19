import type { RunArtifact } from '../../api/runtime'

export interface RequestRecord {
  id: string
  target_id?: string
  probe_id: string
  purpose: string
  method: string
  http_version: string
  url: string
  status?: number
  error?: string
  elapsed_ms?: number
  response_bytes?: number
  request_header_names: string[]
  request_body_sha256: string
  request_trace?: {
    request_line: string
    headers: [string, string][]
    body_bytes: number
    state: 'sent' | 'not_sent' | 'send_failed_or_partial'
    started_at: string
    redacted: boolean
  }
}

// Aggregate reports already contain their per-target requests. A composite run
// can contain multiple independent reports under separate output directories.
export function requestReports(artifacts: RunArtifact[]) {
  const reports = artifacts.filter(item => item.name.split('/').pop() === '403-bypass-report.json')
  return reports.filter(item => !reports.some(other => other.id !== item.id &&
    item.name.startsWith(other.name.slice(0, -'403-bypass-report.json'.length))))
}

export function requestMatches(record: RequestRecord, search: string) {
  return [record.id, record.target_id, record.probe_id, record.purpose, record.method,
    record.url, record.status, record.error, record.request_trace?.state]
    .join(' ').toLowerCase().includes(search.trim().toLowerCase())
}

export function requestText(record: RequestRecord) {
  const trace = record.request_trace
  if (!trace) return 'This run predates request tracing. Header names: ' + record.request_header_names.join(', ')
  return [trace.request_line, ...trace.headers.map(([name, value]) => `${name}: ${value}`),
    '', ...(trace.body_bytes ? [`[${trace.body_bytes} body bytes omitted]`] : [])].join('\r\n')
}
