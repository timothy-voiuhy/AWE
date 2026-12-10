import { request } from '../../api/client'

export interface SSEConnection {
  id: string; project_id: string | null; url: string; host: string; path: string; method: string
  source: string; status: string; opened_at: string; closed_at?: string | null; event_count: number
  last_event_id: string; error?: string; intercept_enabled?: boolean; reconnect_count?: number; dropped_events?: number
  request_headers?: string[][]; request_body_b64?: string; request_body_truncated?: boolean; response_status?: number; response_headers?: string[][]; http_version?: string
}
export interface SSEEvent {
  id: string; sequence: number; kind: string; event: string; data: string; last_event_id: string; retry: number | null
  timestamp: string; comments: string[]; raw_b64: string; delivered_b64?: string; byte_length: number; decision: string; truncated: boolean
}
export interface SSEPending { id: string; event: string; data: string; last_event_id: string; timestamp: string; retry: number | null }
export interface SSELive { active: boolean; intercept_enabled: boolean; pending: SSEPending | null }
export interface SSESessionInput {
  url: string; method: string; headers: string[][]; body: string; last_event_id: string; auto_reconnect: boolean
  retry_ms: number; max_reconnects: number; verify_tls: boolean; intercept_events: boolean
}
const base = (project: string) => `/projects/${encodeURIComponent(project)}/sse`
const connection = (project: string, id: string) => `${base(project)}/connections/${encodeURIComponent(id)}`
export const sseApi = {
  list: (project: string) => request<SSEConnection[]>(`${base(project)}/connections`),
  get: (project: string, id: string) => request<SSEConnection>(connection(project, id)),
  events: (project: string, id: string, before: number) => request<{ items: SSEEvent[]; next_before: number | null; cursor: number }>(`${connection(project,id)}/events?tail=true&limit=100${before ? `&before=${before}` : ''}`),
  live: (project: string, id: string) => request<SSELive>(`${connection(project,id)}/live`),
  start: (project: string, body: SSESessionInput) => request<SSEConnection>(`${base(project)}/sessions`, { method: 'POST', body: JSON.stringify(body) }),
  intercept: (project: string, id: string, enabled: boolean) => request(`${connection(project,id)}/intercept`, { method:'PUT', body: JSON.stringify({ enabled }) }),
  decide: (project: string, id: string, body: { decision_id: string; decision: 'forward' | 'drop'; data?: string; event?: string; event_id?: string; retry?: number }) => request(`${connection(project,id)}/decisions`, { method:'POST', body: JSON.stringify(body) }),
  stop: (project: string, id: string) => request(`${connection(project,id)}/stop`, { method:'POST' }),
  exportUrl: (project: string, id: string) => `/api/v1${connection(project,id)}/export`,
}
export function decodeSSE(value: string) { return new TextDecoder().decode(Uint8Array.from(atob(value), char => char.charCodeAt(0))) }
