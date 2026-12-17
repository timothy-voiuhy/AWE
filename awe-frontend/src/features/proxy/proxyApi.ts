import { request, type TrafficEntry } from '../../api/client'

export interface ProxySettings {
  paused: boolean; capture_enabled: boolean; capture_patterns: string[]
  intercept_in_scope_only?: boolean; intercept_project_id?: string;
  intercept_enabled: boolean; intercept_patterns: string[]; log_level: string
}
export interface ProxyStatus {
  online: boolean; error?: string; settings: ProxySettings | null; stats: Record<string, number>
  listener?: { host: string; port: number; http3?: boolean; protocols?: string[] }; started_at?: number; maintenance?: boolean
}
export interface ProxyLog { id: number; timestamp: string; level: string; source: string; message: string }
export interface ProxyLogs { session_id: string; cursor: number; entries: ProxyLog[]; reset: boolean; truncated: boolean }
export interface PendingRequest { id: string; host: string; method: string; url: string; headers: string[][]; body_b64: string }
export interface ProxyCapture extends TrafficEntry { project_id: string | null }
export interface ProxyActivityPage { items: ProxyCapture[]; next_cursor: string | null }
export const proxyApi = {
  status: () => request<ProxyStatus>('/proxy/status'),
  update: (settings: Partial<ProxySettings>) => request<ProxyStatus>('/proxy/settings', { method: 'PATCH', body: JSON.stringify(settings) }),
  logs: (after = 0, session = '') => request<ProxyLogs>(`/proxy/logs?after=${after}&session_id=${encodeURIComponent(session)}`),
  activity: (project = '') => request<ProxyCapture[]>(`/proxy/activity?project_id=${encodeURIComponent(project)}`),
  activityPage: (project: string, search: string, before: string) => request<ProxyActivityPage>(`/proxy/activity/page?${new URLSearchParams({ project_id: project, search, before })}`),
  capture: (id: string) => request<ProxyCapture>(`/proxy/activity/${encodeURIComponent(id)}`),
  pending: () => request<PendingRequest[]>('/proxy/pending'),
  resolve: (id: string, decision: 'forward' | 'drop') => request(`/proxy/pending/${encodeURIComponent(id)}`, { method: 'POST', body: JSON.stringify({ decision, unchanged: true }) }),
}
