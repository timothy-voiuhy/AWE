import { request } from '../../api/client'

export interface Provider { id: string; name: string; description: string; enabled: boolean; revision: number; created_at: string }
export interface CorrelationInput { provider_id: string; external_reference: string; label: string; endpoint: string; capture_id: string; service_network_id: string; notes: string }
export interface Correlation extends CorrelationInput { id: string; revision: number; created_at: string; interaction_count?: number }
export interface Interaction {
  id: string; provider_id: string; provider_name: string; external_id: string; external_reference: string; protocol: string
  summary: string; occurred_at: string; received_at: string; remote_address: string; correlation_id: string
  status: 'new' | 'reviewed' | 'dismissed'; revision: number; notes: string; request: string; response: string
  details: Record<string, unknown>; correlation: Correlation | null
}
export interface InboxStatus {
  total: number; unmatched: number; expired: number; bytes: number; max_events: number; max_bytes: number; activity_revision: string
  protocol_counts: Record<string, number>; settings: { retention_days: number; revision: number }
}
export interface Filters { provider_id: string; protocol: string; review_status: string; search: string; correlation_id: string; unmatched: boolean; page: number }
export const initialFilters: Filters = { provider_id: '', protocol: '', review_status: '', search: '', correlation_id: '', unmatched: false, page: 1 }
const root = (project: string) => `/projects/${encodeURIComponent(project)}/collaborator`
const query = (filters: Filters) => new URLSearchParams({ ...filters, unmatched: String(filters.unmatched), page: String(filters.page), page_size: '50' }).toString()
const json = (method: string, body: unknown) => ({ method, body: JSON.stringify(body) })
export const collaboratorApi = {
  status: (project: string) => request<InboxStatus>(`${root(project)}/status`),
  providers: (project: string) => request<Provider[]>(`${root(project)}/providers`),
  createProvider: (project: string, name: string, description: string) => request<Provider>(`${root(project)}/providers`, json('POST', { name, description })),
  saveProvider: (project: string, row: Provider, values: Pick<Provider, 'name' | 'description' | 'enabled'>) => request<Provider>(`${root(project)}/providers/${row.id}`, json('PUT', { ...values, expected_revision: row.revision })),
  correlations: (project: string) => request<Correlation[]>(`${root(project)}/correlations`),
  createCorrelation: (project: string, values: CorrelationInput) => request<Correlation>(`${root(project)}/correlations`, json('POST', values)),
  saveCorrelation: (project: string, row: Correlation, values: CorrelationInput) => request<Correlation>(`${root(project)}/correlations/${row.id}`, json('PUT', { ...values, expected_revision: row.revision })),
  interactions: (project: string, filters: Filters) => request<{ items: Interaction[]; total: number; page: number; page_size: number }>(`${root(project)}/interactions?${query(filters)}`),
  interaction: (project: string, id: string) => request<Interaction>(`${root(project)}/interactions/${encodeURIComponent(id)}`),
  review: (project: string, row: Interaction, status: Interaction['status'], notes: string, correlation_id: string) => request<Interaction>(`${root(project)}/interactions/${row.id}`, json('PATCH', { expected_revision: row.revision, status, notes, ...(correlation_id !== row.correlation_id ? { correlation_id } : {}) })),
  evidence: (project: string, id: string) => request<{ id: string }>(`${root(project)}/interactions/${id}/evidence`, { method: 'POST' }),
  remove: (project: string, row: Interaction) => request<void>(`${root(project)}/interactions/${row.id}?expected_revision=${row.revision}`, { method: 'DELETE' }),
  ingest: (project: string, provider: string, document: unknown) => request<{ inserted: number; duplicates: number }>(`${root(project)}/providers/${encodeURIComponent(provider)}/interactions`, json('POST', document)),
  export: (project: string, filters: Filters) => request<unknown>(`${root(project)}/export?${query(filters)}`),
  configure: (project: string, status: InboxStatus, days: number) => request<InboxStatus>(`${root(project)}/settings`, json('PUT', { retention_days: days, expected_revision: status.settings.revision })),
  prune: (project: string, status: InboxStatus) => request<{ deleted: number }>(`${root(project)}/expired?expected_revision=${status.settings.revision}`, { method: 'DELETE' }),
}

export const emptyCorrelation = (): CorrelationInput => ({ provider_id: 'manual', external_reference: '', label: '', endpoint: '', capture_id: '', service_network_id: '', notes: '' })
export interface CollaboratorSource { endpoint: string; capture_id?: string; service_network_id?: string }
