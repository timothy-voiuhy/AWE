import { request } from '../../api/client'

export interface AnalysisSettings {
  enabled: boolean
  delay_ms: number
  max_body_bytes: number
  disabled_rules: string[]
}
export interface AnalysisRule { id: string; name: string; category: string; description: string }
export interface AnalysisStatus {
  settings: AnalysisSettings; generation: string; phase: string; worker_running: boolean
  processed: number; skipped: number; partial: number; failed: number; limited: number
  last_processed_at: string | null; last_error: string; last_warnings: string[]
  observation_count: number; max_findings: number; rules: AnalysisRule[]; engine_version: string
  observation_revision: string
  service_discovery?: { endpoints: number; relationships: number; technology_outputs: number }
}
export interface TechnologyProviders { contract: string; version: number; passive_provider: { id: string; signature_pack: string; technologies: number; supported_fields: string[]; unavailable_fields: string[] }; transforms: Array<{ id: string; tool_key: string; name: string; mode: string; output_types: string[] }> }
export interface TechnologyOutput { id: string; name: string; version: string; url: string; confidence: number; categories: string[]; source: string; source_id: string }
export interface AnalysisEvidence {
  capture_id: string; section: string; offset: number; length: number; line: number; column: number
  snippet: string; snippet_start: number
}
export interface Observation {
  id: string; rule_id: string; kind: string; title: string; description: string; confidence: string
  severity: string; method: string; url: string; details: Record<string, unknown>; evidence?: AnalysisEvidence[]
  status: 'new' | 'reviewed' | 'dismissed'; notes: string; count: number; first_seen: string; last_seen: string
}
export interface AnalysisPage { items: Observation[]; total: number; category_counts: Record<string, number>; page: number; page_size: number }
export interface AnalysisFilters { search: string; category: string; status: string; confidence: string; kind: string; page: number }
const root = (project: string) => `/projects/${encodeURIComponent(project)}/static-analysis`
const item = (project: string, id: string) => `${root(project)}/findings/${encodeURIComponent(id)}`
export const staticAnalysisApi = {
  status: (project: string) => request<AnalysisStatus>(`${root(project)}/status`),
  technologyProviders: (project: string) => request<TechnologyProviders>(`${root(project)}/technology-providers`),
  technologyOutputs: (project: string, page: number) => request<{ items: TechnologyOutput[]; total: number; page: number; page_size: number }>(`${root(project)}/technology-outputs?page=${page}&page_size=50`),
  configure: (project: string, settings: AnalysisSettings) => request<AnalysisStatus>(`${root(project)}/settings`, { method: 'PUT', body: JSON.stringify(settings) }),
  reanalyze: (project: string) => request<AnalysisStatus>(`${root(project)}/reanalyze`, { method: 'POST' }),
  clear: (project: string) => request<AnalysisStatus>(`${root(project)}/findings`, { method: 'DELETE' }),
  findings: (project: string, filters: AnalysisFilters) => request<AnalysisPage>(`${root(project)}/findings?${new URLSearchParams({ ...filters, page: String(filters.page), page_size: '50' })}`),
  finding: (project: string, id: string) => request<Observation>(item(project, id)),
  review: (project: string, id: string, status: Observation['status'], notes: string) => request<Observation>(item(project, id), { method: 'PATCH', body: JSON.stringify({ status, notes }) }),
  evidence: (project: string, id: string) => request<{ id: string }>(`${item(project, id)}/evidence`, { method: 'POST' }),
  export: (project: string, category: string, kind: string) => request<{ items: Observation[] }>(`${root(project)}/export?${new URLSearchParams({ category, kind })}`),
}
