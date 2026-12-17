import { request, type GraphEntity, type GraphInvestigation, type GraphRelationship, type ServiceMembership } from '../../api/client'
import type { SelectionTarget } from '../selection/model'

export interface ServiceNetwork extends GraphInvestigation { kind: 'service'; description: string; tags: string[]; membership: ServiceMembership }
export interface ServiceNetworkInput { name: string; description: string; tags: string[]; membership: ServiceMembership }
export interface ServiceNetworkDocument { format: 'awe-service-network'; version: 1; network: ServiceNetworkInput; entities: GraphEntity[]; relationships: GraphRelationship[]; preferences: Record<string, unknown>; root_id: string }
export const serviceNetworksKey = (project: string) => ['projects', project, 'service-networks']
export const emptyMembership = (): ServiceMembership => ({ hosts: [], included_entity_ids: [], excluded_entity_ids: [], excluded_hosts: [], include_related: true, include_analysis: true, follow_discovery: true, entry_points: [], auto_discover: false, entry_path_prefix: true, include_references: true, discovery_depth: 8 })
export const networkInput = (row: ServiceNetwork): ServiceNetworkInput => ({ name: row.name, description: row.description, tags: row.tags, membership: row.membership })
const base = (project: string) => `/projects/${project}/service-networks`
export const serviceNetworksApi = {
  list: (project: string) => request<ServiceNetwork[]>(base(project)),
  get: (project: string, id: string) => request<ServiceNetwork>(`${base(project)}/${encodeURIComponent(id)}`),
  create: (project: string, input: ServiceNetworkInput) => request<ServiceNetwork>(base(project), { method: 'POST', body: JSON.stringify(input) }),
  save: (project: string, id: string, input: ServiceNetworkInput, revision: number) => request<ServiceNetwork>(`${base(project)}/${encodeURIComponent(id)}`, { method: 'PUT', body: JSON.stringify({ ...input, expected_revision: revision }) }),
  delete: (project: string, row: ServiceNetwork) => request<void>(`${base(project)}/${row.id}?expected_revision=${row.revision}`, { method: 'DELETE' }),
  duplicate: (project: string, id: string) => request<ServiceNetwork>(`${base(project)}/${id}/duplicate`, { method: 'POST' }),
  export: (project: string, id: string) => request<ServiceNetworkDocument>(`${base(project)}/${id}/export`),
  import: (project: string, document: unknown) => request<ServiceNetwork>(`${base(project)}/import`, { method: 'POST', body: JSON.stringify(document) }),
  members: (project: string, id: string, input: { entity_ids: string[]; action: 'add' | 'exclude' | 'restore'; source_investigation_id?: string; expected_revision?: number }) => request<ServiceNetwork>(`${base(project)}/${id}/members`, { method: 'POST', body: JSON.stringify(input) }),
  selection: (project: string, id: string, targets: SelectionTarget[]) => request<ServiceNetwork>(`${base(project)}/${id}/selection`, { method: 'POST', body: JSON.stringify({ targets }) }),
  entryPoints: (project: string, id: string, targets: SelectionTarget[], options: { entry_path_prefix: boolean; include_references: boolean }) => request<ServiceNetwork>(`${base(project)}/${id}/entry-points`, { method: 'POST', body: JSON.stringify({ targets, ...options }) }),
}
export function downloadServiceNetwork(document: ServiceNetworkDocument, id: string) {
  const blob = new Blob([JSON.stringify(document)], { type: 'application/json' })
  const url = URL.createObjectURL(blob), anchor = window.document.createElement('a')
  anchor.href = url; anchor.download = `service-network-${id}.json`; anchor.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}
