import { request } from '../../../api/client'
export interface DockerTerminal {
  id: string; label: string; image: string; image_id?: string; tool_key: string; container_id: string
  container_name: string; status: 'starting' | 'active' | 'exited' | 'failed' | 'stopped' | 'removed'
  created_at: number; message: string; exit_code?: number; shell_fallback?: boolean; transcript_truncated?: boolean
  project_id?: string; routing_mode?: 'direct'|'tor'
}
export const terminalsKey = ['docker', 'terminals']
const base = '/docker/terminals'
export const dockerTerminals = {
  list: () => request<DockerTerminal[]>(base),
  create: (source: ({ tool_key: string } | { image: string }) & { project_id?: string }) => request<DockerTerminal>(base, { method: 'POST', body: JSON.stringify(source) }),
  stop: (id: string) => request<DockerTerminal>(`${base}/${id}/stop`, { method: 'POST' }),
  rename: (id: string, label: string) => request<DockerTerminal>(`${base}/${id}`, { method: 'PATCH', body: JSON.stringify({ label }) }),
  close: (id: string) => request<void>(`${base}/${id}`, { method: 'DELETE' }),
  transcript: (id: string) => `/api/v1${base}/${id}/transcript`,
}
export const terminalLive = (session: DockerTerminal) => session.status === 'active' || session.status === 'starting'
