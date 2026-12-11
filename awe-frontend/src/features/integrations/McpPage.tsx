import { useRef, useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, request } from '../../api/client'
import './mcp.css'

type Module = { id: string; title: string; workflow: string; operations: { name: string }[]; channels: { name: string }[] }
type Configuration = { enabled: boolean; allowed_hosts: string[]; allowed_origins: string[]; call_timeout_seconds: number }
type Overview = { available: boolean; enabled: boolean; endpoint: string; configuration: Configuration; catalog: { catalog_version: string; modules: Module[] } }
type Token = { id: string; name: string; expires: number; revoked: number | null; last_used: number | null; revision: string; policy: { modules: string[]; projects: string[]; permissions: string[]; allow_global: boolean } }
type Issued = { id: string; token: string }
type Event = { grant_id: string; id: number; time: number; operation: string; project_id: string | null; status: number; duration_ms: number }
const message = (error: unknown) => error instanceof Error ? error.message : 'Request failed'
const time = (value: number) => new Date(value * 1000).toLocaleString()
const lines = (value: string) => value.split('\n').map(line => line.trim()).filter(Boolean)
const permissionOptions = [
  { id: 'read', description: 'View project data' },
  { id: 'write', description: 'Edit notes and documents' },
  { id: 'execute', description: 'Run tests and operations' },
  { id: 'admin', description: 'Delete and restore data' },
]

function ModulePicker({ catalog, selected, onChange }: { catalog: Module[]; selected: string[]; onChange: (value: string[]) => void }) {
  const [query, setQuery] = useState('')
  const all = selected.includes('*')
  const filtered = catalog.filter(module => `${module.title} ${module.id}`.toLowerCase().includes(query.trim().toLowerCase()))
  const count = all ? catalog.length : catalog.filter(module => selected.includes(module.id)).length
  return <fieldset className="mcp-module-picker">
    <legend>Modules</legend>
    <div className="mcp-picker-heading">
      <label className="mcp-select-all"><input type="checkbox" checked={all} onChange={event => onChange(event.target.checked ? ['*'] : [])} /> All current and future modules</label>
      <span className="mcp-selection-count" aria-live="polite">{count} / {catalog.length} selected</span>
    </div>
    <input type="search" aria-label="Search modules" placeholder="Find a module…" value={query} onChange={event => setQuery(event.target.value)} />
    <div className="mcp-module-options" role="group" aria-label="Available modules">
      {filtered.map(module => <label className="mcp-choice" key={module.id}>
        <input type="checkbox" checked={all || selected.includes(module.id)} disabled={all} onChange={() => onChange(selected.includes(module.id) ? selected.filter(id => id !== module.id) : [...selected, module.id])} />
        <span>{module.title}</span>
      </label>)}
      {!filtered.length && <p className="muted mcp-picker-empty" role="status">No modules match “{query}”.</p>}
    </div>
  </fieldset>
}

function ServerControls({ overview }: { overview: Overview }) {
  const cache = useQueryClient()
  const [hosts, setHosts] = useState(overview.configuration.allowed_hosts.join('\n'))
  const [origins, setOrigins] = useState(overview.configuration.allowed_origins.join('\n'))
  const [timeout, setTimeout] = useState(overview.configuration.call_timeout_seconds)
  const save = useMutation({ mutationFn: (configuration: Configuration) => request<Configuration>('/integrations/mcp/configuration', { method: 'PUT', body: JSON.stringify(configuration) }), onSuccess: () => cache.invalidateQueries({ queryKey: ['mcp', 'overview'] }) })
  return <section className="panel"><header><div><b>Server</b><p className="muted">{overview.enabled ? 'On · accepting authenticated agent requests' : 'Off · agent requests are blocked'}</p></div><button type="button" className={overview.enabled ? 'danger' : ''} disabled={save.isPending || !overview.available} onClick={() => save.mutate({ ...overview.configuration, enabled: !overview.enabled })}>{overview.enabled ? 'Turn off MCP' : 'Turn on MCP'}</button></header>
    {!overview.available && <p className="error">MCP is disabled in the server environment. Enable AWE_MCP_ENABLED before starting it here.</p>}
    <p className="muted">Turning off blocks new agent requests and detaches interactive channels. Submitted runs keep their own lifecycle and cancellation controls.</p>
    <details><summary>Server configuration</summary><form className="mcp-form" onSubmit={event => { event.preventDefault(); save.mutate({ enabled: overview.enabled, allowed_hosts: lines(hosts), allowed_origins: lines(origins), call_timeout_seconds: timeout }) }}>
      <label>Allowed hosts · one per line<textarea value={hosts} onChange={event => setHosts(event.target.value)} required rows={4} /></label>
      <label>Allowed browser origins · one per line<textarea value={origins} onChange={event => setOrigins(event.target.value)} rows={4} /></label>
      <label>Call timeout in seconds<input type="number" min={1} max={3600} required value={timeout} onChange={event => setTimeout(Number(event.target.value))} /></label>
      <p className="muted">Use explicit host names and origins. A trailing :* allows any port for that host. Remote connections should use HTTPS through your reverse proxy.</p><button disabled={save.isPending}>Save configuration</button>
    </form></details>{save.isError && <p className="error" role="alert">{message(save.error)}</p>}
  </section>
}

export function McpPage() {
  const cache = useQueryClient()
  const overview = useQuery({ queryKey: ['mcp', 'overview'], queryFn: () => request<Overview>('/integrations/mcp') })
  const tokens = useQuery({ queryKey: ['mcp', 'tokens'], queryFn: () => request<Token[]>('/integrations/mcp/tokens') })
  const projects = useQuery({ queryKey: ['projects'], queryFn: api.listProjects })
  const [name, setName] = useState(''), [modules, setModules] = useState(['notebook', 'models', 'testing-flow'])
  const [selectedProjects, setSelectedProjects] = useState<string[]>([]), [permissions, setPermissions] = useState(['read'])
  const [global, setGlobal] = useState(false), [days, setDays] = useState(30), [issued, setIssued] = useState<Issued | null>(null)
  const [visible, setVisible] = useState(false), [notice, setNotice] = useState(''), [after, setAfter] = useState(0)
  const [format, setFormat] = useState('codex-http')
  const [editing, setEditing] = useState<Token | null>(null)
  const credentialPanel = useRef<HTMLElement>(null)
  const events = useQuery({ queryKey: ['mcp', 'audit', after], queryFn: () => request<Event[]>(`/integrations/mcp/audit?after=${after}&limit=100`), refetchInterval: 10000 })
  const endpoint = overview.data ? new URL(overview.data.endpoint, window.location.origin).href : ''
  const create = useMutation({ mutationFn: () => request<Issued>('/integrations/mcp/tokens', { method: 'POST', body: JSON.stringify({ name, modules, projects: selectedProjects, permissions, allow_global: global, ttl_days: days }) }), onSuccess: value => { setIssued(value); setVisible(false); setName(''); void cache.invalidateQueries({ queryKey: ['mcp', 'tokens'] }) } })
  const update = useMutation({ mutationFn: () => request<Token>(`/integrations/mcp/tokens/${editing!.id}`, { method: 'PUT', body: JSON.stringify({ name, modules, projects: selectedProjects, permissions, allow_global: global, expected_revision: editing!.revision }) }), onSuccess: () => { resetForm(); setNotice('Credential updated. The token and expiry are unchanged.'); void cache.invalidateQueries({ queryKey: ['mcp', 'tokens'] }) } })
  const revoke = useMutation({ mutationFn: (id: string) => request<void>(`/integrations/mcp/tokens/${id}`, { method: 'DELETE' }), onSuccess: (_, id) => { if (issued?.id === id) setIssued(null); if (editing?.id === id) resetForm(); void cache.invalidateQueries({ queryKey: ['mcp', 'tokens'] }) } })
  function resetForm() { setEditing(null); setName(''); setModules(['notebook', 'models', 'testing-flow']); setSelectedProjects([]); setPermissions(['read']); setGlobal(false); create.reset(); update.reset() }
  function edit(token: Token) {
    setEditing(token); setName(token.name); setModules([...token.policy.modules]); setSelectedProjects([...token.policy.projects]); setPermissions([...token.policy.permissions]); setGlobal(token.policy.allow_global)
    create.reset(); update.reset(); setNotice('')
    requestAnimationFrame(() => { credentialPanel.current?.scrollIntoView({ block: 'start' }); credentialPanel.current?.querySelector('input')?.focus({ preventScroll: true }) })
  }
  async function reloadCredential() {
    const latest = await tokens.refetch()
    const token = latest.data?.find(value => value.id === editing?.id)
    if (token) edit(token)
  }
  function toggle(value: string, values: string[], set: (next: string[]) => void) { set(values.includes(value) ? values.filter(item => item !== value) : [...values.filter(item => item !== '*'), value]) }
  async function copy(value: string) { try { await navigator.clipboard.writeText(value); setNotice('Copied') } catch { setNotice('Clipboard unavailable. Select and copy the text.') } }
  function submit(event: FormEvent) { event.preventDefault(); if (editing) update.mutate(); else if (!issued) create.mutate() }
  const configs: Record<string, string> = {
    'codex-http': `[mcp_servers.awe]\nurl = ${JSON.stringify(endpoint)}\nbearer_token_env_var = "AWE_MCP_TOKEN"\n`,
    'codex-stdio': `[mcp_servers.awe]\ncommand = "awe-mcp"\nargs = ["--url", ${JSON.stringify(endpoint)}, "stdio"]\nenv_vars = ["AWE_MCP_TOKEN"]\n`,
    'claude-http': JSON.stringify({ mcpServers: { awe: { type: 'http', url: endpoint, headers: { Authorization: 'Bearer ${AWE_MCP_TOKEN}' } } } }, null, 2),
    'claude-stdio': JSON.stringify({ mcpServers: { awe: { command: 'awe-mcp', args: ['--url', endpoint, 'stdio'], env: { AWE_MCP_TOKEN: '<your-agent-token>' } } } }, null, 2),
  }
  const config = configs[format]
  return <main className="page feature-page mcp-page">
    <header className="mcp-header"><div><p className="eyebrow">Integrations</p><h1>MCP & agents</h1><p className="muted">Connect agents to AWE modules with scoped credentials, resources, and portable skills.</p></div></header>
    {overview.isError && <p className="error" role="alert">{message(overview.error)}</p>}
    {overview.isPending && <p>Loading integration…</p>}
    {overview.data && <>
      <ServerControls overview={overview.data} />
      <section className="panel"><header><b>Connection</b><span>Catalog {overview.data.catalog.catalog_version}</span></header><label>Streamable HTTP endpoint<input readOnly value={endpoint} aria-label="MCP endpoint" /></label><label>Client configuration<select value={format} onChange={event => setFormat(event.target.value)}><option value="codex-http">Codex · HTTP</option><option value="codex-stdio">Codex · stdio bridge</option><option value="claude-http">Claude Code · HTTP</option><option value="claude-stdio">Claude · stdio bridge</option></select></label><div className="mcp-actions"><button onClick={() => void copy(endpoint)}>Copy endpoint</button><button onClick={() => void copy(config)}>Copy client configuration</button><a href="/api/v1/integrations/mcp/skills.zip" download="awe-agent-skills.zip">Download all agent skills</a></div><details><summary>Client setup</summary><p className="muted">Provide AWE_MCP_TOKEN in your client’s environment or replace the placeholder in its private configuration. For stdio, install the backend package and use the absolute path to <code>awe-mcp</code> when it is outside your client’s PATH. The bridge connects to this running AWE instance.</p><pre>{config}</pre></details><p className="muted">Large outputs remain available for one hour.</p></section>
      <section ref={credentialPanel} className="panel mcp-credential-panel"><header><b>{editing ? 'Edit agent credential' : 'Create agent credential'}</b>{editing && <button type="button" disabled={update.isPending} onClick={resetForm}>Cancel editing</button>}</header>{editing && <p className="muted">The token and expiry stay the same. Changes apply to subsequent requests; open agent channels will disconnect.</p>}<form className="mcp-form mcp-grant" onSubmit={submit}>
        <fieldset className="mcp-grant-fields" disabled={create.isPending || update.isPending}>
        <div className="mcp-grant-basics">
          <label>Name<input value={name} maxLength={120} required onChange={event => setName(event.target.value)} placeholder="Codex · research project" /></label>
          {editing ? <label>Expires<input readOnly value={time(editing.expires)} /></label> : <label>Expires in days<input type="number" value={days} min={1} max={365} required onChange={event => setDays(Number(event.target.value))} /></label>}
        </div>
        <div className="mcp-grant-layout">
          <ModulePicker catalog={overview.data.catalog.modules} selected={modules} onChange={setModules} />
          <div className="mcp-grant-scope">
            <fieldset className="mcp-project-picker"><legend>Projects</legend>
              <label className="mcp-select-all"><input type="checkbox" checked={selectedProjects.includes('*')} onChange={event => setSelectedProjects(event.target.checked ? ['*'] : [])} /> All current and future projects</label>
              <div className="mcp-project-options" role="group" aria-label="Available projects">
                {projects.data?.map(project => <label className="mcp-choice" key={project.id}><input type="checkbox" checked={selectedProjects.includes('*') || selectedProjects.includes(project.id)} disabled={selectedProjects.includes('*')} onChange={() => toggle(project.id, selectedProjects, setSelectedProjects)} /><span>{project.name}</span></label>)}
                {projects.isPending && <p className="muted mcp-picker-empty">Loading projects…</p>}
                {projects.data?.length === 0 && <p className="muted mcp-picker-empty">No projects yet.</p>}
              </div>
              {projects.isError && <p className="error" role="alert">{message(projects.error)}</p>}
              <div className="mcp-global-access"><label><input type="checkbox" checked={global} onChange={event => setGlobal(event.target.checked)} /> Allow shared and global operations</label><small className="muted">Required for shared proxy, global vault, Docker management, database, and project administration.</small></div>
            </fieldset>
            <fieldset className="mcp-permissions"><legend>Permissions</legend>
              <div className="mcp-permission-options">{permissionOptions.map(permission => <label className="mcp-choice mcp-permission" key={permission.id}>
                <input type="checkbox" aria-label={permission.id} checked={permissions.includes(permission.id)} onChange={() => toggle(permission.id, permissions, setPermissions)} />
                <span><b>{permission.id}</b><small>{permission.description}</small></span>
              </label>)}</div>
              <small className="muted">Existing operation approvals still apply.</small>
            </fieldset>
          </div>
        </div>
        </fieldset>
        <footer className="mcp-grant-footer">
          {(editing ? update.isError : create.isError) && <p className="error" role="alert">{message(editing ? update.error : create.error)}</p>}
          {editing && update.isError && <button type="button" disabled={tokens.isFetching} onClick={() => void reloadCredential()}>Reload credential</button>}
          <button disabled={create.isPending || update.isPending || (!editing && !!issued) || !modules.length || !permissions.length}>{editing ? update.isPending ? 'Saving…' : 'Save credential' : create.isPending ? 'Creating…' : 'Create credential'}</button>
        </footer>
      </form></section>
      {issued && <section className="panel mcp-secret" role="region" aria-label="New agent credential"><header><b>Save this credential</b><button onClick={() => { setIssued(null); setVisible(false) }}>Done · hide credential</button></header><p>This secret is shown once. Store it in your agent’s secret configuration.</p><input aria-label="New agent token" readOnly type={visible ? 'text' : 'password'} value={issued.token} autoComplete="off" spellCheck={false} /><div className="mcp-actions"><button onClick={() => setVisible(value => !value)}>{visible ? 'Hide' : 'Show'} credential</button><button onClick={() => void copy(issued.token)}>Copy credential</button></div></section>}
      <section className="panel"><header><b>Agent credentials</b></header>{tokens.isError && <p className="error">{message(tokens.error)}</p>}{tokens.data?.length === 0 && <p className="muted">No credentials issued.</p>}<div className="mcp-token-list">{tokens.data?.map(token => <article key={token.id}><div><b>{token.name}</b><p>{token.policy.modules.join(', ')} · {token.policy.permissions.join(', ')}</p><small>{token.revoked ? 'Revoked' : token.expires < Date.now() / 1000 ? 'Expired' : `Expires ${time(token.expires)}`}{token.last_used ? ` · Last used ${time(token.last_used)}` : ''}</small></div><div className="mcp-token-actions"><button aria-label={`Edit credential ${token.name}`} disabled={!!token.revoked || token.expires < Date.now() / 1000 || update.isPending} onClick={() => edit(token)}>Edit</button><button className="danger" disabled={!!token.revoked || revoke.isPending || update.isPending} onClick={() => revoke.mutate(token.id)}>Revoke</button></div></article>)}</div>{revoke.isError && <p className="error">{message(revoke.error)}</p>}</section>
      <section className="panel"><header><b>Module directory</b><span>{overview.data.catalog.modules.length} modules</span></header><div className="mcp-modules">{overview.data.catalog.modules.map(module => <article key={module.id}><h3>{module.title}</h3><p>{module.workflow}</p><small>{module.operations.length} operations · {module.channels.length} interactive endpoints</small><a href={`/api/v1/integrations/mcp/skills/${module.id}/SKILL.md`} download={`awe-${module.id}-SKILL.md`}>Read SKILL.md</a></article>)}</div></section>
      <section className="panel"><header><b>Agent activity</b><div className="mcp-actions"><button disabled={!after} onClick={() => setAfter(0)}>First page</button><button disabled={!events.data?.length} onClick={() => setAfter(events.data!.at(-1)!.id)}>Next page</button></div></header>{events.isError && <p className="error">{message(events.error)}</p>}<div className="table-scroll"><table><thead><tr><th>Time</th><th>Agent</th><th>Operation</th><th>Project</th><th>Status</th><th>Duration</th></tr></thead><tbody>{events.data?.map(event => <tr key={event.id}><td>{time(event.time)}</td><td>{tokens.data?.find(token => token.id === event.grant_id)?.name || event.grant_id}</td><td><code>{event.operation}</code></td><td>{event.project_id || '—'}</td><td>{event.status}</td><td>{event.duration_ms} ms</td></tr>)}</tbody></table></div><small className="muted">Records contain operation metadata. Request payloads, credentials and document contents are excluded.</small></section>
    </>}
    <p className="muted" role="status">{notice}</p>
  </main>
}
