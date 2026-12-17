import { useDeferredValue, useRef, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { OptionsMenu } from '../../components/OptionsMenu'
import { Spinner } from '../../components/Spinner'
import { ServiceNetworkEditor } from './ServiceNetworkEditor'
import { downloadServiceNetwork, serviceNetworksApi, serviceNetworksKey, type ServiceNetwork } from './serviceNetworksApi'
import './service-networks.css'

export function ServiceNetworksPage() {
  const { projectId = '' } = useParams()
  return <ProjectServiceNetworks key={projectId} project={projectId} />
}
function ProjectServiceNetworks({ project }: { project: string }) {
  const navigate = useNavigate(), qc = useQueryClient(), upload = useRef<HTMLInputElement>(null)
  const [search, setSearch] = useState(''), [editor, setEditor] = useState<ServiceNetwork | 'new' | null>(null)
  const [error, setError] = useState('')
  const query = useDeferredValue(search.trim().toLowerCase())
  const networks = useQuery({ queryKey: serviceNetworksKey(project), queryFn: () => serviceNetworksApi.list(project) })
  const shown = networks.data?.filter(row => !query || [row.name, row.description, ...row.tags, ...row.membership.hosts].join('\n').toLowerCase().includes(query)) || []
  const action = useMutation({ mutationFn: async ({ kind, row }: { kind: 'duplicate' | 'export' | 'delete'; row: ServiceNetwork }) => {
    if (kind === 'export') { downloadServiceNetwork(await serviceNetworksApi.export(project, row.id), row.id); return }
    if (kind === 'duplicate') return serviceNetworksApi.duplicate(project, row.id)
    if (!window.confirm(`Delete “${row.name}”? This removes its saved graph. Project results and other service networks remain available.`)) return
    await serviceNetworksApi.delete(project, row)
  }, onSuccess: row => { if (row) navigate(`/projects/${project}/network?investigation=${row.id}`) }, onSettled: () => {
    void qc.invalidateQueries({ queryKey: serviceNetworksKey(project) }); void qc.invalidateQueries({ queryKey: ['projects', project, 'investigations'] })
  } })
  async function importFile(file: File) {
    setError('')
    try {
      if (file.size > 10 * 1024 * 1024) throw new Error('Service network files are limited to 10 MiB.')
      const row = await serviceNetworksApi.import(project, JSON.parse(await file.text()))
      void qc.invalidateQueries({ queryKey: serviceNetworksKey(project) }); void qc.invalidateQueries({ queryKey: ['projects', project, 'investigations'] })
      navigate(`/projects/${project}/network?investigation=${row.id}`)
    } catch (reason) { setError(reason instanceof Error ? reason.message : String(reason)) }
  }
  return <main className="page feature-page service-networks-page">
    <header className="service-networks-header"><div><h1>Service networks</h1><span>{networks.data?.length || 0} saved networks</span></div><div><Link className="button-link subtle" to={`/projects/${project}/network`}>Project graph</Link><button onClick={() => void networks.refetch()} disabled={networks.isFetching}>Refresh</button><button onClick={() => upload.current?.click()}>Import</button><button onClick={() => setEditor('new')}>New service network</button></div></header>
    <input aria-label="Search service networks" placeholder="Search service networks…" value={search} onChange={event => setSearch(event.target.value)} />
    {(networks.error || action.error || error) && <p className="error" role="alert">{networks.error?.message || action.error?.message || error}</p>}
    <section className="service-network-list" aria-label="Service networks">
      {networks.isPending ? <Spinner label="Loading service networks…" /> : !shown.length ? <div className="service-networks-empty"><p>{query ? 'No matching service networks.' : 'No service networks yet.'}</p>{!query && <button onClick={() => setEditor('new')}>Create a service network</button>}</div> : shown.map(row => <article className="service-network-card" key={row.id}>
        <header><Link to={`/projects/${project}/network?investigation=${row.id}`}>{row.name}</Link><OptionsMenu label={`Actions for ${row.name}`}><button disabled={action.isPending} onClick={() => setEditor(row)}>Edit membership</button><button disabled={action.isPending} onClick={() => action.mutate({ kind: 'duplicate', row })}>Duplicate</button><button disabled={action.isPending} onClick={() => action.mutate({ kind: 'export', row })}>Export</button><button className="danger" disabled={action.isPending} onClick={() => action.mutate({ kind: 'delete', row })}>Delete</button></OptionsMenu></header>
        {row.description && <p>{row.description}</p>}
        <div className="service-network-hosts">{row.membership.hosts.slice(0, 5).map(host => <code key={host}>{host}</code>)}{row.membership.hosts.length > 5 && <span>+{row.membership.hosts.length - 5} more</span>}</div>
        {!!row.membership.entry_points?.length && <div className="service-network-hosts">{row.membership.entry_points.slice(0, 3).map(url => <code key={url} title="Service entry point">{url}</code>)}<span>{row.membership.auto_discover ? 'Automatic discovery' : 'Discovery paused'}</span></div>}
        <div className="service-network-tags">{row.tags.map(tag => <span key={tag}>{tag}</span>)}</div>
        <footer><span>{row.membership.hosts.length} host rules · {row.entity_ids.length} saved records</span><time dateTime={row.updated_at}>{new Date(row.updated_at).toLocaleDateString()}</time></footer>
      </article>)}
    </section>
    {editor && <ServiceNetworkEditor project={project} network={editor === 'new' ? undefined : editor} onClose={() => setEditor(null)} onSaved={row => { const created = editor === 'new'; setEditor(null); if (created) navigate(`/projects/${project}/network?investigation=${row.id}`) }} />}
    <input ref={upload} type="file" hidden accept=".json,application/json" onChange={event => { const file = event.target.files?.[0]; event.target.value = ''; if (file) void importFile(file) }} />
  </main>
}
