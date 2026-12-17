import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { selectionTargets, type SelectionContext } from '../selection/model'
import { emptyMembership, serviceNetworksApi, serviceNetworksKey } from './serviceNetworksApi'
import './service-networks.css'

export type ServiceNetworkSource = { kind: 'selection'; context: SelectionContext } | { kind: 'graph'; investigationId: string; entityIds: string[] }
export function ServiceNetworkPicker({ project, source, onClose, entryPoint = false }: { project: string; source: ServiceNetworkSource; onClose: () => void; entryPoint?: boolean }) {
  const dialog = useRef<HTMLDialogElement>(null), qc = useQueryClient()
  const [target, setTarget] = useState(''), [name, setName] = useState(() => {
    if (!entryPoint || source.kind !== 'selection') return ''
    try { const url = new URL(source.context.items[0].urls[0]); return (url.hostname + (url.pathname === '/' ? '' : url.pathname)).slice(0, 200) } catch { return '' }
  })
  const [entryPathPrefix, setEntryPathPrefix] = useState(true), [includeReferences, setIncludeReferences] = useState(true)
  const networks = useQuery({ queryKey: serviceNetworksKey(project), queryFn: () => serviceNetworksApi.list(project) })
  const count = source.kind === 'graph' ? source.entityIds.length : source.context.items.length
  useEffect(() => { dialog.current?.showModal() }, [])
  const add = useMutation({ mutationFn: async () => {
    let id = target
    if (!id) {
      const created = await serviceNetworksApi.create(project, { name: name.trim(), description: '', tags: [], membership: emptyMembership() })
      id = created.id; setTarget(id)
      qc.setQueryData(serviceNetworksKey(project), (rows: typeof networks.data) => [created, ...(rows || [])])
      void qc.invalidateQueries({ queryKey: ['projects', project, 'investigations'] })
    }
    return source.kind === 'graph' ? serviceNetworksApi.members(project, id, { action: 'add', entity_ids: source.entityIds, source_investigation_id: source.investigationId }) : entryPoint
      ? serviceNetworksApi.entryPoints(project, id, selectionTargets(source.context, ['url', 'endpoint']), { entry_path_prefix: entryPathPrefix, include_references: includeReferences })
      : serviceNetworksApi.selection(project, id, selectionTargets(source.context))
  }, onSuccess: row => {
    void qc.invalidateQueries({ queryKey: serviceNetworksKey(project) }); void qc.invalidateQueries({ queryKey: ['projects', project, 'investigations'] })
    void qc.invalidateQueries({ queryKey: ['projects', project, 'investigation-graph', row.id] })
  } })
  return <dialog ref={dialog} className="service-network-dialog" aria-labelledby="service-network-picker-title" onCancel={event => { if (add.isPending) event.preventDefault(); else onClose() }} onClose={onClose}>
    <header><h2 id="service-network-picker-title">{entryPoint ? 'Mark service entry point' : 'Add to service network'}</h2><button type="button" aria-label="Close service network picker" disabled={add.isPending} onClick={onClose}>×</button></header>
    {add.data ? <section className="service-network-added" role="status"><p>Added {count} selected {count === 1 ? 'item' : 'items'} to {add.data.name}.</p><footer><button type="button" onClick={onClose}>Done</button><Link className="button-link" to={`/projects/${project}/network?investigation=${add.data.id}`} onClick={onClose}>Open service network</Link></footer></section> : <form onSubmit={event => { event.preventDefault(); add.mutate() }}>
      <p>{count} selected {count === 1 ? 'item' : 'items'}</p>
      <label>Service network<select aria-label="Service network" value={target} onChange={event => setTarget(event.target.value)}><option value="">Create a new network…</option>{networks.data?.map(row => <option key={row.id} value={row.id}>{row.name}</option>)}</select></label>
      {!target && <label>Network name<input required maxLength={200} value={name} onChange={event => setName(event.target.value)} /></label>}
      {entryPoint && <><p className="muted">The graph grows from saved traffic and passive analysis as you browse. Captured requests and declared references are shown separately.</p><div className="service-network-checks"><label><input type="checkbox" checked={entryPathPrefix} onChange={event => setEntryPathPrefix(event.target.checked)} />Include paths beneath the entry point</label><label><input type="checkbox" checked={includeReferences} onChange={event => setIncludeReferences(event.target.checked)} />Include declared resource and API references</label></div></>}
      {networks.isPending && <p role="status">Loading service networks…</p>}
      {networks.error && <p className="error" role="alert">{networks.error.message}<button type="button" onClick={() => void networks.refetch()}>Retry</button></p>}
      {add.error && <p className="error" role="alert">{add.error.message}</p>}
      <footer><button type="button" disabled={add.isPending} onClick={onClose}>Cancel</button><button type="submit" disabled={add.isPending || (!target && !name.trim())}>{add.isPending ? 'Adding…' : entryPoint ? 'Mark entry point' : 'Add selected items'}</button></footer>
    </form>}
  </dialog>
}
