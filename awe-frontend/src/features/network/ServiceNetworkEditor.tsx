import { useEffect, useRef, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { emptyMembership, networkInput, serviceNetworksApi, serviceNetworksKey, type ServiceNetwork, type ServiceNetworkInput } from './serviceNetworksApi'
import './service-networks.css'

export function ServiceNetworkEditor({ project, network, onClose, onSaved }: { project: string; network?: ServiceNetwork; onClose: () => void; onSaved: (network: ServiceNetwork) => void }) {
  const dialog = useRef<HTMLDialogElement>(null), qc = useQueryClient()
  const [latest, setLatest] = useState(network)
  const [values, setValues] = useState<ServiceNetworkInput>(() => network ? networkInput(network) : { name: '', description: '', tags: [], membership: emptyMembership() })
  const [hosts, setHosts] = useState(values.membership.hosts.join('\n')), [tags, setTags] = useState(values.tags.join(', '))
  const [entryPoints, setEntryPoints] = useState((values.membership.entry_points || []).join('\n'))
  const [reloadError, setReloadError] = useState('')
  useEffect(() => { dialog.current?.showModal() }, [])
  const save = useMutation({ mutationFn: async () => {
    const entries = entryPoints.split(/\r?\n/).map(value => value.trim()).filter(Boolean)
    const input = { ...values, tags: tags.split(',').map(value => value.trim()).filter(Boolean), membership: { ...values.membership, hosts: hosts.split(/\r?\n/).map(value => value.trim()).filter(Boolean), entry_points: entries,
      auto_discover: values.membership.auto_discover ?? entries.length > 0 } }
    if (!latest) return serviceNetworksApi.create(project, input)
    const current = await serviceNetworksApi.get(project, latest.id)
    if (JSON.stringify(networkInput(current)) !== JSON.stringify(networkInput(latest))) throw new Error('The service membership changed while you were editing. Reload the saved network before saving.')
    return serviceNetworksApi.save(project, latest.id, input, current.revision)
  }, onSuccess: row => {
    void qc.invalidateQueries({ queryKey: serviceNetworksKey(project) }); void qc.invalidateQueries({ queryKey: ['projects', project, 'investigations'] })
    void qc.invalidateQueries({ queryKey: ['projects', project, 'investigation-graph', row.id] }); onSaved(row)
  } })
  async function reload() {
    if (!latest) return
    try { const row = await serviceNetworksApi.get(project, latest.id); setLatest(row); setValues(networkInput(row)); setHosts(row.membership.hosts.join('\n')); setEntryPoints((row.membership.entry_points || []).join('\n')); setTags(row.tags.join(', ')); save.reset(); setReloadError('') }
    catch (error) { setReloadError(error instanceof Error ? error.message : String(error)) }
  }
  return <dialog ref={dialog} className="service-network-dialog" aria-labelledby="service-network-editor-title" onCancel={event => { if (save.isPending) event.preventDefault(); else onClose() }} onClose={onClose}>
    <header><h2 id="service-network-editor-title">{latest ? 'Edit service network' : 'New service network'}</h2><button type="button" aria-label="Close service network editor" disabled={save.isPending} onClick={onClose}>×</button></header>
    <form onSubmit={event => { event.preventDefault(); save.mutate() }}>
      <label>Name<input autoFocus required maxLength={200} value={values.name} onChange={event => setValues(old => ({ ...old, name: event.target.value }))} /></label>
      <label>Description<textarea rows={2} maxLength={10000} value={values.description} onChange={event => setValues(old => ({ ...old, description: event.target.value }))} /></label>
      <label>Entry points<textarea aria-label="Entry points" rows={3} value={entryPoints} onChange={event => { setEntryPoints(event.target.value); if (event.target.value.trim()) setValues(old => ({ ...old, membership: { ...old.membership, auto_discover: true } })) }} placeholder="https://portal.example.com/account" /><small>One HTTP(S) endpoint per line. Query values and fragments do not define membership.</small></label>
      <div className="service-network-checks"><label><input type="checkbox" checked={values.membership.auto_discover ?? false} onChange={event => setValues(old => ({ ...old, membership: { ...old.membership, auto_discover: event.target.checked } }))} />Build the network from captured service relationships</label><label><input type="checkbox" checked={values.membership.entry_path_prefix ?? true} onChange={event => setValues(old => ({ ...old, membership: { ...old.membership, entry_path_prefix: event.target.checked } }))} />Include paths beneath entry points</label><label><input type="checkbox" checked={values.membership.include_references ?? true} onChange={event => setValues(old => ({ ...old, membership: { ...old.membership, include_references: event.target.checked } }))} />Include declared resource and API references</label></div>
      {values.membership.auto_discover && <label>Relationship depth<input aria-label="Relationship depth" type="number" min={1} max={20} value={values.membership.discovery_depth ?? 8} onChange={event => setValues(old => ({ ...old, membership: { ...old.membership, discovery_depth: Math.max(1, Math.min(20, Number(event.target.value) || 1)) } }))} /></label>}
      <label>Hosts<textarea aria-label="Hosts" rows={5} value={hosts} onChange={event => setHosts(event.target.value)} placeholder={'login.example.com\naccounts.example.com\n*.identity.example.com'} /><small>One hostname, IP address or wildcard suffix per line. URL entries use their hostname. Selected records are managed on the graph.</small></label>
      <label>Tags<input value={tags} onChange={event => setTags(event.target.value)} placeholder="identity, customer portal" /></label>
      <div className="service-network-checks">{([['follow_discovery', 'Follow project discoveries'], ['include_related', 'Include related ports, endpoints and technologies'], ['include_analysis', 'Include matching passive-analysis observations']] as const).map(([key, label]) => <label key={key}><input type="checkbox" checked={values.membership[key]} onChange={event => setValues(old => ({ ...old, membership: { ...old.membership, [key]: event.target.checked } }))} />{label}</label>)}</div>
      {!!(values.membership.excluded_entity_ids.length + values.membership.excluded_hosts.length) && <div className="service-network-exclusions"><span>{values.membership.excluded_entity_ids.length} excluded records · {values.membership.excluded_hosts.length} excluded hosts</span><button type="button" onClick={() => setValues(old => ({ ...old, membership: { ...old.membership, excluded_entity_ids: [], excluded_hosts: [] } }))}>Restore excluded items</button></div>}
      {(save.error || reloadError) && <div role="alert" className="error">{save.error?.message || reloadError}{latest && <button type="button" onClick={() => void reload()}>Reload saved network</button>}</div>}
      <footer><button type="button" disabled={save.isPending} onClick={onClose}>Cancel</button><button type="submit" disabled={!values.name.trim() || save.isPending}>{save.isPending ? 'Saving…' : latest ? 'Save network' : 'Create network'}</button></footer>
    </form>
  </dialog>
}
