import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, type DockerTool, type ToolParamSpec } from '../../api/client'
import { ExecutionPreflight } from '../operations/ExecutionPreflight'
import { selectionTargets, type SelectionContext } from './model'
import { ToolRunProgress } from './ToolRunProgress'
export interface ToolSelection { tool: DockerTool; transformId: string; label: string; kinds: string[]; context: SelectionContext }
// Target routing is owned by the selection snapshot, never an editable stale single-target field.
const routingFields = new Set(['url', 'endpoint', 'domain', 'host', 'targets', 'input_file'])
export function ToolActionDialog({ selection, onClose }: { selection: ToolSelection; onClose: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null)
  const { context, transformId, tool, label } = selection
  const targets = selectionTargets(context, selection.kinds)
  const [params, setParams] = useState<Record<string, unknown>>(() => Object.fromEntries(tool.param_specs.filter(spec => !routingFields.has(spec.key)).map(spec => [spec.key, spec.key === 'max_targets' ? String(Math.max(Number(spec.default) || 1, targets.length)) : spec.default])))
  const [approved, setApproved] = useState(false)
  const [destination, setDestination] = useState('')
  const qc = useQueryClient()
  const destinations = useQuery({ queryKey: ['projects', context.projectId, 'investigations'], queryFn: () => api.listInvestigations(context.projectId) })
  const payload = { transform_id: transformId, targets, investigation_id: destination }
  const preflight = useQuery({ queryKey: ['execution-preflight', context.projectId, 'selection', transformId, targets, destination], queryFn: () => api.selectionPreflight(context.projectId, payload), retry: false, staleTime: 0 })
  const manifests = useQuery({ queryKey: ['projects', context.projectId, 'transforms'], queryFn: () => api.listGraphTransforms(context.projectId) })
  const manifest = (Array.isArray(manifests.data) ? manifests.data : []).find(item => item.id === transformId)
  const run = useMutation({ mutationFn: () => api.startSelectionTransform(context.projectId, { ...payload, parameters: { ...Object.fromEntries(specs.filter(spec => !routingFields.has(spec.key)).map(spec => [spec.key, spec.default])), ...params }, approved }), onSuccess: () => { void qc.invalidateQueries({ queryKey: ['projects', context.projectId, 'transform-jobs'] }); void qc.invalidateQueries({ queryKey: ['projects', context.projectId, 'investigations'] }) } })
  const job = useQuery({ queryKey: ['selection-job', context.projectId, run.data?.id], queryFn: () => api.getGraphTransform(context.projectId, run.data!.id), enabled: !!run.data?.id, retry: false, refetchInterval: query => query.state.data && ['completed', 'failed', 'cancelled'].includes(query.state.data.status) ? false : 1000 })
  const cancel = useMutation({ mutationFn: () => api.cancelGraphTransform(context.projectId, run.data!.id), onSuccess: () => void job.refetch() })
  useEffect(() => { dialog.current?.showModal() }, [])
  const specs = (manifest?.parameters as unknown as ToolParamSpec[] | undefined) || tool.param_specs
  const configurable = specs.filter(spec => !routingFields.has(spec.key))
  const fieldGroups = [
    { kind: 'values', label: 'Tool settings', fields: configurable.filter(spec => spec.type !== 'check' && (spec.type === 'combo' || !spec.multiline)) },
    { kind: 'multiline', label: 'Multiline settings', fields: configurable.filter(spec => spec.type !== 'check' && spec.type !== 'combo' && spec.multiline) },
    { kind: 'checks', label: 'Optional settings', fields: configurable.filter(spec => spec.type === 'check') },
  ]
  function field(spec: ToolParamSpec) {
    const name = spec.label || spec.key
    const change = (value: unknown) => setParams(old => ({ ...old, [spec.key]: value }))
    if (spec.type === 'check') return <label key={spec.key}>
      <input type="checkbox" aria-label={name} checked={Boolean(params[spec.key] ?? spec.default)} onChange={event => change(event.target.checked)} />
      <span className="selection-tool-field-label">{name}</span>
    </label>
    return <label key={spec.key}>
      <span className="selection-tool-field-label">{name}</span>
      {spec.type === 'combo'
        ? <select aria-label={name} value={String(params[spec.key] ?? spec.default ?? '')} onChange={event => change(event.target.value)}>{spec.options?.map(option => <option key={option}>{option}</option>)}</select>
        : spec.multiline
          ? <textarea aria-label={name} value={String(params[spec.key] ?? spec.default ?? '')} onChange={event => change(event.target.value)} />
          : <input aria-label={name} type={spec.type === 'secret' || spec.sensitive ? 'password' : 'text'} autoComplete="off" value={String(params[spec.key] ?? spec.default ?? '')} onChange={event => change(event.target.value)} />}
    </label>
  }
  return <dialog ref={dialog} className="selection-tool-dialog" aria-labelledby="selection-tool-title" onCancel={event => { if (run.isPending) event.preventDefault(); else onClose() }} onClose={onClose}>
    <header><h2 id="selection-tool-title">{label.replace(/…$/, '')}</h2><button type="button" aria-label={run.data ? 'Close run progress' : 'Close tool configuration'} disabled={run.isPending} onClick={onClose}>×</button></header>
    {!run.data && <p>{context.items.length} selected {context.items.length === 1 ? 'item' : 'items'} · {targets.length} unique {targets.length === 1 ? 'target' : 'targets'}</p>}
    <details><summary>Selected targets</summary><pre>{targets.map(target => target.value).join('\n')}</pre></details>
    {run.data ? <ToolRunProgress projectId={context.projectId} job={{ ...run.data, ...job.data, operation_id: job.data?.operation_id || run.data.operation_id }} targetCount={targets.length} destination={destinations.data?.find(item => item.id === destination)?.name || (destination ? 'Selected network' : 'Project graph')} refreshing={job.isFetching} cancelling={cancel.isPending} statusError={job.error} cancelError={cancel.error} onRefresh={() => { void job.refetch() }} onCancel={() => cancel.mutate()} onClose={onClose} /> : <form onSubmit={event => { event.preventDefault(); if (manifest && preflight.data?.ready && (!manifest.requires_approval || approved)) run.mutate() }}>
      <label>Destination network<select aria-label="Destination network" value={destination} onChange={event => setDestination(event.target.value)}><option value="">Project graph</option>{destinations.data?.filter(row => row.kind === 'service').map(row => <option key={row.id} value={row.id}>{row.name}</option>)}</select></label>
      <div className="selection-tool-field-groups">{fieldGroups.filter(group => group.fields.length).map(group => <div className={`selection-tool-fields selection-tool-fields-${group.kind}`} role="group" aria-label={group.label} key={group.kind}>{group.fields.map(field)}</div>)}</div>
      <ExecutionPreflight projectId={context.projectId} report={preflight.data} pending={preflight.isFetching} error={preflight.error} onRecheck={() => { void preflight.refetch() }} />
      {manifests.error && <p role="alert" className="error">{manifests.error.message}<button type="button" onClick={() => void manifests.refetch()}>Retry tool configuration</button></p>}
      {!manifests.isPending && !manifests.error && !manifest && <p role="alert" className="error">This tool action's transform is unavailable.</p>}
      {manifest?.requires_approval && <label className="selection-approval"><input type="checkbox" checked={approved} onChange={event => setApproved(event.target.checked)} />Approve this active tool run for the selected targets</label>}
      {run.error && <p role="alert" className="error">{run.error.message}</p>}
      <footer><button type="button" onClick={onClose} disabled={run.isPending}>Cancel</button><button type="submit" disabled={run.isPending || !manifest || !preflight.data?.ready || preflight.isFetching || (manifest.requires_approval && !approved)}>{run.isPending ? 'Starting…' : 'Run tool'}</button></footer>
    </form>}
  </dialog>
}
