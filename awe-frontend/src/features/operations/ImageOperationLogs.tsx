import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, type DockerOperation } from '../../api/client'
import { useStoredState } from '../../hooks/useStoredState'
import { imageOperationFinished, imageOperationTitle, imageOperationsKey } from './imageOperations'
import './image-operation-logs.css'

export function ImageOperationLogs({ operations, selectedId, onSelect, onCopy, onRetry, pendingAction, requestError, onUpdate, toolName, toolKey }: {
  operations: DockerOperation[]
  selectedId: string
  onSelect: (id: string) => void
  onCopy: (text: string) => void
  onRetry: (operation: DockerOperation) => void
  pendingAction?: 'build' | 'pull'
  requestError?: string
  onUpdate: (operation: DockerOperation) => void
  toolName: string
  toolKey: string
}) {
  const [savedAttempt, setSavedAttempt] = useStoredState(`awe-docker-log-attempt:${toolKey}`, '')
  const selected = operations.find(operation => operation.id === selectedId) || operations.find(operation => operation.id === savedAttempt) || operations[0]
  const id = selected?.id || ''
  const qc = useQueryClient()
  const log = useRef<HTMLPreElement>(null)
  const [open, setOpen] = useStoredState(`awe-docker-log-open:${toolKey}`, true)
  const [cleared, setCleared] = useState({ id: '', lines: 0 })
  const query = useQuery({ queryKey: ['docker', 'operation', id], queryFn: () => api.dockerOperation(id), enabled: Boolean(id) && open, staleTime: 0, refetchInterval: query => query.state.data && imageOperationFinished(query.state.data) ? false : 750 })
  const cancel = useMutation({ mutationFn: () => api.cancelDockerOperation(id), onSuccess: () => { void query.refetch(); void qc.invalidateQueries({ queryKey: imageOperationsKey }) } })
  const item = selected && imageOperationFinished(selected) ? selected : query.data || selected
  const lines = query.data?.logs.slice(cleared.id === id ? cleared.lines : 0)
  const text = lines?.join('\n') || (cleared.id === id && cleared.lines ? '' : item?.message || (query.isError ? 'Could not load logs.' : 'Waiting for Docker output…'))
  useEffect(() => { if (pendingAction || requestError) setOpen(true) }, [pendingAction, requestError, setOpen])
  useEffect(() => { if (id && id === selectedId) setSavedAttempt(id) }, [id, selectedId, setSavedAttempt])
  useEffect(() => { if (query.data) onUpdate(query.data) }, [query.data, onUpdate])
  useEffect(() => { if (log.current) log.current.scrollTop = log.current.scrollHeight }, [id, text])
  if (!item && !pendingAction && !requestError) return null
  const running = Boolean(pendingAction) || Boolean(item && !imageOperationFinished(item))
  const status = pendingAction ? 'starting' : requestError ? 'failed' : item?.status || 'starting'
  const output = pendingAction ? `Starting ${pendingAction}…` : requestError || text
  return <details className={`docker-card-logs log-${status}`} aria-label={`${toolName} build and pull logs`} open={open} onToggle={event => setOpen(event.currentTarget.open)}>
    <summary><span>{running ? '⟳' : '●'} Logs</span><em>{status}</em></summary>
    {open && <>
      {operations.length > 1 && <label className="docker-log-attempt">Attempt<select aria-label="Build or pull attempt" disabled={Boolean(pendingAction)} value={id} onChange={event => { setSavedAttempt(event.target.value); onSelect(event.target.value) }}>
        {operations.map(operation => <option key={operation.id} value={operation.id}>{imageOperationTitle(operation)} · {operation.status} · {operation.id.slice(0, 8)}</option>)}
      </select></label>}
      {requestError && <p className="error" role="alert">{requestError}</p>}
      {(query.error || cancel.error) && <p className="error" role="alert">{(query.error || cancel.error)?.message}</p>}
      <div className="docker-card-log-actions">
        <button type="button" onClick={() => onCopy(output)} disabled={Boolean(pendingAction) || (!requestError && !query.data)}>Copy</button>
        <button type="button" onClick={() => setCleared({ id, lines: query.data?.logs.length || 0 })} disabled={Boolean(pendingAction) || !query.data}>Clear</button>
        <button type="button" disabled={!id || Boolean(pendingAction)} onClick={() => { setCleared({ id, lines: 0 }); void query.refetch() }}>Reload</button>
        {item && running && !pendingAction && <button type="button" disabled={cancel.isPending || item.status === 'cancelling'} onClick={() => cancel.mutate()}>Cancel</button>}
        {item && !running && <button type="button" disabled={Boolean(pendingAction) || operations.some(operation => operation.kind === item.kind && !imageOperationFinished(operation))} onClick={() => onRetry(item)}>Retry {item.kind.split('.')[1] === 'pull' ? 'pull' : 'build'}</button>}
      </div>
      <pre ref={log} tabIndex={0} aria-label="Image operation logs">{output}</pre>
      {!pendingAction && !requestError && item?.status === 'failed' && item.message && <p className="error" role="alert">{item.message}</p>}
    </>}
  </details>
}
