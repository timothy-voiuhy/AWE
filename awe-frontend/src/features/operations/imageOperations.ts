import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { api, type DockerOperation } from '../../api/client'

export const imageOperationsKey = ['docker', 'image-operations'] as const
export const imageOperationFinished = (operation: DockerOperation) => ['completed', 'failed', 'cancelled'].includes(operation.status)

export function imageOperationTitle(operation: DockerOperation) {
  const [, action, ...key] = operation.kind.split('.')
  const label = action === 'build' ? 'Build' : action === 'pull' ? 'Pull' : 'Setup'
  return `${label} · ${key.join('.') || 'all tool images'}`
}

export function useImageOperations(enabled: boolean) {
  const qc = useQueryClient()
  const seen = useRef(new Set<string>())
  const [accepted, setAccepted] = useState<DockerOperation[]>([])
  const query = useQuery({ queryKey: imageOperationsKey, queryFn: api.recentDockerImageOperations, enabled, refetchInterval: 1500 })
  // A delayed history response must not erase a build acknowledged by its POST.
  const data = useMemo(() => {
    const saved = new Map(query.data?.map(operation => [operation.id, operation]))
    const local = accepted.map(operation => {
      const remote = saved.get(operation.id)
      saved.delete(operation.id)
      return remote && (!imageOperationFinished(operation) || imageOperationFinished(remote)) ? remote : operation
    })
    return [...local, ...saved.values()]
  }, [query.data, accepted])
  const remember = useCallback((operation: DockerOperation) => {
    setAccepted(previous => [{ ...operation, logs: [] }, ...previous.filter(item => item.id !== operation.id)])
    qc.setQueryData(['docker', 'operation', operation.id], operation)
    void qc.invalidateQueries({ queryKey: imageOperationsKey })
  }, [qc])
  const update = useCallback((operation: DockerOperation) => {
    setAccepted(previous => {
      const old = previous.find(item => item.id === operation.id)
      if (!old || (old.status === operation.status && old.message === operation.message && old.progress_completed === operation.progress_completed && old.progress_total === operation.progress_total)) return previous
      return previous.map(item => item.id === operation.id ? { ...operation, logs: [] } : item)
    })
  }, [])
  useEffect(() => {
    const finished = data.filter(operation => imageOperationFinished(operation) && !seen.current.has(operation.id))
    if (!finished.length) return
    finished.forEach(operation => seen.current.add(operation.id))
    void qc.invalidateQueries({ queryKey: ['docker', 'images'] })
    void qc.invalidateQueries({ queryKey: ['docker', 'tools'] })
    void qc.invalidateQueries({ queryKey: ['execution-preflight'] })
  }, [data, qc])
  return { ...query, data, remember, update }
}
