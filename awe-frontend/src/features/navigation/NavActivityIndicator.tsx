import { useCallback, useContext, useEffect, useRef, useSyncExternalStore } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useLocation } from 'react-router-dom'
import { request } from '../../api/client'
import { staticAnalysisApi } from '../static-analysis/staticAnalysisApi'
import { collaboratorApi } from '../collaborator/collaboratorApi'
import { NavigationOwner } from './useNavigationState'
import { activitySeenKey, readActivitySeen, subscribeActivitySeen, writeActivitySeen } from './activitySeenStore'
import './nav-activity.css'

export type NavActivityKind = 'static-analysis' | 'websockets' | 'sse' | 'collaborator'
interface ActivitySource {
  key: (project: string) => string[]
  read: (project: string) => Promise<unknown>
  label: (data: unknown) => string
  revision: (data: unknown) => string
}
const captured = (data: unknown) => Array.isArray(data) && data.length > 0
const connectionRevision = (data: unknown) => Array.isArray(data) && data[0] && typeof data[0] === 'object' && 'id' in data[0] ? String(data[0].id) : ''
const sources: Record<NavActivityKind, ActivitySource> = {
  collaborator: {
    key: project => ['collaborator', project, 'status'], read: collaboratorApi.status,
    label: data => data && typeof data === 'object' && 'total' in data && typeof data.total === 'number' && data.total > 0 ? `${data.total} Collaborator interactions available` : '',
    revision: data => data && typeof data === 'object' && 'activity_revision' in data ? String(data.activity_revision) : '',
  },
  'static-analysis': {
    key: project => ['static-analysis', project, 'status'], read: staticAnalysisApi.status,
    label: data => {
      const count = data && typeof data === 'object' && 'observation_count' in data ? data.observation_count : 0
      return typeof count === 'number' && count > 0 ? `${count.toLocaleString()} static analysis observation${count === 1 ? '' : 's'} found` : ''
    },
    revision: data => {
      if (!data || typeof data !== 'object') return ''
      if ('observation_revision' in data && typeof data.observation_revision === 'string' && data.observation_revision) return data.observation_revision
      return JSON.stringify(['generation' in data ? data.generation : '', 'observation_count' in data ? data.observation_count : 0])
    },
  },
  websockets: {
    key: project => ['nav-activity', project, 'websockets'],
    read: project => request(`/projects/${encodeURIComponent(project)}/websockets?limit=1`),
    label: data => captured(data) ? 'Captured WebSocket traffic available' : '',
    revision: connectionRevision,
  },
  sse: {
    key: project => ['nav-activity', project, 'sse'],
    read: project => request(`/projects/${encodeURIComponent(project)}/sse/connections?limit=1`),
    label: data => captured(data) ? 'Captured SSE traffic available' : '',
    revision: connectionRevision,
  },
}

export function NavActivityIndicator({ projectId, kind }: { projectId: string; kind: NavActivityKind }) {
  const source = sources[kind]
  const location = useLocation()
  const path = `/projects/${projectId}/${kind}`
  const opened = location.pathname === path || location.pathname.startsWith(path + '/')
  const owner = useContext(NavigationOwner)
  const seenKey = activitySeenKey(owner, projectId, kind)
  const seen = useSyncExternalStore(
    useCallback(listener => subscribeActivitySeen(seenKey, listener), [seenKey]),
    useCallback(() => readActivitySeen(seenKey), [seenKey]),
  )
  // The analysis workspace shares this cache; traffic checks request only one row.
  const activity = useQuery({ queryKey: source.key(projectId), queryFn: () => source.read(projectId), refetchInterval: 5000 })
  const label = activity.isError ? '' : source.label(activity.data)
  const revision = label ? source.revision(activity.data) : ''
  const lastAcknowledged = useRef('')
  useEffect(() => {
    if (!opened) lastAcknowledged.current = ''
    // Loading/error states cannot establish a baseline. An empty successful
    // snapshot can: the first later discovery must still notify the user.
    if (!activity.isSuccess || activity.isFetching) return
    const snapshot = JSON.stringify([seenKey, revision])
    // A storage event from another tab must not acknowledge this same, possibly
    // older snapshot again and overwrite that tab's newer acknowledgement.
    if (seen === null || opened && lastAcknowledged.current !== snapshot) {
      if (opened) lastAcknowledged.current = snapshot
      if (revision !== seen) writeActivitySeen(seenKey, revision)
    }
  }, [activity.isSuccess, activity.isFetching, opened, revision, seen, seenKey])
  const id = `nav-activity-${kind}-${projectId}`
  if (!label || seen === null || opened || revision === seen) return <span id={id} hidden />
  return <span id={id} className="nav-activity-dot" data-feature={kind} role="img" aria-label={label} title={label} />
}
