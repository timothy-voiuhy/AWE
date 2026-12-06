import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '../../api/client'
import './traffic-routing.css'

export function TorToggle({ projectId, scope, label, disabled=false, actualMode, onApplied }: {
  projectId:string; scope:string; label:string; disabled?:boolean; actualMode?:'direct'|'tor'; onApplied?:()=>Promise<unknown>
}) {
  const client = useQueryClient()
  const query = useQuery({queryKey:['routing-preferences',projectId], queryFn:()=>api.getRoutingPreferences(projectId), enabled:!!projectId, refetchInterval:5000})
  const preferences = query.data?.scopes && query.data?.scope_states ? query.data : undefined
  const family = scope.split(':')[0]
  const key = preferences && scope in preferences.scopes ? scope : preferences && family in preferences.scopes ? family : ''
  const mode = actualMode || (key ? preferences?.scopes[key] : preferences?.mode)
  const tor = mode === 'tor'
  const state = key ? preferences?.scope_states[key] : preferences?.state
  const blocked = state === 'blocked' || (tor && preferences?.gateway_state === 'blocked')
  const change = useMutation({
    mutationFn: async (next:'direct'|'tor'|'inherit') => {
      await api.setRouting(projectId,next,scope)
      await onApplied?.()
    },
    onSettled: () => { void client.invalidateQueries({queryKey:['routing-preferences',projectId]}); void client.invalidateQueries({queryKey:['routing',projectId]}) },
  })
  const busy = change.isPending || state === 'switching'
  const title = !projectId ? 'Choose a project to configure Tor for this tool.' : query.isError ? query.error.message : `${label}: ${tor?'Tor':'direct'}${blocked?' — traffic blocked':''}. Click to toggle; Shift-click to inherit the project default.${scope.startsWith('browser:')?(onApplied?' Switching reopens this tab; Tor and direct browser storage are separate.':' Reload open pages after switching.'):''}`
  return <span className="tor-control">
    <button type="button" className={`tor-toggle${tor?' tor-on':''}${blocked?' tor-blocked':''}`} aria-label={`Tor for ${label}`} aria-pressed={!!tor} aria-busy={busy} disabled={disabled||!projectId||!scope||!preferences||query.isError||busy} title={title} onClick={event=>change.mutate(event.shiftKey?'inherit':tor?'direct':'tor')}>
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden="true"><path d="M12 21c-5.8 0-9-3-9-7.2C3 8.8 9.3 7 12 3c2.7 4 9 5.8 9 10.8C21 18 17.8 21 12 21Z"/><path d="M12 3v18m0-17c-1 5-5 6.6-5 10 0 3.5 2.1 6.2 5 7m0-17c1 5 5 6.6 5 10 0 3.5-2.1 6.2-5 7M12 3c-.5-1-1.5-1.5-3-1.5M12 3c.5-1 1.5-1.5 3-1.5"/></svg>
    </button>
    {change.error && <span className="tor-control-error" role="alert">{change.error.message}</span>}
  </span>
}
