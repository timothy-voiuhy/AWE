import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { api } from '../../api/client'
import './traffic-routing.css'

export function RoutingBadge({ projectId }: { projectId: string }) {
  const query = useQuery({ queryKey: ['routing', projectId], queryFn: () => api.getRouting(projectId), refetchInterval: 5000 })
  const route = query.data
  const label = query.isError ? 'Routing unavailable' : !route ? 'Checking routing…' : route.state === 'switching' ? 'Switching default…' : route.state === 'blocked' ? 'Default route blocked' : route.mode === 'tor' ? 'Tor enabled · default' : 'Direct traffic · default'
  return <Link to={`/projects/${projectId}/settings#traffic-routing`} className={`traffic-routing-badge ${query.isError || route?.state === 'blocked' ? 'blocked' : route?.mode === 'tor' ? 'tor' : ''}`} title={route?.message || label}><span aria-hidden="true">◉</span><em>{label}</em></Link>
}

export function TrafficRouting({ projectId }: { projectId: string }) {
  const client = useQueryClient()
  const query = useQuery({ queryKey: ['routing', projectId], queryFn: () => api.getRouting(projectId), refetchInterval: 5000 })
  const change = useMutation({
    mutationFn: (mode: 'direct' | 'tor') => api.setRouting(projectId, mode),
    onSuccess: route => client.setQueryData(['routing', projectId], route),
    onSettled: () => { void client.invalidateQueries({ queryKey: ['routing', projectId] }); void client.invalidateQueries({queryKey:['routing-preferences',projectId]}) },
  })
  const preferences = useQuery({queryKey:['routing-preferences',projectId],queryFn:()=>api.getRoutingPreferences(projectId),refetchInterval:5000})
  const overrides = preferences.data?.scopes || {}
  const torScope = Object.keys(overrides).find(key=>overrides[key]==='tor')
  const reconnect = useMutation({mutationFn:()=>api.setRouting(projectId,'tor',torScope),onSettled:()=>{void client.invalidateQueries({queryKey:['routing',projectId]});void client.invalidateQueries({queryKey:['routing-preferences',projectId]})}})
  const route = query.data
  const pending = change.isPending || route?.state === 'switching'
  return <section id="traffic-routing" className="panel traffic-routing-settings" aria-labelledby="traffic-routing-heading">
    <header><h2 id="traffic-routing-heading">Traffic routing</h2><p className="muted">Choose the default for this project. Onion icons in each workbench override it for that tab, tool, or Docker image.</p></header>
    <div className="traffic-routing-summary"><strong>{pending ? 'Preparing routing…' : route?.state === 'blocked' ? 'Traffic blocked' : route?.mode === 'tor' ? 'Tor enabled' : route ? 'Direct connection' : 'Checking routing…'}</strong><span role="status">{pending ? 'Please wait. First-time Tor setup can take a few minutes.' : route?.message}</span></div>
    <p>Tor covers the embedded browser, Repeater, Intruder, JWT, GraphQL, WebSocket testing, SSH/TCP sessions, and Docker tools. Purple onion icons mean Tor; gray means direct. Shift-click an icon to restore the project default. Image pulls and builds use your normal connection.</p>
    {Object.keys(overrides).length>0&&<p className="muted">{Object.keys(overrides).length} tab or tool override(s) are saved. Changing this default preserves those choices.</p>}
    <p className="muted">Tor supports TCP. UDP, ping, raw packet scans, and inbound callbacks are unavailable. Some DNS tools cannot run. Stop active tool runs and sessions before switching; browser connections will close and can be reloaded.</p>
    <footer><button type="button" disabled={!route || pending} onClick={() => change.mutate('tor')}>{route?.mode === 'tor' ? 'Reconnect Tor' : 'Enable Tor'}</button><button type="button" className="subtle-button" disabled={!route || pending || (route.mode === 'direct' && route.state === 'ready')} onClick={() => change.mutate('direct')}>Turn off Tor</button>{route?.mode==='direct'&&torScope&&<button type="button" className="subtle-button" disabled={pending||reconnect.isPending} onClick={()=>reconnect.mutate()}>Reconnect Tor for overrides</button>}<button type="button" className="subtle-button" onClick={() => void query.refetch()} disabled={pending}>Check status</button></footer>
    {(change.error || query.error) && <p className="error" role="alert">{(change.error || query.error)?.message}</p>}
    {reconnect.error&&<p className="error" role="alert">{reconnect.error.message}</p>}
  </section>
}
