import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useLocation } from 'react-router-dom'
import { api } from '../../api/client'
import { browserRequest, desktop } from '../../api/desktop'
import { useAppSettings } from './preferences'
import { UserAgentList } from './UserAgentList'
import './settings.css'

type Mode = 'inherit'|'custom'|'default'
function modeFor(value: string|null|undefined): Mode { return value == null ? 'inherit' : value === '' ? 'default' : 'custom' }

export function ProjectBrowserSettings({ projectId }: { projectId: string }) {
 const preferences = useAppSettings(), client = useQueryClient()
 const location = useLocation()
 useEffect(() => { if (location.hash === '#browser-settings') document.getElementById('browser-settings')?.scrollIntoView({ block: 'start' }) }, [location.hash])
 const query = useQuery({ queryKey: ['settings', projectId], queryFn: () => api.getSettings(projectId) })
 const saved = query.data?.browser_user_agent ?? null
 const [mode, setMode] = useState<Mode>('inherit'), [custom, setCustom] = useState('')
 const [applyError, setApplyError] = useState('')
 useEffect(() => { setMode(modeFor(saved)); setCustom(saved || '') }, [saved, projectId])
 const value = mode === 'inherit' ? null : mode === 'default' ? '' : custom
 const save = useMutation({
  mutationFn: async () => {
   if (mode === 'custom' && !custom.trim()) throw Error('Enter or choose a project user agent.')
   return api.saveSettings(projectId, { browser_user_agent: value })
  },
  onMutate: () => setApplyError(''),
  onSuccess: async result => {
   client.setQueryData(['settings', projectId], result)
   if (desktop()) {
    try { await browserRequest('refresh-project-settings', { project: projectId }) }
    catch { setApplyError('Saved, but open tabs could not be updated. Reopen this project’s Browser or restart Desktop.') }
   }
  },
 })
 const disabled = query.isPending || query.isError || save.isPending
 const effective = mode === 'inherit' ? preferences.browser.userAgent || 'Chromium default' : mode === 'default' ? 'Chromium default' : custom || 'Choose a user agent'
 function select(next: string) { setCustom(next); setMode(next ? 'custom' : 'default'); save.reset() }
 return <section className="panel project-browser-settings" id="browser-settings" aria-labelledby="project-browser-heading">
  <header><h2 id="project-browser-heading">Embedded browser</h2><p className="muted">Choose the user agent for this project. Reload open sites after saving.</p></header>
  {query.isError && <p className="error" role="alert">{query.error.message}</p>}
  <label>User agent<select aria-label="Project user-agent mode" value={mode} disabled={disabled} onChange={event => { setMode(event.target.value as Mode); save.reset() }}><option value="inherit">Use app default</option><option value="custom">Override for this project</option><option value="default">Chromium default</option></select></label>
  {mode === 'custom' && <><label>Project user agent<input value={custom} onChange={event => { setCustom(event.target.value); save.reset() }} disabled={disabled} maxLength={512} spellCheck={false} placeholder="Enter a user agent or choose below" /></label><UserAgentList selectionOnly values={preferences.browser.userAgents} userAgent={custom} disabled={disabled} onChange={(_values, agent) => select(agent)} /></>}
  <div className="project-browser-effective"><span>Effective user agent</span><code>{effective}</code></div>
  <footer><button type="button" disabled={disabled || value === saved} onClick={() => save.mutate()}>{save.isPending ? 'Saving…' : 'Save user agent'}</button><Link to="/settings/browser">App browser preferences</Link></footer>
  {save.isError && <p className="error" role="alert">{save.error.message}</p>}
  {applyError && <p className="error" role="alert">{applyError}</p>}
  {save.isSuccess && !applyError && <p className="success" role="status">User agent saved. Reload open sites to apply it.</p>}
 </section>
}
