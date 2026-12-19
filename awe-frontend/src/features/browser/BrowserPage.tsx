import { FormEvent, useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import RFB from '@novnc/novnc'
import { useParams, useSearchParams } from 'react-router-dom'
import { OptionsMenu } from '../../components/OptionsMenu'
import { api, BrowserSession } from '../../api/client'

import { desktop } from '../../api/desktop'
import { DesktopBrowserPage } from './DesktopBrowserPage'
import { TorToggle } from '../settings/TorToggle'
import { useBrowserNavigationRequest } from './browserNavigation'
import { browserAddress } from './browserAddress'
import { BrowserAddressInput } from './BrowserAddressInput'
import { useSelectionActions } from '../selection/context'
import { endpointSelection } from '../selection/model'

export function BrowserPage() {
  return desktop() ? <DesktopBrowserPage /> : <RemoteBrowserPage />
}

function RemoteBrowserPage() {
  const { projectId = '' } = useParams()
  const selectionActions = useSelectionActions()
  const [searchParams] = useSearchParams()
  const queryClient = useQueryClient()
  const [sessionId, setSessionId] = useState(() => searchParams.get('session') || '')
  const [url, setUrl] = useState('')
  const [error, setError] = useState('')
  const [connected, setConnected] = useState(false)
  const [fullscreen, setFullscreen] = useState(false)
  const canvasHost = useRef<HTMLDivElement>(null)
  const rfb = useRef<RFB | null>(null)
  const editingUrl = useRef(false)
  const activeSession = useRef(sessionId)
  activeSession.current = sessionId
  const requestedSession = searchParams.get('session') || ''
  useEffect(() => { if (requestedSession) setSessionId(requestedSession) }, [requestedSession, projectId])
  const sessions = useQuery({
    queryKey: ['browser', projectId],
    queryFn: () => api.listBrowserSessions(projectId),
    refetchInterval: 5000,
  })

  useEffect(() => {
    if (!sessionId && sessions.data?.[0]) {
      setSessionId(sessions.data[0].id)
      setUrl(sessions.data[0].url)
    }
  }, [sessions.data, sessionId])

  useEffect(() => {
    const sync = () => setFullscreen(document.fullscreenElement === canvasHost.current)
    document.addEventListener('fullscreenchange', sync)
    return () => document.removeEventListener('fullscreenchange', sync)
  }, [])

  useEffect(() => {
    const host = canvasHost.current
    if (!sessionId || !host) return

    host.replaceChildren()
    setConnected(false)
    setError('')
    const protocol = location.protocol === 'https:' ? 'wss' : 'ws'
    const connection = new RFB(host, `${protocol}://${location.host}/api/v1/projects/${projectId}/browser/sessions/${sessionId}/vnc`)
    connection.scaleViewport = true
    connection.resizeSession = false
    connection.viewOnly = false
    connection.addEventListener('connect', () => setConnected(true))
    connection.addEventListener('disconnect', () => setConnected(false))
    connection.addEventListener('securityfailure', () => setError('The browser VNC connection was rejected.'))
    rfb.current = connection

    return () => {
      connection.disconnect()
      if (rfb.current === connection) rfb.current = null
      if (document.fullscreenElement === host) void document.exitFullscreen()
      host.replaceChildren()
      setConnected(false)
    }
  }, [sessionId, projectId])

  const create = useMutation({
    mutationFn: () => api.createBrowserSession(projectId),
    onSuccess: session => {
      opening.clear()
      editingUrl.current = false
      setSessionId(session.id)
      setUrl(session.url)
      void queryClient.invalidateQueries({ queryKey: ['browser', projectId] })
    },
  })
  const navigate = useMutation({
    mutationFn: (address: string) => { opening.clear(); return api.navigateBrowser(projectId, sessionId, address) },
    onSuccess: session => {
      if (activeSession.current === session.id && !editingUrl.current) setUrl(session.url)
      void queryClient.invalidateQueries({ queryKey: ['browser', projectId] })
    },
  })
  const close = useMutation({
    mutationFn: () => api.closeBrowserSession(projectId, sessionId),
    onSuccess: () => {
      opening.clear()
      const closed = sessionId
      setSessionId('')
      queryClient.setQueryData<BrowserSession[]>(['browser', projectId], current => current?.filter(item => item.id !== closed))
      void queryClient.invalidateQueries({ queryKey: ['browser', projectId] })
    },
  })

  const active = sessions.data?.find(item => item.id === sessionId)
  const opening = useBrowserNavigationRequest(projectId, {
    onStart: request => { editingUrl.current = false; setSessionId(request.sessionId); setUrl(request.url); setError('') },
    onComplete: (_request, session) => {
      queryClient.setQueryData<BrowserSession[]>(['browser', projectId], current => [session, ...(current || []).filter(item => item.id !== session.id)])
      void queryClient.invalidateQueries({ queryKey: ['browser', projectId] })
    },
  })
  const requestedNavigation = opening.pending || opening.error
  const currentAddress = requestedNavigation?.sessionId === sessionId ? requestedNavigation.url : active?.url === 'about:blank' ? '' : active?.url || ''
  useEffect(() => { if (!editingUrl.current) setUrl(currentAddress) }, [currentAddress, sessionId])

  function toggleFullscreen() {
    const host = canvasHost.current
    if (!host) return
    if (document.fullscreenElement === host) {
      void document.exitFullscreen()
      return
    }
    // noVNC rescales from its container, so the canvas follows the resize on
    // its own; focusing the host keeps keystrokes going to the remote desktop.
    host.requestFullscreen().then(() => host.focus()).catch(() => setError('This browser refused to open the viewer fullscreen.'))
  }

  function submit(event: FormEvent) {
    event.preventDefault()
    setError('')
    try {
      const address = browserAddress(url)
      editingUrl.current = false
      setUrl(address)
      navigate.mutate(address)
    } catch (error) { setError((error as Error).message) }
  }

  return <main className="page feature-page browser-page">
    <section className="browser-toolbar panel">
      <TorToggle key={sessionId||'browser'} projectId={projectId} scope={sessionId?`browser:${sessionId}`:'browser'} label={sessionId?'this browser tab':'new browser tabs'}/>
      <select value={sessionId} onChange={event => { editingUrl.current = false; setSessionId(event.target.value); const session = sessions.data?.find(item => item.id === event.target.value); if (session) setUrl(session.url) }}>
        <option value="">Select a session</option>
        {sessions.data?.map(session => <option value={session.id} key={session.id}>{session.title || 'New tab'} · {session.id.slice(0, 8)}</option>)}
      </select>
      <form onSubmit={submit}>
        <BrowserAddressInput value={url} onChange={value => { editingUrl.current = true; setUrl(value) }} onRestore={() => { editingUrl.current = false; setUrl(currentAddress) }} disabled={!sessionId} />
        <button disabled={!sessionId || navigate.isPending}>{navigate.isPending ? 'Loading…' : 'Go'}</button>
      </form>
      <OptionsMenu label="Browser options"><button disabled={!endpointSelection(projectId, 'browser', active?.url || '', sessionId)} onClick={() => { const selected = endpointSelection(projectId, 'browser', active?.url || '', sessionId); if (selected) selectionActions.markServiceEntryPoint(selected) }}>Mark as service entry point…</button><button disabled={!endpointSelection(projectId, 'browser', active?.url || '', sessionId)} onClick={() => { const selected = endpointSelection(projectId, 'browser', active?.url || '', sessionId); if (selected) selectionActions.linkCollaboratorReference(selected) }}>Link Collaborator reference…</button><button onClick={() => create.mutate()} disabled={create.isPending}>{create.isPending ? 'Starting…' : 'New session'}</button>{sessionId && <button className="danger" onClick={() => close.mutate()} disabled={close.isPending}>Close session</button>}</OptionsMenu>
    </section>
    {(error || create.isError || navigate.isError || opening.error?.sessionId === sessionId) && <p className="error" role="alert">{opening.error?.sessionId === sessionId ? opening.error.message : error || ((create.error || navigate.error) as Error)?.message}</p>}
    {sessionId && <section className="browser-stage panel">
      <div className="browser-stage-head"><span>{active?.title || 'Loading'} · {active?.url || url}</span><div className="browser-stage-actions"><small>{connected ? '● Live VNC' : '○ Connecting'}</small><button type="button" className="subtle-button" onClick={toggleFullscreen}>{fullscreen ? 'Exit fullscreen' : 'Fullscreen'}</button></div></div>
      <div ref={canvasHost} className="browser-vnc" tabIndex={0} aria-label="Interactive remote browser desktop" />
      <p className="muted">Click the remote desktop to focus it. Keyboard, scrolling, tabs, downloads, and browser chrome are handled by VNC.</p>
    </section>}
    {!sessionId && <div className="panel empty browser-empty"><span>Create a browser session to begin.</span><button type="button" onClick={() => create.mutate()} disabled={create.isPending}>{create.isPending ? 'Starting…' : 'New session'}</button></div>}
  </main>
}
