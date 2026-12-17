import { useEffect, useRef, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { api, type BrowserSession } from '../../api/client'

interface BrowserNavigationRequest { projectId: string; sessionId: string; url: string }

// The browser owns navigation once its tab is visible. A slow destination must
// not leave the user on Results or pull them back after they switch workbenches.
export function useBrowserNavigationRequest(projectId: string, callbacks: {
  onStart: (request: BrowserNavigationRequest) => void
  onComplete: (request: BrowserNavigationRequest, session: BrowserSession) => void
}) {
  const location = useLocation(), navigate = useNavigate()
  const handlers = useRef({ projectId, ...callbacks }), handled = useRef<string>(), mounted = useRef(false)
  const sequence = useRef(0)
  const [pending, setPending] = useState<BrowserNavigationRequest | null>(null)
  const [error, setError] = useState<(BrowserNavigationRequest & { message: string }) | null>(null)
  handlers.current = { projectId, ...callbacks }
  useEffect(() => { mounted.current = true; return () => { mounted.current = false } }, [])
  useEffect(() => {
    const request = location.state?.browserNavigation as BrowserNavigationRequest | undefined
    if (!request || request.projectId !== projectId || typeof request.sessionId !== 'string' || !request.sessionId || typeof request.url !== 'string' || !/^https?:\/\//i.test(request.url) || handled.current === location.key) return
    handled.current = location.key
    const generation = ++sequence.current
    setPending(request); setError(null)
    handlers.current.onStart(request)
    const state = { ...location.state }; delete state.browserNavigation
    navigate(location.pathname + location.search + location.hash, { replace: true, state })
    void api.navigateBrowser(projectId, request.sessionId, request.url).then(session => {
      if (mounted.current && handlers.current.projectId === projectId && sequence.current === generation) { setPending(null); handlers.current.onComplete(request, session) }
    }).catch(error => {
      if (mounted.current && handlers.current.projectId === projectId && sequence.current === generation) {
        setPending(null); setError({ ...request, message: error instanceof Error ? error.message : String(error) })
      }
    })
  }, [projectId, location.key, location.state, location.pathname, location.search, location.hash, navigate])
  return { pending: pending?.projectId === projectId ? pending : null, error: error?.projectId === projectId ? error : null, clear: () => { sequence.current++; setPending(null); setError(null) } }
}
