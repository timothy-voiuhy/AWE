import React from 'react'
import ReactDOM from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { BrowserRouter } from 'react-router-dom'

import './styles.css'
import './workspace-theme.css'
import './features/settings/preferences.css'
import { initializeSettings } from './features/settings/preferences'
import { App } from './App'
import { SelectionActionsProvider } from './features/selection/SelectionActionsProvider'

// The modeling canvas loads its fonts from this installation, including offline desktops.
Object.assign(window, { EXCALIDRAW_ASSET_PATH: '/vendor/excalidraw/' })

const queryClient = new QueryClient({
  defaultOptions: { queries: { staleTime: 10_000, retry: 1 } },
})

if (!window.aweDesktop && 'serviceWorker' in navigator && import.meta.env.PROD) {
  window.addEventListener('load', () => {
    // A new URL bypasses edge caches of the previous worker during migration.
    navigator.serviceWorker.register('/sw.js?v=2', { updateViaCache: 'none' }).catch(() => {})
  })
}

async function renderApplication() {
  try { await initializeSettings() } catch {
    const root = document.getElementById('root')!
    root.textContent = 'AWE preferences could not be loaded. Reload to try again.'
    const retry = document.createElement('button'); retry.textContent = 'Reload AWE'; retry.onclick = () => location.reload(); root.appendChild(retry)
    return
  }
ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <QueryClientProvider client={queryClient}>
      <BrowserRouter><SelectionActionsProvider><App /></SelectionActionsProvider></BrowserRouter>
    </QueryClientProvider>
  </React.StrictMode>,
)

}
void renderApplication()
