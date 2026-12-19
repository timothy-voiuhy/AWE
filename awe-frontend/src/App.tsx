import { Navigate, NavLink, Route, Routes, useLocation, useNavigate, useParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { lazy, Suspense, useRef, useState, type TouchEvent } from 'react'
import { RouteContent } from './features/navigation/RouteContent'
import { NavigationOwner } from './features/navigation/useNavigationState'
import { Spinner } from './components/Spinner'
import { NavActivityIndicator, type NavActivityKind } from './features/navigation/NavActivityIndicator'

import { api } from './api/client'
import { saveSettings, useAppSettings } from './features/settings/preferences'
import { projectNavigationState } from './hooks/projectNavigation'
import { useNavigationProject } from './hooks/useNavigationProject'
import { LoginPage } from './features/auth/LoginPage'
import { SetupPage } from './features/auth/SetupPage'
import { ProjectList } from './features/projects/ProjectList'
import { ProjectWorkspace } from './features/projects/ProjectWorkspace'
import { GraphqlPage } from './features/utilities/GraphqlPage'
import { JwtPage } from './features/utilities/JwtPage'
import { HttpHistoryPage, SiteMapPage } from './features/proxy/TrafficPages'
import { NetworkLogsPage } from './features/network/NetworkLogsPage'
import { NetworkTransformsPage } from './features/network/NetworkTransformsPage'
import { NetworkEvidencePage } from './features/network/NetworkEvidencePage'
import { RepeaterPage } from './features/testing/RepeaterPage'
import { SettingsPage } from './features/operations/OperationsPages'
import { InterceptPage, WebSocketsPage } from './features/testing/SecurityTestingPages'
import { SSEPage } from './features/testing/SSEPage'
import { IntruderPage } from './features/testing/IntruderPage'
import { GlobalVaultPage } from './features/operations/GlobalVaultPage'
import { AIPage } from './features/ai/AIPage'
import { StreamingAIPage } from './features/ai/StreamingAIPage'
import { ResultsPage } from './features/results/ResultsPage'
import { ReportPage } from './features/reports/ReportPage'
import { TerminalConfigPage } from './features/terminal/TerminalConfigPage'
import { DockerManagerPage } from './features/operations/DockerManagerPage'
import { DatabasePage } from './features/operations/DatabasePage'
import { DocsPage } from './features/docs/DocsPage'
import { RunWorkspace } from './features/operations/RunWorkspace'

// Heavy, single-use routes are code-split so their deps (novnc, xterm,
// cytoscape) stay out of the main bundle until the route is visited.
const AppSettingsPage = lazy(() => import('./features/settings/SettingsPage').then(m => ({ default: m.SettingsPage })))
const CrawlerPage = lazy(() => import('./features/crawler/CrawlerPage').then(m => ({ default: m.CrawlerPage })))
const StaticAnalysisPage = lazy(() => import('./features/static-analysis/StaticAnalysisPage').then(m => ({ default: m.StaticAnalysisPage })))
const CollaboratorPage = lazy(() => import('./features/collaborator/CollaboratorPage').then(m => ({ default: m.CollaboratorPage })))
const ProxyPage = lazy(() => import('./features/proxy/ProxyPage'))
const ComparerPage = lazy(() => import('./features/utilities/ComparerPage').then(m => ({ default: m.ComparerPage })))
const DecoderPage = lazy(() => import('./features/utilities/DecoderPage').then(m => ({ default: m.DecoderPage })))
const BrowserPage = lazy(() => import('./features/browser/BrowserPage').then(m => ({ default: m.BrowserPage })))
const TerminalPage = lazy(() => import('./features/terminal/TerminalPage').then(m => ({ default: m.TerminalPage })))
const SessionWorkspace = lazy(() => import('./features/terminal/SessionWorkspace').then(m => ({ default: m.SessionWorkspace })))
const NetworkGraphPage = lazy(() => import('./features/network/NetworkGraphPage').then(m => ({ default: m.NetworkGraphPage })))
const ServiceNetworksPage = lazy(() => import('./features/network/ServiceNetworksPage').then(m => ({ default: m.ServiceNetworksPage })))
const ModelsPage = lazy(() => import('./features/models/ModelsPage').then(m => ({ default: m.ModelsPage })))
const CoveragePage = lazy(() => import('./features/network/CoveragePage').then(m => ({ default: m.CoveragePage })))
const McpPage = lazy(() => import('./features/integrations/McpPage').then(m => ({ default: m.McpPage })))

type WorkspaceNavItem = {
  path: string
  label: string
  glyph: string
  icon?: string
  children?: WorkspaceNavItem[]
  activity?: NavActivityKind
}

const workspaceNav = [
  { path: '', label: 'Overview', glyph: '⌂', icon: '/assets/icons/target.png' },
  { path: '/models', label: 'Models', glyph: '◇' },
  { path: '/browser', label: 'Browser', glyph: '◉', icon: '/assets/icons/browser.png' },
  { path: '/transforms', label: 'Transforms', glyph: '⚡', icon: '/assets/icons/transforms.png' },
  { path: '/ai', label: 'AI Chat', glyph: '✦' },
  { path: '/terminal', label: 'Terminal', glyph: '>_' },
  { path: '/results', label: 'Results', glyph: '◈', icon: '/assets/icons/results.png' },
  { path: '/reports', label: 'Reports', glyph: '▧', icon: '/assets/icons/notes.png' },
  { path: '/history', label: 'History', glyph: '⊟', icon: '/assets/icons/http.png' },
  { path: '/crawler', label: 'Crawler', glyph: '⌘' },
  { path: '/static-analysis', label: 'Static analysis', glyph: '⌕', activity: 'static-analysis' },
  { path: '/collaborator', label: 'Collaborator', glyph: '⇥', activity: 'collaborator' },
  { path: '/sitemap', label: 'Site Map', glyph: '◫', icon: '/assets/icons/sitemap.png' },
  { path: '/network', label: 'Network', glyph: '⊗', icon: '/assets/icons/network.png', children: [
    { path: '/network/services', label: 'Service networks', glyph: '◇' },
    { path: '/runs', label: 'Tool runs', glyph: '▤', icon: '/assets/icons/docker.png' },
    { path: '/network/logs', label: 'Logs', glyph: '▤', icon: '/assets/icons/http.png' },
    { path: '/network/evidence', label: 'Evidence', glyph: '◈', icon: '/assets/icons/results.png' },
    { path: '/network/docs', label: 'Docs', glyph: '?', icon: '/assets/icons/notes.png' },
  ] },
  { path: '/repeater', label: 'Repeater', glyph: '↻', icon: '/assets/icons/repeater.png' },
  { path: '/intruder', label: 'Intruder', glyph: '⚡', icon: '/assets/icons/intruder.png' },
  { path: '/intercept', label: 'Intercept', glyph: '⏸', icon: '/assets/icons/intercept.png' },
  { path: '/websockets', label: 'WebSockets', glyph: '⇆', icon: '/assets/icons/websocket.png', activity: 'websockets' },
  { path: '/sse', label: 'SSE', glyph: '⇢', activity: 'sse' },
  { path: '/jwt', label: 'JWT', glyph: '⚿', icon: '/assets/icons/jwt.png' },
  { path: '/graphql', label: 'GraphQL', glyph: '⬡', icon: '/assets/icons/graphql.png' },
  { path: '/vault', label: 'Vault', glyph: '⛁', icon: '/assets/icons/notes.png' },
  { path: '/settings', label: 'Project settings', glyph: '⚙', icon: '/assets/icons/settings-512.png' },
] satisfies WorkspaceNavItem[]

function LegacyTransformsRedirect() {
  const { projectId } = useParams()
  const location = useLocation()
  return <Navigate to={`/projects/${projectId}/transforms${location.search}${location.hash}`} state={location.state} replace />
}

function LegacyGraphToolsRedirect() {
  const { projectId } = useParams()
  return <Navigate to={`/projects/${projectId}/transforms?view=tools`} replace />
}

function LegacyDockerRedirect() {
  const { projectId = '' } = useParams()
  const { search } = useLocation()
  const query = new URLSearchParams(search)
  query.set('project', projectId)
  return <Navigate to={`/docker?${query}`} replace />
}

function LegacyComparerRedirect() {
  const location = useLocation()
  const { projectId } = useParams()
  return <Navigate to={`/comparer${location.search}${location.hash}`} state={{ ...(location.state && typeof location.state === 'object' ? location.state : {}), ...projectNavigationState(projectId) }} replace />
}

export function App() {
  const [sidebarOpen, setSidebarOpen] = useState(false)
  const preferences = useAppSettings()
  const sidebarCollapsed = preferences.workspace.sidebarCollapsed
  function setSidebarCollapsed() { void saveSettings({ ...preferences, workspace: { ...preferences.workspace, sidebarCollapsed: !sidebarCollapsed } }).catch(() => {}) }
  const swipeStart = useRef<{ x: number; y: number } | null>(null)
  const queryClient = useQueryClient()
  const location = useLocation()
  const navigate = useNavigate()
  const [projectId, clearProject] = useNavigationProject(location.pathname, location.state)
  const setupStatus = useQuery({ queryKey: ['auth', 'setup-status'], queryFn: api.getSetupStatus, retry: false })
  const session = useQuery({ queryKey: ['auth', 'session'], queryFn: api.getSession, retry: false })
  const logout = useMutation({
    mutationFn: api.logout,
    onSettled: () => {
      clearProject()
      navigate('/projects', { replace: true, state: null })
      queryClient.clear()
      void queryClient.invalidateQueries({ queryKey: ['auth', 'session'] })
    },
  })

  function startSidebarSwipe(event: TouchEvent<HTMLDivElement>) {
    const touch = event.touches[0]
    if (!sidebarOpen && touch) {
      swipeStart.current = { x: touch.clientX, y: touch.clientY }
    }
  }

  function continueSidebarSwipe(event: TouchEvent<HTMLDivElement>) {
    const start = swipeStart.current
    const touch = event.touches[0]
    if (!start || !touch) return

    const horizontalDistance = touch.clientX - start.x
    const verticalDistance = Math.abs(touch.clientY - start.y)
    if (horizontalDistance >= 45 && horizontalDistance > verticalDistance * 1.25) {
      event.preventDefault()
      swipeStart.current = null
      setSidebarOpen(true)
    }
  }

  if (setupStatus.isPending || session.isPending) return <main className="login-page"><p className="muted">Checking session…</p></main>
  if (setupStatus.data && !setupStatus.data.configured) return <SetupPage />
  if (session.isError) return <LoginPage />

  return (
    <NavigationOwner.Provider value={session.data?.username || ''}><div className={`app-shell ${sidebarCollapsed ? 'shell-collapsed' : ''}`}>
      {!sidebarOpen && <div
        className="sidebar-swipe-zone"
        aria-hidden="true"
        onTouchStart={startSidebarSwipe}
        onTouchMove={continueSidebarSwipe}
        onTouchEnd={() => { swipeStart.current = null }}
        onTouchCancel={() => { swipeStart.current = null }}
      />}
      {!sidebarOpen && <button className="sidebar-menu-button" type="button" aria-label="Open navigation sidebar" onClick={() => setSidebarOpen(true)}>☰</button>}
      {sidebarOpen && <button className="sidebar-scrim" onClick={() => setSidebarOpen(false)} />}
      <aside className={`sidebar ${sidebarOpen ? 'sidebar-open' : ''} ${sidebarCollapsed ? 'sidebar-collapsed' : ''}`}>
        <div className="brand"><span>AW</span><strong>AWE</strong><button className="sidebar-toggle" aria-label={sidebarCollapsed ? 'Expand navigation sidebar' : 'Collapse navigation sidebar'} onClick={setSidebarCollapsed}>{sidebarCollapsed ? '›' : '‹'}</button><button className="mobile-close" onClick={() => setSidebarOpen(false)}>×</button></div>
        <nav className="primary-nav">
          <NavLink onClick={() => setSidebarOpen(false)} title="Projects" end className={({ isActive }) => isActive ? 'active' : ''} to="/projects"><img src="/assets/icons/target.png" alt="" /><em>Projects</em></NavLink>
          <NavLink onClick={() => setSidebarOpen(false)} title="Proxy" className={({ isActive }) => isActive ? 'active' : ''} to="/proxy"><span aria-hidden="true">⇄</span><em>Proxy</em></NavLink>
          <NavLink onClick={() => setSidebarOpen(false)} title="Decoder" className={({ isActive }) => isActive ? 'active' : ''} to="/decoder" state={projectNavigationState(projectId)}><img src="/assets/icons/encoding.png" alt="" /><em>Decoder</em></NavLink>
          <NavLink onClick={() => setSidebarOpen(false)} title="Comparer" className={({ isActive }) => isActive ? 'active' : ''} to="/comparer" state={projectNavigationState(projectId)}><img src="/assets/icons/comparer.png" alt="" /><em>Comparer</em></NavLink>
          <NavLink onClick={() => setSidebarOpen(false)} title="Vault" className={({ isActive }) => isActive ? 'active' : ''} to="/vault"><img src="/assets/icons/notes.png" alt="" /><em>Vault</em></NavLink>
          <NavLink onClick={() => setSidebarOpen(false)} title="Database" className={({ isActive }) => isActive ? 'active' : ''} to="/database"><span aria-hidden="true">▦</span><em>Database</em></NavLink>
          <NavLink onClick={() => setSidebarOpen(false)} title="Docker" className={({ isActive }) => isActive ? 'active' : ''} to="/docker"><img src="/assets/icons/docker.png" alt="" /><em>Docker</em></NavLink>
          <NavLink onClick={() => setSidebarOpen(false)} title="Settings" className={({ isActive }) => isActive ? 'active' : ''} to="/settings"><img src="/assets/icons/settings-512.png" alt="" /><em>Settings</em></NavLink>
          <NavLink onClick={() => setSidebarOpen(false)} title="MCP & agents" className={({ isActive }) => isActive ? 'active' : ''} to="/integrations"><span aria-hidden="true">⌘</span><em>MCP & agents</em></NavLink>
          {projectId && <div className="workspace-nav"><small>Workspace</small>{workspaceNav.map((item) => <div className={item.children ? 'nav-group' : undefined} key={item.label}><NavLink onClick={() => setSidebarOpen(false)} title={item.label} aria-label={item.label} aria-describedby={item.activity ? `nav-activity-${item.activity}-${projectId}` : undefined} end={!item.path} className={({ isActive }) => isActive ? 'active' : ''} to={`/projects/${projectId}${item.path}`}>{item.activity && <NavActivityIndicator projectId={projectId} kind={item.activity} />}{item.icon ? <img src={item.icon} alt="" /> : <span>{item.glyph}</span>}<em>{item.label}</em></NavLink>{item.children && <div className="nav-children">{item.children.map((child) => <NavLink onClick={() => setSidebarOpen(false)} title={child.label} className={({ isActive }) => isActive ? 'active' : ''} to={`/projects/${projectId}${child.path}`} key={child.label}>{child.icon ? <img src={child.icon} alt="" /> : <span>{child.glyph}</span>}<em>{child.label}</em></NavLink>)}</div>}</div>)}</div>}
        </nav>
        <button className="logout-button" title="Sign out" onClick={() => logout.mutate()}><span>⇥</span><em>Sign out</em></button>
        <small>Attack Workspace Environment</small>
      </aside>
      <RouteContent key={location.pathname} route={location.pathname} restore={!new URLSearchParams(location.search).has('reveal') && !location.state?.revealRequest}>
      <Suspense fallback={<div className="route-loading"><Spinner label="Loading…" /></div>}>
      <Routes>
        <Route path="/integrations" element={<McpPage />} />
        <Route path="/settings/*" element={<AppSettingsPage />} />
        <Route path="/projects" element={<ProjectList />} />
        <Route path="/projects/:projectId" element={<ProjectWorkspace />} />
        <Route path="/projects/:projectId/browser" element={<BrowserPage />} />
        <Route path="/projects/:projectId/pipeline" element={<LegacyTransformsRedirect />} />
        <Route path="/projects/:projectId/ai" element={<StreamingAIPage />} />
        <Route path="/projects/:projectId/terminal" element={<TerminalPage />} />
        <Route path="/projects/:projectId/terminal/sessions" element={<SessionWorkspace />} />
        <Route path="/projects/:projectId/runs" element={<RunWorkspace />} />
        <Route path="/projects/:projectId/runs/:runId" element={<RunWorkspace />} />
        <Route path="/projects/:projectId/results" element={<ResultsPage />} />
        <Route path="/projects/:projectId/reports" element={<ReportPage />} />
        <Route path="/projects/:projectId/terminal/config" element={<TerminalConfigPage />} />
        <Route path="/projects/:projectId/decoder" element={<DecoderPage />} />
        <Route path="/projects/:projectId/comparer" element={<LegacyComparerRedirect />} />
        <Route path="/projects/:projectId/jwt" element={<JwtPage />} />
        <Route path="/projects/:projectId/graphql" element={<GraphqlPage />} />
        <Route path="/projects/:projectId/history" element={<HttpHistoryPage />} />
        <Route path="/projects/:projectId/models" element={<ModelsPage />} />
        <Route path="/projects/:projectId/crawler" element={<CrawlerPage />} />
        <Route path="/projects/:projectId/static-analysis" element={<StaticAnalysisPage />} />
        <Route path="/projects/:projectId/collaborator" element={<CollaboratorPage />} />
        <Route path="/projects/:projectId/sitemap" element={<SiteMapPage />} />
        <Route path="/projects/:projectId/network" element={<NetworkGraphPage />} />
        <Route path="/projects/:projectId/network/services" element={<ServiceNetworksPage />} />
        <Route path="/projects/:projectId/transforms" element={<NetworkTransformsPage />} />
        <Route path="/projects/:projectId/network/transforms" element={<LegacyTransformsRedirect />} />
        <Route path="/projects/:projectId/network/coverage" element={<CoveragePage />} />
        <Route path="/projects/:projectId/network/tools" element={<LegacyGraphToolsRedirect />} />
        <Route path="/projects/:projectId/network/logs" element={<NetworkLogsPage />} />
        <Route path="/projects/:projectId/network/evidence" element={<NetworkEvidencePage />} />
        <Route path="/projects/:projectId/network/docs" element={<DocsPage />} />
        <Route path="/projects/:projectId/graph-tools" element={<LegacyGraphToolsRedirect />} />
        <Route path="/projects/:projectId/repeater" element={<RepeaterPage />} />
        <Route path="/projects/:projectId/intruder" element={<IntruderPage />} />
        <Route path="/projects/:projectId/intercept" element={<InterceptPage />} />
        <Route path="/projects/:projectId/sse" element={<SSEPage />} />
        <Route path="/projects/:projectId/websockets" element={<WebSocketsPage />} />
        <Route path="/projects/:projectId/docker" element={<LegacyDockerRedirect />} />
        <Route path="/projects/:projectId/vault" element={<GlobalVaultPage />} />
        <Route path="/proxy" element={<ProxyPage />} />
        <Route path="/comparer" element={<ComparerPage />} />
        <Route path="/decoder" element={<DecoderPage />} />
        <Route path="/jwt" element={<JwtPage />} />
        <Route path="/vault" element={<GlobalVaultPage />} />
        <Route path="/database" element={<DatabasePage />} />
        <Route path="/docker" element={<DockerManagerPage />} />
        <Route path="/projects/:projectId/settings" element={<SettingsPage />} />
        <Route path="*" element={<Navigate to="/projects" replace />} />
      </Routes>
      </Suspense>
      </RouteContent>
    </div></NavigationOwner.Provider>
  )
}
