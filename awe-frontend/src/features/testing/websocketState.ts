import type { WebSocketConnection } from '../../api/client'

export function isSentFrame(direction: string) {
  return direction === '↑' || direction === 'client_to_server' || direction === 'outbound'
}

export function capturedWebSocketUrl(connection: WebSocketConnection, projectTarget = '') {
  if (connection.url) {
    try { const url = new URL(connection.url); if (['ws:', 'wss:'].includes(url.protocol)) return url.href } catch { /* Older captures may not have a URL. */ }
  }
  // Legacy records contain only host/path. Use the project scheme as a
  // starting point, leaving the populated address editable before connecting.
  let secure = true
  try { secure = !['http:', 'ws:'].includes(new URL(projectTarget).protocol) } catch { /* Default to TLS when the project has no URL scheme. */ }
  const path = connection.path.startsWith('/') ? connection.path : `/${connection.path}`
  const host = connection.host.split(':').length > 2 && !connection.host.startsWith('[') ? `[${connection.host}]` : connection.host
  return `${secure ? 'wss' : 'ws'}://${host}${path}`
}
