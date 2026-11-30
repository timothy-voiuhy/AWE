import { expect, it } from 'vitest'
import { capturedWebSocketUrl, isSentFrame } from '../src/features/testing/websocketState'
import type { WebSocketConnection } from '../src/api/client'

const connection: WebSocketConnection = { id: 'one', host: 'example.test', path: '/socket?room=one', opened_at: '', closed_at: null, frame_count: 0 }
it('distinguishes proxy arrow directions and manual session directions', () => {
  for (const direction of ['↑', 'client_to_server', 'outbound']) expect(isSentFrame(direction)).toBe(true)
  for (const direction of ['↓', 'server_to_client', 'inbound']) expect(isSentFrame(direction)).toBe(false)
})
it('preserves captured WebSocket schemes, ports, IPv6, and query strings', () => {
  for (const url of ['ws://example.test:8080/socket?room=one', 'wss://example.test:9443/socket?room=two', 'ws://[::1]:4000/socket?room=one']) expect(capturedWebSocketUrl({ ...connection, url }, 'https://different.test')).toBe(url)
})
it('supports older records using the project scheme without treating unrelated protocols as a WebSocket URL', () => {
  expect(capturedWebSocketUrl(connection, 'http://example.test')).toBe('ws://example.test/socket?room=one')
  expect(capturedWebSocketUrl(connection, 'https://example.test')).toBe('wss://example.test/socket?room=one')
  expect(capturedWebSocketUrl({ ...connection, url: 'file:///etc/passwd' }, 'https://example.test')).toBe('wss://example.test/socket?room=one')
})
