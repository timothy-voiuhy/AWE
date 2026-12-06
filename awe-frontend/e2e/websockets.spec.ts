import { expect, test, type Page, type WebSocketRoute } from '@playwright/test'

const firstUrl = 'ws://example.test:8080/socket?room=one&token=fixture'
const secondUrl = 'wss://example.test:9443/secure?room=two'
const payload = '{"message":"hello"}'
const connections = [
  { id: 'first', url: firstUrl, host: 'example.test', path: '/socket?room=one&token=fixture', frame_count: 120, opened_at: '2026-11-30T10:00:00Z', closed_at: null },
  { id: 'second', url: secondUrl, host: 'example.test', path: '/secure?room=two', frame_count: 1, opened_at: '2026-11-30T11:00:00Z', closed_at: null },
  { id: 'legacy', host: 'older.test', path: '/socket', frame_count: 0, opened_at: '2026-11-29T11:00:00Z', closed_at: null },
]
async function fixtures(page: Page) {
  await page.route('**/api/v1/**', route => {
    const path = new URL(route.request().url()).pathname.replace('/api/v1', '')
    const project = { id: 'sockets', name: 'Socket fixture', target: 'https://example.test', created_at: connections[0].opened_at }
    if (path === '/auth/setup-status') return route.fulfill({ json: { configured: true } })
    if (path === '/auth/session') return route.fulfill({ json: { username: 'fixture', csrf_token: 'fixture' } })
    if (path === '/projects') return route.fulfill({ json: [project] })
    if (path === '/projects/sockets') return route.fulfill({ json: project })
    if (path.endsWith('/websockets')) return route.fulfill({ json: connections })
    if (path.endsWith('/frames')) {
      const id = path.split('/').at(-2)
      const frames = id === 'legacy' ? [] : Array.from({ length: id === 'first' ? 120 : 1 }, (_, index) => ({ id: `${id}-${index}`, conn_id: id, direction: index % 2 ? 'server_to_client' : 'client_to_server', opcode_name: index === 1 ? 'binary' : 'text', payload_text: index === 1 ? '0001ff' : payload, payload_len: index === 1 ? 3 : payload.length, timestamp: '2026-11-30T10:00:00Z' }))
      return route.fulfill({ json: frames })
    }
    return route.fulfill({ json: [] })
  })
  await page.goto('/projects/sockets/websockets')
}

test('captured connections populate exact URLs and many frames stay compact until opened', async ({ page }, testInfo) => {
  let networkConnections = 0
  await page.routeWebSocket(/wss?:\/\/example\.test/, () => { networkConnections++ })
  await fixtures(page)
  const choices = page.locator('.ws-connections > button')
  await choices.nth(0).click()
  await expect(page.getByLabel('WebSocket URL', { exact: true })).toHaveValue(firstUrl)
  await expect(page.locator('.ws-frame')).toHaveCount(120)
  await expect(page.locator('.ws-frame[open]')).toHaveCount(0)
  await expect(page.locator('.ws-frame .http-message')).toHaveCount(0)
  expect((await page.locator('.ws-frame').first().boundingBox())!.height).toBeLessThan(60)
  expect(networkConnections).toBe(0)
  await page.screenshot({ path: testInfo.outputPath('collapsed-frames.png') })
  await page.getByRole('button', { name: 'Sent text frame 1', exact: true }).click()
  await expect(page.locator('.ws-frame .http-message')).toHaveCount(1)
  await expect(page.getByRole('region', { name: 'WebSocket payload viewer', exact: true }).getByRole('button', { name: 'Pretty', exact: true })).toHaveAttribute('aria-pressed', 'true')
  await page.waitForResponse(response => new URL(response.url()).pathname.endsWith('/first/frames'))
  await expect(page.locator('.ws-frame[open]')).toHaveCount(1)
  await page.getByRole('button', { name: 'Use payload', exact: true }).click()
  await expect(page.getByLabel('WebSocket message payload')).toHaveValue(payload)
  await page.getByRole('button', { name: 'Collapse all', exact: true }).click()
  await expect(page.locator('.ws-frame .http-message')).toHaveCount(0)
  await page.getByRole('button', { name: 'Received binary frame 2', exact: true }).click()
  await page.getByRole('button', { name: 'Use payload', exact: true }).click()
  await expect(page.getByLabel('WebSocket message payload')).toHaveValue('0001ff')
  await expect(page.getByLabel('Send binary (hex)')).toBeChecked()
  await choices.nth(1).click()
  await expect(page.getByLabel('WebSocket URL', { exact: true })).toHaveValue(secondUrl)
  await expect(page.getByLabel('WebSocket message payload')).toHaveValue('')
  await expect(page.locator('.ws-frame[open]')).toHaveCount(0)
  await choices.nth(2).click()
  await expect(page.getByLabel('WebSocket URL', { exact: true })).toHaveValue('wss://older.test/socket')
  await expect(page.getByText(/older capture has no saved scheme or port/)).toBeVisible()
})

test('manual text and binary sessions use the selected endpoint and retain frames after disconnect', async ({ page }) => {
  const sockets: WebSocketRoute[] = []
  const targets: string[] = []
  await page.routeWebSocket(/\/api\/v1\/projects\/sockets\/websockets\/live$/, socket => {
    sockets.push(socket)
    let ready = false
    socket.onMessage(message => {
      if (!ready) { targets.push(JSON.parse(String(message)).url); ready = true; socket.send(JSON.stringify({ type: 'ready' })) }
      else socket.send(message)
    })
  })
  await fixtures(page)
  await page.locator('.ws-connections > button').nth(0).click()
  await page.getByRole('button', { name: 'Sent text frame 1', exact: true }).click()
  await page.getByRole('button', { name: 'Use payload', exact: true }).click()
  await page.getByRole('button', { name: 'Connect', exact: true }).click()
  await expect(page.getByRole('status')).toHaveText('Connected')
  expect(targets[0]).toBe(firstUrl)
  await expect(page.getByLabel('WebSocket URL', { exact: true })).toBeDisabled()
  await page.getByRole('button', { name: '▶ Send Text', exact: true }).click()
  await expect(page.locator('.ws-frame')).toHaveCount(2)
  await page.getByRole('button', { name: 'Disconnect', exact: true }).click()
  await expect(page.getByRole('status')).toHaveText('Disconnected')
  await expect(page.locator('.ws-frame')).toHaveCount(2)
  await page.waitForResponse(response => new URL(response.url()).pathname.endsWith('/first/frames'))
  await expect(page.locator('.ws-frame')).toHaveCount(2)
  await page.locator('.ws-connections > button').nth(1).click()
  await page.getByRole('button', { name: 'Connect', exact: true }).click()
  await expect(page.getByRole('status')).toHaveText('Connected')
  expect(targets[1]).toBe(secondUrl)
  await page.getByLabel('Send binary (hex)').check()
  await page.getByLabel('WebSocket message payload').fill('00 01 ff')
  await page.getByRole('button', { name: '▶ Send Binary', exact: true }).click()
  await expect(page.locator('.ws-frame')).toHaveCount(2)
  await expect(page.locator('.ws-frame-preview').last()).toHaveText('0001ff')
  await sockets[1].close({ code: 1000, reason: 'fixture complete' })
  await expect(page.getByRole('status')).toHaveText('Disconnected')
  await expect(page.locator('.ws-frame')).toHaveCount(2)
})
