import { expect, test, type Page } from '@playwright/test'
import { readFile } from 'node:fs/promises'

const encoded = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
const token = `${encoded({ alg: 'HS256', typ: 'JWT' })}.${encoded({ sub: 'message-user', iss: 'fixture', exp: 1900000000 })}.${Buffer.from('signature').toString('base64url')}`
const rawBody = '{"id":900719925474099312345,"name":"研究者","ok":true}'
const request = { method: 'POST', url: 'https://example.test/api', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: rawBody }
const response = { status_code: 200, reason: 'OK', headers: { 'Content-Type': 'application/json', 'X-Fixture': 'kept' }, body: rawBody, elapsed_ms: 8, body_truncated: false }
const entry = { id: 'capture', host: 'example.test', path: '/api', method: 'POST', status_code: 200, timestamp: '2026-11-30T10:00:00Z', tool_source: null, request, response }
const project = { id: 'messages', name: 'Message fixture', target: 'https://example.test', created_at: '2026-11-30T00:00:00Z' }

async function fixtures(page: Page) {
  const sent: Array<{ body: string; headers: Record<string, string> }> = []
  await page.route('**/api/v1/**', route => {
    const path = new URL(route.request().url()).pathname.replace('/api/v1', '')
    if (path.endsWith('/repeater/send')) { sent.push(route.request().postDataJSON()); return route.fulfill({ json: response }) }
    const json = path === '/auth/setup-status' ? { configured: true } : path === '/auth/session' ? { username: 'fixture', csrf_token: 'fixture' }
      : path === '/projects' ? [project] : path === '/projects/messages' ? project : path.endsWith('/scope') ? { entries: [], include_subdomains: true }
      : path.endsWith('/traffic') ? [entry] : path.includes('/traffic/') ? entry
      : path.endsWith('/intruder/jobs') ? [{ id: 'job', status: 'completed', completed: 1, total: 1, created_at: entry.timestamp, results: [{ sequence: 1, payload: 'one', status_code: 200, length: 10, elapsed_ms: 8, error: '', request_method: 'POST', request_url: request.url, request_headers: request.headers, request_body: rawBody, response_headers: { 'Content-Type': 'application/xml' }, response_body: '<root><one>1</one><two>2</two></root>' }] }]
      : []
    return route.fulfill({ json })
  })
  return sent
}
const viewer = (page: Page, name: string) => page.getByRole('region', { name: `${name} viewer`, exact: true })

test('history defaults to body-only pretty formatting, preserves raw exports, and offers shared tools', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write'])
  await fixtures(page)
  await page.goto('/projects/messages/history')
  const message = viewer(page, 'Request')
  await expect(message.getByRole('button', { name: 'Pretty', exact: true })).toHaveAttribute('aria-pressed', 'true')
  await expect(message.locator('.cm-content')).toContainText('900719925474099312345')
  await expect(message.locator('.http-header-name').filter({ hasText: 'Authorization' })).toBeVisible()
  const keyColor = await message.locator('.http-header-name').first().evaluate(node => getComputedStyle(node).color)
  expect(await message.locator('.http-header-value').first().evaluate(node => getComputedStyle(node).color)).not.toBe(keyColor)
  await expect(message.locator('.cm-content')).toContainText('POST https://example.test/api HTTP/1.1')
  await message.getByRole('button', { name: 'Raw', exact: true }).click()
  await expect(message.locator('.cm-content')).toContainText(rawBody)
  await message.getByRole('button', { name: 'Wrap', exact: true }).click()
  await expect(message.getByRole('button', { name: 'Wrap', exact: true })).toHaveAttribute('aria-pressed', 'false')
  await message.getByRole('button', { name: 'Find', exact: true }).click()
  await expect(message.locator('.cm-search')).toBeVisible()
  await message.locator('.cm-search input[name="search"]').fill('Authorization')
  await message.locator('.cm-search input[name="search"]').press('Enter')
  await expect(message.locator('.cm-searchMatch').first()).toBeVisible()
  await message.getByLabel('Request options', { exact: true }).click()
  await page.getByRole('button', { name: 'Copy raw message', exact: true }).click()
  const raw = await page.evaluate(() => navigator.clipboard.readText())
  expect(raw).toBe(`POST ${request.url} HTTP/1.1\nAuthorization: Bearer ${token}\nContent-Type: application/json\n\n${rawBody}`)
  await message.getByLabel('Request options', { exact: true }).click()
  const downloaded = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Download raw message', exact: true }).click()
  const file = await downloaded
  expect(await readFile((await file.path())!, 'utf8')).toBe(raw)
})

test('JWT hover and context actions analyze the selected token without restoring unrelated cached claims', async ({ page }) => {
  await fixtures(page)
  await page.addInitScript(() => { localStorage.setItem('awe-jwt-header', '{"alg":"none"}'); localStorage.setItem('awe-jwt-payload', '{"sub":"stale"}') })
  await page.goto('/projects/messages/history')
  const message = viewer(page, 'Request'), marked = message.locator('.http-jwt-token').first()
  await marked.hover({ position: { x: 10, y: 6 } })
  await expect(page.locator('.http-jwt-tooltip')).toContainText('Subject: message-user')
  await expect(page.locator('.http-jwt-tooltip')).toContainText('signature not verified')
  await marked.click({ button: 'right', position: { x: 10, y: 6 } })
  await page.getByRole('menuitem', { name: 'Analyze JWT', exact: true }).click()
  await expect(page).toHaveURL(/\/jwt$/)
  await expect(page.getByLabel('JWT input token')).toHaveValue(token)
  await expect(page.getByLabel('JWT header JSON')).toHaveValue(/"alg": "HS256"/)
  await expect(page.getByLabel('JWT payload JSON')).toHaveValue(/"sub": "message-user"/)
  expect(page.url()).not.toContain(token)
})

test('sitemap and intruder use the same viewer and keep the saved request metadata', async ({ page }) => {
  await fixtures(page)
  await page.goto('/projects/messages/sitemap?request=capture&reveal=1')
  await expect(viewer(page, 'Request').getByRole('button', { name: 'Pretty', exact: true })).toHaveAttribute('aria-pressed', 'true')
  await page.goto('/projects/messages/intruder')
  const captured = viewer(page, 'Request')
  await expect(captured.locator('.cm-content')).toContainText('POST https://example.test/api HTTP/1.1')
  await expect(captured.locator('.cm-content')).toContainText('Authorization')
  await page.locator('.intruder-detail > header').getByRole('button', { name: 'response', exact: true }).click()
  const reply = viewer(page, 'Response')
  await expect(reply.getByRole('button', { name: 'Pretty', exact: true })).toHaveAttribute('aria-pressed', 'true')
  await expect(reply.getByLabel('Response body format')).toHaveValue('auto')
  await expect(reply.locator('.cm-line')).toHaveCount(7)
})

test('repeater pretty preview leaves the outgoing body unchanged until formatting is explicitly applied', async ({ page }) => {
  const sent = await fixtures(page)
  const initialRequest = { ...request, headers: { ...request.headers, 'Content-Length': String(Buffer.byteLength(rawBody)) } }
  await page.addInitScript(({ request }) => localStorage.setItem('awe-repeater-tabs-messages', JSON.stringify([{ ...request, id: 'draft', name: 'Fixture' }])), { request: initialRequest })
  await page.goto('/projects/messages/repeater')
  const body = viewer(page, 'Request body')
  await expect(body.getByRole('button', { name: 'Pretty', exact: true })).toHaveAttribute('aria-pressed', 'true')
  await expect(body.getByRole('button', { name: 'Apply formatted body', exact: true })).toBeVisible()
  await page.getByLabel('Send request', { exact: true }).click()
  await expect.poll(() => sent.length).toBe(1)
  expect(sent[0].body).toBe(rawBody)
  expect(sent[0].headers['Content-Length']).toBe(String(Buffer.byteLength(rawBody)))
  await expect(viewer(page, 'Response').getByRole('button', { name: 'Pretty', exact: true })).toHaveAttribute('aria-pressed', 'true')
  await body.getByRole('button', { name: 'Apply formatted body', exact: true }).click()
  await page.getByLabel('Send request', { exact: true }).click()
  await expect.poll(() => sent.length).toBe(2)
  expect(sent[1].body).toContain('\n')
  expect(sent[1].body).toContain('900719925474099312345')
  expect(sent[1].headers['Content-Length']).toBe(String(Buffer.byteLength(sent[1].body)))
  await body.getByRole('textbox', { name: 'Request body', exact: true }).click()
  await body.getByRole('textbox', { name: 'Request body', exact: true }).press('ControlOrMeta+a')
  await page.keyboard.insertText('{"changed":true}')
  await page.getByLabel('Send request', { exact: true }).click()
  await expect.poll(() => sent.length).toBe(3)
  expect(sent[2].body).toBe('{"changed":true}')
  await body.getByRole('textbox', { name: 'Request body', exact: true }).press('ControlOrMeta+z')
  await page.getByLabel('Send request', { exact: true }).click()
  await expect.poll(() => sent.length).toBe(4)
  expect(sent[3].body).toBe(sent[1].body)
  await page.setViewportSize({ width: 390, height: 844 })
  expect(await page.locator('main').evaluate(node => node.scrollWidth - node.clientWidth)).toBeLessThanOrEqual(1)
})

test('repeater sends edits from the full HTTP draft and keeps invalid header drafts editable', async ({ page }) => {
  const sent = await fixtures(page)
  await page.addInitScript(({ request }) => localStorage.setItem('awe-repeater-tabs-messages', JSON.stringify([{ ...request, id: 'draft', name: 'Fixture' }])), { request })
  await page.goto('/projects/messages/repeater')
  const headers = viewer(page, 'Request headers JSON')
  await headers.getByRole('button', { name: 'Raw', exact: true }).click()
  await headers.getByRole('textbox', { name: 'Request headers JSON', exact: true }).click()
  await headers.getByRole('textbox', { name: 'Request headers JSON', exact: true }).press('ControlOrMeta+a')
  await page.keyboard.insertText('{broken')
  await expect(headers.locator('.cm-content')).toContainText('{broken')
  await expect(page.getByText('Headers must be valid JSON', { exact: true })).toBeVisible()
  await headers.getByRole('textbox', { name: 'Request headers JSON', exact: true }).press('ControlOrMeta+a')
  await page.keyboard.insertText('{"Content-Type":"application/json","X-Edited":"kept"}')
  await page.locator('.repeater-pane > header').first().getByRole('button', { name: 'Message', exact: true }).click()
  const full = viewer(page, 'HTTP message')
  await full.getByRole('button', { name: 'Raw', exact: true }).click()
  await full.getByRole('textbox', { name: 'HTTP message', exact: true }).click()
  await full.getByRole('textbox', { name: 'HTTP message', exact: true }).press('ControlOrMeta+a')
  await page.keyboard.insertText('PUT /edited HTTP/1.1\nHost: example.test\nContent-Type: application/json\nX-Edited: raw\n\n{"raw":true}')
  await page.getByLabel('Send request', { exact: true }).click()
  await expect.poll(() => sent.length).toBe(1)
  expect(sent[0]).toMatchObject({ method: 'PUT', url: 'https://example.test/edited', headers: { 'X-Edited': 'raw' }, body: '{"raw":true}' })
})

test('intercept preserves UTF-8 bodies and websocket frames use the same pretty viewer', async ({ page }) => {
  await fixtures(page)
  let forwarded: { body_b64: string } | undefined
  await page.route('**/intercept/pending', route => route.fulfill({ json: forwarded ? [] : [{ id: 'pending', host: 'example.test', method: 'POST', url: request.url, headers: Object.entries(request.headers), body_b64: Buffer.from(rawBody).toString('base64') }] }))
  await page.route('**/intercept/pending/resolve', route => { forwarded = route.request().postDataJSON(); return route.fulfill({ status: 204 }) })
  await page.goto('/projects/messages/intercept')
  await page.locator('.intercept-queue > button').first().click()
  await expect(viewer(page, 'Request body').getByRole('button', { name: 'Pretty', exact: true })).toHaveAttribute('aria-pressed', 'true')
  await page.getByRole('button', { name: 'Forward', exact: true }).click()
  await expect.poll(() => forwarded?.body_b64).toBe(Buffer.from(rawBody).toString('base64'))
  await page.route('**/api/v1/projects/messages/websockets', route => route.fulfill({ json: [{ id: 'connection', host: 'example.test', path: '/socket', frame_count: 1, opened_at: entry.timestamp, closed_at: null }] }))
  await page.route('**/api/v1/projects/messages/websockets/connection/frames', route => route.fulfill({ json: [{ id: 'frame', conn_id: 'connection', direction: 'server_to_client', opcode_name: 'text', payload_len: rawBody.length, payload_text: rawBody, timestamp: entry.timestamp }] }))
  await page.goto('/projects/messages/websockets')
  await page.locator('.ws-connections > button').first().click()
  await page.getByRole('button', { name: 'Received text frame 1', exact: true }).click()
  await expect(viewer(page, 'WebSocket payload').getByRole('button', { name: 'Pretty', exact: true })).toHaveAttribute('aria-pressed', 'true')
})

test('HTML is formatted and highlighted as source without executing captured markup', async ({ page }) => {
  await fixtures(page)
  const html = '<!doctype html><html><body><script>window.__aweCapturedScript=true</script><div>captured HTML</div></body></html>'
  await page.route('**/traffic/capture', route => route.fulfill({ json: { ...entry, response: { ...response, headers: { 'Content-Type': 'text/html' }, body: html } } }))
  await page.goto('/projects/messages/history')
  await page.locator('.history-detail-tabs').getByRole('button', { name: 'response', exact: true }).click()
  const reply = viewer(page, 'Response')
  await expect(reply.getByRole('button', { name: 'Pretty', exact: true })).toHaveAttribute('aria-pressed', 'true')
  await expect(reply.locator('.cm-content')).toContainText(/window\.__aweCapturedScript\s*=\s*true/)
  expect(await page.evaluate(() => '__aweCapturedScript' in window)).toBe(false)
  await expect(reply.locator('.cm-line')).not.toHaveCount(5)
})

test('selected response text opens the decoder with exact whitespace and a working Base64 result', async ({ page }) => {
  await fixtures(page)
  const selected = '  aGVsbG8=  '
  await page.route('**/traffic/capture', route => route.fulfill({ json: { ...entry, response: { ...response, headers: { 'Content-Type': 'text/plain' }, body: selected } } }))
  await page.goto('/projects/messages/history')
  await page.locator('.history-detail-tabs').getByRole('button', { name: 'response', exact: true }).click()
  const message = viewer(page, 'Response'), content = message.locator('.cm-content')
  await expect(content).toContainText('aGVsbG8=')
  await content.focus()
  await content.press('ControlOrMeta+End')
  for (let index = 0; index < selected.length; index++) await content.press('Shift+ArrowLeft')
  await content.locator('.cm-line').last().click({ button: 'right', position: { x: 32, y: 8 } })
  const menu = page.getByRole('menu', { name: 'Message actions', exact: true })
  await expect(menu.getByRole('menuitem', { name: 'Decode', exact: true })).toBeVisible()
  const bounds = (await menu.boundingBox())!
  expect(bounds.y + bounds.height).toBeLessThanOrEqual(page.viewportSize()!.height)
  await menu.getByRole('menuitem', { name: 'Decode', exact: true }).click()
  await expect(page).toHaveURL(/\/decoder$/)
  await expect(page.getByLabel('Decoder input', { exact: true })).toHaveValue(selected)
  await expect(page.getByLabel('Decoder input', { exact: true })).toBeFocused()
  await expect(page.getByLabel('Decoder output', { exact: true })).toHaveValue('hello')
  expect(page.url()).not.toContain('aGVsbG8')
})

test('a pretty message selection can be copied and sent to decoder without syntax markup or line numbers', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write'])
  await fixtures(page)
  const body = '{"encoded":"aGVsbG8=","ok":true}'
  await page.route('**/traffic/capture', route => route.fulfill({ json: { ...entry, response: { ...response, headers: { 'Content-Type': 'application/json' }, body } } }))
  await page.goto('/projects/messages/history')
  await page.locator('.history-detail-tabs').getByRole('button', { name: 'response', exact: true }).click()
  const message = viewer(page, 'Response'), content = message.locator('.cm-content')
  await expect(message.getByRole('button', { name: 'Pretty', exact: true })).toHaveAttribute('aria-pressed', 'true')
  const expected = 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\n  "encoded": "aGVsbG8=",\n  "ok": true\n}'
  await content.focus(); await content.press('ControlOrMeta+a')
  await content.locator('.cm-line').first().click({ button: 'right', position: { x: 24, y: 8 } })
  await page.getByRole('menuitem', { name: 'Copy selection', exact: true }).click()
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(expected)
  await content.focus(); await content.press('ControlOrMeta+a')
  await content.locator('.cm-line').first().click({ button: 'right', position: { x: 24, y: 8 } })
  await page.getByRole('menuitem', { name: 'Decode', exact: true }).click()
  await expect(page.getByLabel('Decoder input', { exact: true })).toHaveValue(expected)
})

test('editable request selections reach decoder without modifying the request draft', async ({ page }) => {
  await fixtures(page)
  const selected = '  hello%20world  ', draft = { ...request, body: selected, headers: { 'Content-Type': 'text/plain' } }
  await page.addInitScript(request => localStorage.setItem('awe-repeater-tabs-messages', JSON.stringify([{ ...request, id: 'draft', name: 'Fixture' }])), draft)
  await page.goto('/projects/messages/repeater')
  const content = viewer(page, 'Request body').locator('.cm-content')
  await expect(content).toContainText('hello%20world')
  await content.focus(); await content.press('ControlOrMeta+a')
  await content.locator('.cm-line').first().click({ button: 'right', position: { x: 32, y: 8 } })
  await expect(page.getByRole('menuitem', { name: 'Decode', exact: true })).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(page.getByRole('menu', { name: 'Message actions', exact: true })).toHaveCount(0)
  await content.locator('.cm-line').first().click({ button: 'right', position: { x: 32, y: 8 } })
  await expect(page.getByRole('menu', { name: 'Message actions', exact: true })).toBeVisible()
  await page.setViewportSize({ width: 1200, height: 800 })
  await expect(page.getByRole('menu', { name: 'Message actions', exact: true })).toHaveCount(0)
  await content.focus(); await content.press('ControlOrMeta+a')
  await content.locator('.cm-line').first().click({ button: 'right', position: { x: 32, y: 8 } })
  await page.getByRole('menuitem', { name: 'Decode', exact: true }).click()
  await expect(page.getByLabel('Decoder input', { exact: true })).toHaveValue(selected)
  await page.getByLabel('Operation').selectOption('url-decode')
  await expect(page.getByLabel('Decoder output', { exact: true })).toHaveValue('  hello world  ')
  expect(await page.evaluate(() => JSON.parse(localStorage.getItem('awe-repeater:v1:messages')!).tabs[0].body)).toBe(selected)
})
