import { expect, test, type Page } from '@playwright/test'

const project = { id: 'repeater-message', name: 'Repeater message fixture', target: 'https://example.test' }
const originalBody = 'abc\r\ndef'
const headers = { 'Content-Type': 'text/plain', 'content-length': '8' }
const original = `POST /api HTTP/1.1\r\nContent-Type: text/plain\r\ncontent-length: 8\r\nHost: example.test\r\n\r\n${originalBody}`
const viewer = (page: Page, name: string) => page.getByRole('region', { name: `${name} viewer`, exact: true })

async function setup(page: Page, raw = true) {
  const sent: Array<{ headers: Record<string, string>; body: string }> = []
  await page.addInitScript(({ project, originalBody, headers, raw }) => {
    if (!localStorage.getItem('awe-settings:v1')) localStorage.setItem('awe-settings:v1', JSON.stringify({ version: 1, editor: { pretty: false } }))
    if (!localStorage.getItem(`awe-repeater:v1:${project.id}`)) localStorage.setItem(`awe-repeater:v1:${project.id}`, JSON.stringify({ version: 1, activeId: 'one', tabs: [{ id: 'one', name: 'Body edit', method: 'POST', url: 'https://example.test/api', headers, body: originalBody, requestMode: raw ? 'raw' : 'structured', responseMode: 'raw' }] }))
  }, { project, originalBody, headers, raw })
  await page.route('**/api/v1/**', route => {
    const path = new URL(route.request().url()).pathname.replace('/api/v1', '')
    if (path.endsWith('/repeater/send')) {
      const payload = route.request().postDataJSON(); sent.push(payload)
      return route.fulfill({ json: { status_code: 200, reason: 'OK', headers: { 'Content-Type': 'text/plain' }, body: payload.body, elapsed_ms: 1 } })
    }
    return route.fulfill({ json: path === '/auth/setup-status' ? { configured: true } : path === '/auth/session' ? { username: 'repeater-message-fixture' } : path === '/projects' ? [project] : path === `/projects/${project.id}` ? project : path.endsWith('/scope') ? { entries: [], include_subdomains: true } : [] })
  })
  await page.goto(`/projects/${project.id}/repeater`)
  return sent
}
async function edit(page: Page, name: string, value: string) {
  const message = viewer(page, name)
  await message.getByRole('button', { name: 'Raw', exact: true }).click()
  const editor = message.getByRole('textbox', { name, exact: true })
  await editor.click(); await editor.press('ControlOrMeta+a'); await page.keyboard.insertText(value)
  return editor
}
async function copyRaw(page: Page, name = 'HTTP message') {
  await viewer(page, name).getByLabel(`${name} options`, { exact: true }).click()
  await page.getByRole('button', { name: 'Copy raw message', exact: true }).click()
  return page.evaluate(() => navigator.clipboard.readText())
}

test('line-ending markers toggle and persist without entering copied, stored, or sent requests', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write'])
  const sent = await setup(page), message = viewer(page, 'HTTP message')
  const toggle = message.getByRole('button', { name: 'HTTP message line endings', exact: true })
  await expect(message.locator('.cm-content')).toContainText('content-length: 8')
  await expect(toggle).toHaveAttribute('aria-pressed', 'false')
  await expect(message.locator('.http-line-ending')).toHaveCount(0)
  await toggle.click()
  await expect(toggle).toHaveAttribute('aria-pressed', 'true')
  await expect(message.locator('.http-line-ending')).toHaveText(Array(6).fill('\\r\\n'))
  expect(await copyRaw(page)).toBe(original)
  const editor = message.getByRole('textbox', { name: 'HTTP message', exact: true })
  await editor.focus(); await editor.press('ControlOrMeta+a'); await editor.press('ControlOrMeta+c')
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(original)
  await page.reload()
  await expect(toggle).toHaveAttribute('aria-pressed', 'true')
  await toggle.click(); await expect(message.locator('.http-line-ending')).toHaveCount(0)
  await page.getByLabel('Send request', { exact: true }).click()
  await expect.poll(() => sent.length).toBe(1)
  expect(sent[0].body).toBe(originalBody)
  expect(sent[0].headers['content-length']).toBe('8')
})

test('raw body edits update byte length, preserve mixed line endings, and keep the cursor in place', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write'])
  const sent = await setup(page)
  const body = '  研究者😀\r\nfirst\n\nlast  '
  const draft = original.slice(0, original.indexOf('\r\n\r\n') + 4) + body
  const editor = await edit(page, 'HTTP message', draft)
  await expect(viewer(page, 'HTTP message').locator('.cm-content')).toContainText(`content-length: ${Buffer.byteLength(body)}`)
  expect(await copyRaw(page)).toBe(draft.replace('content-length: 8', `content-length: ${Buffer.byteLength(body)}`))
  await editor.focus(); await editor.press('ControlOrMeta+End'); await editor.press('ArrowLeft'); await editor.press('ArrowLeft')
  await page.keyboard.type('XYZ')
  const edited = body.slice(0, -2) + 'XYZ' + body.slice(-2)
  await expect(viewer(page, 'HTTP message').locator('.cm-content')).toContainText(`content-length: ${Buffer.byteLength(edited)}`)
  await viewer(page, 'HTTP message').getByRole('button', { name: 'HTTP message line endings', exact: true }).click()
  await expect(viewer(page, 'HTTP message').locator('.http-line-ending').filter({ hasText: /^\\n$/ })).toHaveCount(2)
  await page.getByLabel('Send request', { exact: true }).click()
  await expect.poll(() => sent.length).toBe(1)
  expect(sent[0].body).toBe(edited)
  expect(sent[0].headers['content-length']).toBe(String(Buffer.byteLength(edited)))
  await page.getByRole('button', { name: 'Apply raw request', exact: true }).click()
  await expect(viewer(page, 'Request body').locator('.cm-content')).toContainText('XYZ')
  await page.getByLabel('Send request', { exact: true }).click()
  await expect.poll(() => sent.length).toBe(2)
  expect(sent[1].body).toBe(edited)
})

test('structured body edits, clearing the body, and stale header drafts send correct lengths', async ({ page }) => {
  const sent = await setup(page, false)
  for (const body of ['研究者😀\r\nend\n', '']) {
    await edit(page, 'Request body', body)
    await expect(viewer(page, 'Request headers JSON').locator('.cm-content')).toContainText(`"content-length": "${Buffer.byteLength(body)}"`)
    await page.getByLabel('Send request', { exact: true }).click()
    await expect.poll(() => sent.length).toBe(body ? 1 : 2)
    expect(sent.at(-1)?.body).toBe(body)
    expect(sent.at(-1)?.headers['content-length']).toBe(String(Buffer.byteLength(body)))
  }
  await edit(page, 'Request headers JSON', JSON.stringify({ 'content-length': '9999', 'Content-Type': 'text/plain' }))
  await page.getByLabel('Send request', { exact: true }).click()
  await expect.poll(() => sent.length).toBe(3)
  expect(sent[2].headers['content-length']).toBe('0')
})
