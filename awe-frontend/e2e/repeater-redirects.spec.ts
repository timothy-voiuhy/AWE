import { expect, test, type Page } from '@playwright/test'
import type { RepeaterCookie, RepeaterExchange, RepeaterRequestMessage, RepeaterRequestPayload, RepeaterResponse } from '../src/api/client'

const origin = 'https://example.test'
const cookie = (name: string): RepeaterCookie => ({ name, value: name === 'first' ? 'one' : 'two', domain: 'example.test', path: '/', secure: true, expires: null, domain_specified: false, domain_initial_dot: false, path_specified: true })
const message = (value: RepeaterRequestPayload): RepeaterRequestMessage => ({ method: value.method, url: value.url, headers: value.headers, body: value.body })
function hop(request: RepeaterRequestMessage, status: number, body: string): RepeaterExchange { return { request, status_code: status, reason: status === 302 ? 'Found' : status === 303 ? 'See Other' : 'OK', headers: { 'Content-Type': 'text/html' }, body, elapsed_ms: 4, body_truncated: false } }
async function fixtures(page: Page) {
 const calls: RepeaterRequestPayload[] = []
 await page.addInitScript(() => localStorage.setItem('awe-repeater-tabs-redirects', JSON.stringify([{ id: 'start', name: 'Redirect fixture', method: 'POST', url: 'https://example.test/start', headers: { 'Content-Type': 'text/plain' }, body: 'original body' }])))
 await page.route('**/api/v1/**', route => {
  const path = new URL(route.request().url()).pathname.replace('/api/v1', '')
  if (!path.endsWith('/repeater/send')) return route.fulfill({ json: path === '/auth/setup-status' ? { configured: true } : path === '/auth/session' ? { username: 'fixture' } : path === '/projects/redirects' ? { id: 'redirects', name: 'Redirects', target: origin } : path.endsWith('/scope') ? { entries: [], include_subdomains: true } : [] })
  const request = route.request().postDataJSON() as RepeaterRequestPayload; calls.push(request)
  const current = message(request), pathname = new URL(request.url).pathname
  const step: RepeaterRequestPayload = { method: 'GET', url: origin + '/step', headers: { host: 'example.test', Cookie: 'first=one' }, body: '', cookies: [cookie('first')], visited_requests: ['a'.repeat(64)], timeout_seconds: 20, max_redirects: request.max_redirects ?? 10, follow_redirects: Boolean(request.follow_redirects) }
  const end: RepeaterRequestPayload = { ...step, url: origin + '/end', headers: { host: 'example.test', Cookie: 'first=one; second=two' }, cookies: [cookie('first'), cookie('second')], visited_requests: ['a'.repeat(64), 'b'.repeat(64)] }
  let response: RepeaterResponse
  if (pathname === '/blocked' || pathname === '/loop' || pathname === '/invalid') {
   const redirect_status = pathname === '/blocked' ? 'blocked' : pathname === '/loop' ? 'loop' : 'invalid'
   response = { ...hop(current,302,'<p>Stopped response</p>'), url: current.url, request_elapsed_ms: 4, history: [], redirect_status, redirect_url: pathname === '/blocked' ? 'https://outside.test/private' : current.url, redirect_message: pathname === '/blocked' ? 'Redirect destination is outside the project scope.' : pathname === '/loop' ? 'Stopped a redirect loop.' : 'The redirect has an invalid Location header.', redirect_request: pathname === '/invalid' ? null : { ...step, url: pathname === '/blocked' ? 'https://outside.test/private' : current.url } }
  } else if (pathname === '/start' && request.follow_redirects) {
   const first = hop(current,302,'<p>Start response</p>'), middle = hop(message(step),303,'<p>Step response</p>')
   response = request.max_redirects === 1
    ? { ...middle, url: step.url, request_elapsed_ms: 4, elapsed_ms: 8, history: [first], redirect_status: 'limit', redirect_url: end.url, redirect_request: end, redirect_message: 'Stopped after 1 redirects.' }
    : { ...hop(message(end),200,'<p>Final response</p>'), url: end.url, request_elapsed_ms: 4, elapsed_ms: 12, history: [first,middle], redirect_status: 'followed', redirect_request: null }
  } else if (pathname === '/start') response = { ...hop(current,302,'<p>Start response</p>'), headers: { 'Content-Type': 'text/html', Location: '/step' }, url: current.url, request_elapsed_ms: 4, history: [], redirect_status: 'pending', redirect_url: step.url, redirect_request: step }
  else if (pathname === '/step') response = { ...hop(current,303,'<p>Step response</p>'), headers: { 'Content-Type': 'text/html', Location: '/end' }, url: current.url, request_elapsed_ms: 4, history: [], redirect_status: 'pending', redirect_url: end.url, redirect_request: end }
  else response = { ...hop(current,200,'<p>Final response</p>'), url: current.url, request_elapsed_ms: 4, history: [], redirect_status: 'followed', redirect_request: null }
  return route.fulfill({ json: response })
 })
 await page.goto('/projects/redirects/repeater')
 return calls
}
const send = (page: Page) => page.getByRole('button', { name: 'Send request', exact: true })
const follow = (page: Page) => page.getByRole('button', { name: 'Follow redirect', exact: true })
const viewer = (page: Page) => page.getByRole('region', { name: 'Response viewer', exact: true })
async function options(page: Page, auto: boolean, limit = 10) {
 await page.getByLabel('Tab options', { exact: true }).click()
 await page.getByLabel('Automatically follow redirects', { exact: true }).setChecked(auto)
 await page.getByLabel('Redirect limit', { exact: true }).fill(String(limit))
 await page.getByLabel('Tab options', { exact: true }).click()
}

test('manual redirect following keeps cookies and every exchange, supports inspection, and survives reload', async ({ page }) => {
 const calls = await fixtures(page); await send(page).click(); await expect(follow(page)).toBeEnabled(); expect(calls).toHaveLength(1)
 await follow(page).click(); await expect(viewer(page)).toContainText('Step response'); expect(calls).toHaveLength(2)
 expect(calls[1]).toMatchObject({ method: 'GET', url: origin + '/step', body: '', cookies: [cookie('first')] })
 await expect(page.getByPlaceholder('https://target.example/api')).toHaveValue(origin + '/step')
 await follow(page).click(); await expect(viewer(page)).toContainText('Final response'); expect(calls).toHaveLength(3)
 expect(calls[2].cookies).toEqual([cookie('first'),cookie('second')])
 const chain = page.getByLabel('Redirect chain', { exact: true }); await expect(chain.locator('option')).toHaveCount(3)
 await chain.selectOption('0'); await expect(viewer(page)).toContainText('Start response'); await expect(follow(page)).toHaveCount(0)
 await page.locator('.repeater-hop-request > summary').click()
 await expect(page.getByRole('region', { name: 'Sent redirect request viewer', exact: true })).toContainText('POST /start')
 await page.getByRole('button', { name: 'Load request', exact: true }).click(); await expect(page.getByPlaceholder('https://target.example/api')).toHaveValue(origin + '/start'); expect(calls).toHaveLength(3)
 await page.getByRole('link', { name: 'Decoder', exact: true }).click(); await expect(page.getByLabel('Decoder input', { exact: true })).toBeVisible()
 await page.getByRole('link', { name: 'Repeater', exact: true }).click(); await expect(chain).toHaveValue('0'); await expect(viewer(page)).toContainText('Start response')
 await page.reload(); await expect(chain).toHaveValue('0'); await expect(chain.locator('option')).toHaveCount(3); await expect(viewer(page)).toContainText('Start response'); expect(calls).toHaveLength(3)
})

test('dropping a redirect sends no follow-up and preserves the original response and decision', async ({ page }) => {
 const calls = await fixtures(page); await send(page).click(); await expect(follow(page)).toBeEnabled()
 await page.getByRole('button', { name: 'Drop redirect', exact: true }).click()
 await expect(page.getByRole('status').filter({ hasText: 'No follow-up request was sent' })).toBeVisible(); expect(calls).toHaveLength(1)
 await expect(follow(page)).toBeDisabled(); await expect(viewer(page)).toContainText('Start response')
 await page.getByRole('link', { name: 'Decoder', exact: true }).click(); await expect(page.getByLabel('Decoder input', { exact: true })).toBeVisible(); await page.getByRole('link', { name: 'Repeater', exact: true }).click()
 await expect(follow(page)).toBeDisabled(); await page.reload(); await expect(follow(page)).toBeDisabled()
 await expect(page.getByRole('status').filter({ hasText: 'No follow-up request was sent' })).toBeVisible(); expect(calls).toHaveLength(1)
})

test('automatic following and hop limits are remembered per tab while the original request stays editable', async ({ page }) => {
 const calls = await fixtures(page); await options(page,true,2); await send(page).click(); await expect(viewer(page)).toContainText('Final response')
 expect(calls).toHaveLength(1); expect(calls[0]).toMatchObject({ follow_redirects: true, max_redirects: 2, body: 'original body' })
 await expect(page.getByPlaceholder('https://target.example/api')).toHaveValue(origin + '/start')
 await expect(page.getByLabel('Redirect chain', { exact: true }).locator('option')).toHaveCount(3)
 await page.getByLabel('Tab options', { exact: true }).click(); await page.getByRole('button', { name: 'New tab', exact: true }).click()
 await page.getByLabel('Tab options', { exact: true }).click(); await expect(page.getByLabel('Automatically follow redirects', { exact: true })).not.toBeChecked(); await expect(page.getByLabel('Redirect limit', { exact: true })).toHaveValue('10'); await page.getByLabel('Tab options', { exact: true }).click()
 await page.locator('.repeater-tabs > button').first().click(); await page.reload()
 await expect(viewer(page)).toContainText('Final response'); await page.getByLabel('Tab options', { exact: true }).click()
 await expect(page.getByLabel('Automatically follow redirects', { exact: true })).toBeChecked(); await expect(page.getByLabel('Redirect limit', { exact: true })).toHaveValue('2')
})

test('a stopped chain can continue after raising its limit without resending previous hops', async ({ page }) => {
 const calls = await fixtures(page); await options(page,true,1); await send(page).click()
 await expect(viewer(page)).toContainText('Step response'); await expect(follow(page)).toBeDisabled()
 await options(page,true,2); await expect(follow(page)).toBeEnabled(); await follow(page).click()
 await expect(viewer(page)).toContainText('Final response'); expect(calls).toHaveLength(2); expect(calls[1].url).toBe(origin + '/end')
 await expect(page.getByLabel('Redirect chain', { exact: true }).locator('option')).toHaveCount(3)
 await page.setViewportSize({ width: 390, height: 844 }); expect(await page.locator('main').evaluate(element => element.scrollWidth - element.clientWidth)).toBeLessThanOrEqual(1)
})

test('blocked, invalid and looping redirects keep their responses and cannot be followed', async ({ page }) => {
 const calls = await fixtures(page)
 for (const path of ['/blocked','/loop','/invalid']) {
  await page.getByPlaceholder('https://target.example/api').fill(origin + path); await send(page).click()
  await expect(viewer(page)).toContainText('Stopped response'); await expect(follow(page)).toBeDisabled()
  await expect(page.getByRole('button', { name: 'Drop redirect', exact: true })).toBeEnabled()
 }
 expect(calls).toHaveLength(3); expect(calls.every(call => call.url.startsWith(origin))).toBe(true)
})
