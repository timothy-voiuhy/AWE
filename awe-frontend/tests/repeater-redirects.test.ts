import { describe, expect, it } from 'vitest'
import type { RepeaterRequestPayload, RepeaterResponse } from '../src/api/client'
import { canFollowRedirect, mergeRedirectResponse, serializeRepeaterRequest, validateRepeaterResponse } from '../src/features/testing/repeaterRedirects'
import { newRequestTab, validateRepeaterWorkspace } from '../src/features/testing/repeaterWorkspace'

const request = { method: 'POST', url: 'https://example.test/start', headers: { 'Content-Type': 'text/plain' }, body: 'original body' }
const next: RepeaterRequestPayload = { method: 'GET', url: 'https://example.test/end', headers: { host: 'example.test', Cookie: 'session=kept' }, body: '', cookies: [{ name: 'session', value: 'kept', domain: 'example.test', path: '/', secure: true, expires: null, domain_specified: false, domain_initial_dot: false, path_specified: true }], visited_requests: ['a'.repeat(64)], follow_redirects: false, max_redirects: 10, timeout_seconds: 20 }
const paused: RepeaterResponse = { status_code: 302, reason: 'Found', headers: { Location: '/end' }, body: 'redirect body', elapsed_ms: 7, body_truncated: false, request, url: request.url, request_elapsed_ms: 7, history: [], redirect_request: next, redirect_url: next.url, redirect_status: 'pending', redirect_message: '' }

describe('Repeater redirects', () => {
 it('keeps legacy responses compatible and retains new continuation metadata independently', () => {
  const legacy = { status_code: 200, reason: 'OK', headers: {}, body: 'unchanged', elapsed_ms: 1, body_truncated: false }
  expect(validateRepeaterResponse(legacy)).toEqual(legacy)
  const copy = validateRepeaterResponse(paused)
  expect(copy).toEqual(paused); copy.redirect_request!.headers.Cookie = 'changed'
  expect(next.headers.Cookie).toBe('session=kept'); expect(copy.redirect_request!.cookies).not.toBe(next.cookies)
 })
 it('only permits following a prepared, permitted, undropped redirect within the selected limit', () => {
  expect(canFollowRedirect(paused, 10)).toBe(true)
  for (const redirect_status of ['blocked','loop','invalid','dropped'] as const) expect(canFollowRedirect({ ...paused, redirect_status }, 10)).toBe(false)
  const limited = { ...paused, redirect_status: 'limit' as const, redirect_request: { ...next, visited_requests: Array(3).fill('a'.repeat(64)) } }
  expect(canFollowRedirect(limited, 2)).toBe(false); expect(canFollowRedirect(limited, 3)).toBe(true)
  expect(canFollowRedirect({ ...paused, redirect_request: null }, 10)).toBe(false)
 })
 it('merges manual and automatic exchanges without duplicating the final response', () => {
  const final: RepeaterResponse = { status_code: 200, reason: 'OK', headers: {}, body: 'final', elapsed_ms: 9, body_truncated: false, request: next, request_elapsed_ms: 4, redirect_status: 'followed', history: [{ status_code: 303, reason: 'See Other', headers: {}, body: 'middle', elapsed_ms: 5, body_truncated: false, request: { ...next, url: 'https://example.test/middle' } }] }
  const combined = mergeRedirectResponse(paused, final)
  expect(combined.history?.map(hop => hop.status_code)).toEqual([302,303]); expect(combined.status_code).toBe(200)
  expect(combined.elapsed_ms).toBe(16); expect(combined.request_elapsed_ms).toBe(4)
  expect(paused.history).toEqual([]); expect(final.history).toHaveLength(1)
 })
 it('bounds accumulated manual-response history while retaining the current response', () => {
  const previous = { ...paused, history: [{ ...paused, request, body: 'x'.repeat(2_000_100) }] }
  const combined = mergeRedirectResponse(previous, { ...paused, body: 'current response', history: [] })
  expect(combined.history!.reduce((size, hop) => size + new TextEncoder().encode(hop.body).length, 0)).toBeLessThanOrEqual(2_000_000)
  expect(combined.history![0].body_truncated).toBe(true); expect(combined.body).toBe('current response')
 })
 it('persists redirect settings, a selected exchange, cookies and a dropped response with the tab', () => {
  const tab = { ...newRequestTab(), response: { ...paused, history: [{ ...paused, request }] }, followRedirects: true, maxRedirects: 3, redirectExchangeIndex: 0 }
  const restored = validateRepeaterWorkspace(JSON.parse(JSON.stringify({ version: 1, tabs: [tab], activeId: tab.id })))
  expect(restored.tabs[0]).toMatchObject({ followRedirects: true, maxRedirects: 3, redirectExchangeIndex: 0, response: { redirect_request: { cookies: next.cookies } } })
  const dropped = validateRepeaterResponse({ ...paused, redirect_status: 'dropped', redirect_request: null })
  expect(dropped.body).toBe('redirect body'); expect(canFollowRedirect(dropped, 10)).toBe(false)
 })
 it('serializes the actual sent request without a duplicate Host header or body changes', () => {
  const text = serializeRepeaterRequest({ ...next, body: '  exact\r\nbody  ' })
  expect(text.match(/^host:/gim)).toHaveLength(1); expect(text).toContain('GET /end HTTP/1.1')
  expect(text.endsWith('\r\n\r\n  exact\r\nbody  ')).toBe(true)
 })
 it('rejects invalid redirect state, histories, policy and cookie metadata', () => {
  for (const value of [{ ...paused, redirect_status: 'invented' }, { ...paused, history: Array(21).fill({ ...paused, request }) }, { ...paused, redirect_request: { ...next, max_redirects: 21 } }, { ...paused, redirect_request: { ...next, visited_requests: ['invalid'] } }, { ...paused, redirect_request: { ...next, cookies: [{ name: 'invalid' }] } }]) expect(() => validateRepeaterResponse(value)).toThrow()
 })
})
