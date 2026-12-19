import type { RepeaterCookie, RepeaterExchange, RepeaterRequestMessage, RepeaterRequestPayload, RepeaterResponse, RepeaterResponseMessage } from '../../api/client'

const codes = new Set([301, 302, 303, 307, 308])
const states = ['none', 'pending', 'followed', 'dropped', 'blocked', 'limit', 'loop', 'invalid', 'error']
function headers(value: unknown): value is Record<string,string> { return Boolean(value && typeof value === 'object' && !Array.isArray(value) && Object.values(value).every(item => typeof item === 'string')) }
export function validateRequestMessage(value: unknown): RepeaterRequestMessage {
 const request = value as RepeaterRequestMessage
 if (!request || !['GET','POST','PUT','PATCH','DELETE','HEAD','OPTIONS'].includes(request.method) || typeof request.url !== 'string' || !headers(request.headers) || typeof request.body !== 'string') throw Error('Invalid redirect request.')
 return { method: request.method, url: request.url, headers: { ...request.headers }, body: request.body }
}
function continuation(value: unknown): RepeaterRequestPayload {
 const result: RepeaterRequestPayload = validateRequestMessage(value), input = value as RepeaterRequestPayload
 if (input.max_redirects !== undefined && (!Number.isInteger(input.max_redirects) || input.max_redirects < 1 || input.max_redirects > 20)) throw Error('Invalid redirect limit.')
 if (input.follow_redirects !== undefined && typeof input.follow_redirects !== 'boolean') throw Error('Invalid redirect policy.')
 if (input.timeout_seconds !== undefined && (!Number.isFinite(input.timeout_seconds) || input.timeout_seconds < 1 || input.timeout_seconds > 60)) throw Error('Invalid redirect timeout.')
 if (input.visited_requests !== undefined && (!Array.isArray(input.visited_requests) || input.visited_requests.length > 21 || !input.visited_requests.every(item => typeof item === 'string' && /^[a-f0-9]{64}$/.test(item)))) throw Error('Invalid redirect history.')
 if (input.cookies !== undefined && (!Array.isArray(input.cookies) || input.cookies.length > 1000 || input.cookies.some(cookie => !cookie || typeof cookie.name !== 'string' || typeof cookie.domain !== 'string' || typeof cookie.path !== 'string' || cookie.value !== null && typeof cookie.value !== 'string' || cookie.expires !== null && !Number.isFinite(cookie.expires) || ['secure','domain_specified','domain_initial_dot','path_specified'].some(key => typeof cookie[key as keyof RepeaterCookie] !== 'boolean')))) throw Error('Invalid redirect cookies.')
 return { ...result, timeout_seconds: input.timeout_seconds, follow_redirects: input.follow_redirects, max_redirects: input.max_redirects, cookies: input.cookies?.map(cookie => ({ ...cookie })), visited_requests: input.visited_requests ? [...input.visited_requests] : undefined }
}
function responseMessage(value: unknown): RepeaterResponseMessage {
 const response = value as RepeaterResponseMessage
 if (!response || !Number.isInteger(response.status_code) || typeof response.reason !== 'string' || typeof response.body !== 'string' || !Number.isFinite(response.elapsed_ms) || !headers(response.headers)) throw Error('Invalid saved Repeater response.')
 return { status_code: response.status_code, reason: response.reason, headers: { ...response.headers }, body: response.body, elapsed_ms: response.elapsed_ms, body_truncated: Boolean(response.body_truncated) }
}
export function validateRepeaterResponse(value: unknown): RepeaterResponse {
 const input = value as RepeaterResponse, result: RepeaterResponse = responseMessage(value)
 for (const key of ['url','redirect_url','redirect_message'] as const) { if (input[key] !== undefined) { if (typeof input[key] !== 'string') throw Error('Invalid redirect metadata.'); result[key] = input[key] } }
 if (input.redirect_status !== undefined) { if (!states.includes(input.redirect_status)) throw Error('Invalid redirect state.'); result.redirect_status = input.redirect_status }
 if (input.request !== undefined) result.request = input.request === null ? null : validateRequestMessage(input.request)
 if (input.request_elapsed_ms !== undefined) { if (!Number.isFinite(input.request_elapsed_ms)) throw Error('Invalid response timing.'); result.request_elapsed_ms = input.request_elapsed_ms }
 if (input.history !== undefined) {
  if (!Array.isArray(input.history) || input.history.length > 20) throw Error('Invalid response history.')
  result.history = input.history.map(exchange => ({ ...responseMessage(exchange), request: validateRequestMessage(exchange.request) }))
 }
 if (input.redirect_request !== undefined) result.redirect_request = input.redirect_request === null ? null : continuation(input.redirect_request)
 return result
}
export function isRedirect(response: RepeaterResponse) { return codes.has(response.status_code) }
export function canFollowRedirect(response: RepeaterResponse, maxRedirects: number) {
 if (!response.redirect_request || !['pending','limit','error'].includes(response.redirect_status || 'pending')) return false
 return (response.redirect_request.visited_requests?.length || 0) <= maxRedirects
}
export function responseExchange(response: RepeaterResponse): RepeaterExchange|undefined {
 return response.request ? { ...responseMessage(response), elapsed_ms: response.request_elapsed_ms ?? response.elapsed_ms, request: response.request } : undefined
}
export function mergeRedirectResponse(previous: RepeaterResponse, next: RepeaterResponse): RepeaterResponse {
 const exchange = responseExchange(previous)
 const history = [...(previous.history || []), ...(exchange ? [exchange] : []), ...(next.history || [])]
 let remaining = 2_000_000
 const bounded = history.map(item => {
  const bytes = new TextEncoder().encode(item.body), length = Math.min(remaining, bytes.length)
  remaining -= length
  return bytes.length <= length ? item : { ...item, body: new TextDecoder().decode(bytes.slice(0, length)), body_truncated: true }
 })
 return { ...next, history: bounded, elapsed_ms: previous.elapsed_ms + next.elapsed_ms, redirect_status: next.redirect_status === 'none' && bounded.length ? 'followed' : next.redirect_status }
}
export function serializeRepeaterRequest(request: RepeaterRequestMessage) {
 if (!request.url) return ''
 let url: URL; try { url = new URL(request.url) } catch { return '' }
 const fields = { ...request.headers }
 if (!Object.keys(fields).some(name => name.toLowerCase() === 'host')) fields.Host = url.host
 return [`${request.method} ${url.pathname}${url.search} HTTP/1.1`, ...Object.entries(fields).map(([key,value]) => `${key}: ${value}`), '', request.body].join('\r\n')
}
