import type { InterceptRequest } from '../../api/client'
import { serializeMessage, splitMessage } from './httpMessage'

export type InterceptHeaders = [string, string][]

function validateHeaders(value: unknown): InterceptHeaders {
  if (!Array.isArray(value) || value.some(pair => !Array.isArray(pair) || pair.length !== 2 ||
    typeof pair[0] !== 'string' || typeof pair[1] !== 'string' ||
    !/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(pair[0]) || /[\r\n\0]/.test(pair[1]))) {
    throw Error('Headers must be a JSON array of [name, value] string pairs with valid header names.')
  }
  return value as InterceptHeaders
}

export function parseInterceptHeaders(value: string): InterceptHeaders {
  let parsed: unknown
  try { parsed = JSON.parse(value) } catch { throw Error('Headers must be a valid JSON array of [name, value] pairs.') }
  return validateHeaders(parsed)
}

export function decodeInterceptBody(value: string): string {
  return new TextDecoder().decode(Uint8Array.from(atob(value), character => character.charCodeAt(0)))
}

export function interceptMessage(request: InterceptRequest, headers: InterceptHeaders, body: string): string {
  return serializeMessage({ method: request.method, url: request.url, headers, body })
}

export function parseInterceptMessage(value: string, request: InterceptRequest) {
  const { head, body, separator } = splitMessage(value)
  const lines = head.split(/\r?\n/)
  if (lines.shift() !== `${request.method} ${request.url} HTTP/1.1`) {
    throw Error('Keep the original request line. Only headers and body can change for this paused request.')
  }
  if (!separator) throw Error('Separate the HTTP headers and body with a blank line.')
  const headers = validateHeaders(lines.map(line => {
    const colon = line.indexOf(':')
    if (colon <= 0) throw Error('Each HTTP header needs a name followed by a colon.')
    // Remove the separator space we add when serializing, retaining the value's
    // own whitespace and repeated header fields rather than collapsing to an object.
    return [line.slice(0, colon), line.slice(colon + 1).replace(/^ /, '')]
  }))
  return { headers, body }
}

export function interceptBodyPayload(request: InterceptRequest, body: string): string {
  // A text preview may contain replacement characters for binary bodies. Keep
  // the captured bytes when no body edit was made, in either editor mode.
  if (body === decodeInterceptBody(request.body_b64)) return request.body_b64
  let binary = ''
  for (const byte of new TextEncoder().encode(body)) binary += String.fromCharCode(byte)
  return btoa(binary)
}
