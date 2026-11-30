export type BodyFormat = 'json' | 'html' | 'xml' | 'javascript' | 'css' | 'text'
export const bodyFormats: BodyFormat[] = ['json', 'html', 'xml', 'javascript', 'css', 'text']

export function splitMessage(value: string, bodyOnly = false) {
  if (bodyOnly) return { head: '', separator: '', body: value, bodyOffset: 0 }
  const match = /\r?\n\r?\n/.exec(value)
  return match
    ? { head: value.slice(0, match.index), separator: match[0], body: value.slice(match.index + match[0].length), bodyOffset: match.index + match[0].length }
    : { head: value, separator: '', body: '', bodyOffset: value.length }
}

export function contentTypeOf(value: string) {
  return /^content-type\s*:\s*([^\r\n]+)/im.exec(splitMessage(value).head)?.[1].trim() || ''
}

export function detectBodyFormat(body: string, contentType = ''): BodyFormat {
  const mime = contentType.toLowerCase().split(';')[0].trim()
  if (mime.includes('json')) return 'json'
  if (mime.includes('html')) return 'html'
  if (mime.includes('xml')) return 'xml'
  if (/javascript|ecmascript/.test(mime)) return 'javascript'
  if (mime === 'text/css') return 'css'
  const sample = body.trimStart()
  if (/^[{[]/.test(sample)) return 'json'
  if (/^(?:<!doctype\s+html|<html\b|<(?:head|body|div|p|script|span)\b)/i.test(sample)) return 'html'
  if (/^(?:<\?xml\b|<[\w:-]+(?:\s|>|\/))/.test(sample)) return 'xml'
  return 'text'
}

export function serializeMessage(message: Record<string, unknown>): string {
  const version = String(message.http_version || 'HTTP/1.1').replace(/^(?!HTTP\/)/, 'HTTP/')
  const start = message.method ? `${message.method} ${message.url || message.path || '/'} ${version}`
    : message.status_code ? `${version} ${message.status_code}${message.reason ? ` ${message.reason}` : ''}` : ''
  const pairs = Array.isArray(message.headers) ? message.headers : Object.entries((message.headers || {}) as Record<string, unknown>)
  const headers = pairs.flatMap(([name, value]) => (Array.isArray(value) ? value : [value]).map(item => `${name}: ${String(item)}`))
  const body = typeof message.body === 'string' ? message.body : message.body == null ? '' : JSON.stringify(message.body)
  if (!start && !headers.length && message.body === undefined) return JSON.stringify(message, null, 2)
  return [...(start ? [start] : []), ...headers].join('\n') + '\n\n' + body
}

export async function formatMessage(value: string, format: BodyFormat, bodyOnly = false): Promise<string> {
  const { head, separator, body } = splitMessage(value, bodyOnly)
  if (body.length > 1_000_000) throw Error('Pretty formatting is limited to 1 MB. Raw content remains available.')
  if (!body.trim() || format === 'text') throw Error('Choose JSON, HTML, XML, JavaScript, or CSS to pretty format this body.')
  let formatted: string
  if (format === 'xml') {
    const { default: xmlFormat } = await import('xml-formatter')
    formatted = xmlFormat(body, { indentation: '  ', lineSeparator: '\n', collapseContent: true, throwOnFailure: true, strictMode: true })
  } else {
    // Validate JSON, then format its source rather than re-serializing a parsed
    // object. This preserves large numbers, duplicate keys, and string escapes.
    if (format === 'json') JSON.parse(body)
    const beautify = await import('js-beautify')
    const options = { indent_size: 2, preserve_newlines: true, max_preserve_newlines: 2, wrap_line_length: 0 }
    formatted = format === 'html' ? beautify.html(body, options) : format === 'css' ? beautify.css(body, options) : beautify.js(body, options)
  }
  return head + separator + formatted
}

export function replaceFormattedBody(original: string, formatted: string, bodyOnly = false) {
  if (bodyOnly) return formatted
  const { head, separator } = splitMessage(original)
  const body = splitMessage(formatted).body
  const length = new TextEncoder().encode(body).length
  return head.replace(/^(content-length\s*:\s*)\d+[ \t]*$/gim, (_match, prefix: string) => `${prefix}${length}`) + separator + body
}

function jsonSegment(segment: string): Record<string, unknown> {
  const binary = atob(segment.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(segment.length / 4) * 4, '='))
  const value: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Uint8Array.from(binary, c => c.charCodeAt(0))))
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw Error('Not a JWT object')
  return value as Record<string, unknown>
}
export interface DetectedJwt { from: number; to: number; token: string; header: Record<string, unknown>; payload: Record<string, unknown> }
export function findJwts(value: string): DetectedJwt[] {
  const found: DetectedJwt[] = []
  const pattern = /(?<![A-Za-z0-9_.-])[A-Za-z0-9_-]{2,4096}\.[A-Za-z0-9_-]{2,32768}\.[A-Za-z0-9_-]{0,8192}(?![A-Za-z0-9_.-])/g
  for (const match of value.matchAll(pattern)) {
    try {
      const [h, p] = match[0].split('.'), header = jsonSegment(h), payload = jsonSegment(p)
      if (typeof header.alg !== 'string') continue
      found.push({ from: match.index!, to: match.index! + match[0].length, token: match[0], header, payload })
    } catch { /* A dotted identifier is not necessarily a token. */ }
  }
  return found
}
