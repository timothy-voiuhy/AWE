import { splitMessage } from './httpMessage'

export interface CookieAttribute { name: string; value: string | null }
export interface CookieFields { name: string; value: string; attributes: CookieAttribute[] }
export interface MessageCookie extends CookieFields {
  id: number
  source: 'Cookie' | 'Set-Cookie'
  raw: string
  header: number
  from: number
  to: number
  malformed: boolean
}
interface CookieHeader { name: string; value: string; from?: number; to?: number; path?: string[] }
export type CookieInput = 'message' | 'headers'
const token = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/

// Keep separators inside quoted values, and the comma in an Expires date.
function segments(value: string, separator: ';' | ',') {
  const result: Array<{ from: number; to: number; text: string }> = []
  let start = 0, quoted = false, escaped = false
  function append(end: number) {
    const text = value.slice(start, end), leading = text.length - text.trimStart().length
    if (text.trim()) result.push({ from: start + leading, to: end - (text.length - text.trimEnd().length), text: text.trim() })
  }
  for (let index = 0; index < value.length; index++) {
    const char = value[index]
    if (escaped) { escaped = false; continue }
    if (quoted && char === '\\') { escaped = true; continue }
    if (char === '"') quoted = !quoted
    if (!quoted && char === separator && (separator === ';' || /^\s*[!#$%&'*+.^_`|~0-9A-Za-z-]+\s*=/.test(value.slice(index + 1)))) {
      append(index); start = index + 1
    }
  }
  append(value.length)
  return result
}

function field(text: string): CookieAttribute {
  const equals = text.indexOf('=')
  return equals < 0 ? { name: text.trim(), value: null } : { name: text.slice(0, equals).trim(), value: text.slice(equals + 1).trim() }
}

function readHeaders(value: string, input: CookieInput): { headers: CookieHeader[]; json?: unknown; error?: string } {
  const headers: CookieHeader[] = []
  if (input === 'headers') {
    let json: unknown
    try { json = JSON.parse(value) } catch { return { headers, error: 'Headers must be valid JSON before cookies can be inspected.' } }
    function visit(node: unknown, path: string[]) {
      if (!node || typeof node !== 'object') return
      const entries = Array.isArray(node) ? node.map((entry, index) => [String(index), entry] as const) : Object.entries(node)
      for (const [key, entry] of entries) {
        if (Array.isArray(node) && Array.isArray(entry) && entry.length === 2 && typeof entry[0] === 'string') {
          if (/^(cookie|set-cookie)$/i.test(entry[0]) && typeof entry[1] === 'string') headers.push({ name: entry[0], value: entry[1], path: [...path, key, '1'] })
        } else if (/^(cookie|set-cookie)$/i.test(key)) {
          if (typeof entry === 'string') headers.push({ name: key, value: entry, path: [...path, key] })
          else if (Array.isArray(entry)) entry.forEach((item, index) => { if (typeof item === 'string') headers.push({ name: key, value: item, path: [...path, key, String(index)] }) })
        } else if (key === 'request' || key === 'response') visit(entry, [...path, key])
      }
    }
    visit(json, [])
    return { headers, json }
  }
  const head = splitMessage(value).head
  for (const match of head.matchAll(/^(cookie|set-cookie)([\t ]*:[\t ]*)([^\r\n]*(?:\r?\n[\t ]+[^\r\n]*)*)/gim)) {
    const from = match.index! + match[1].length + match[2].length
    headers.push({ name: match[1], value: match[3], from, to: from + match[3].length })
  }
  return { headers }
}

export function parseMessageCookies(value: string, input: CookieInput = 'message') {
  const { headers, error } = readHeaders(value, input)
  const cookies: MessageCookie[] = []
  headers.forEach((header, index) => {
    const source = header.name.toLowerCase() === 'cookie' ? 'Cookie' : 'Set-Cookie'
    for (const part of segments(header.value, source === 'Cookie' ? ';' : ',')) {
      const parts = source === 'Set-Cookie' ? segments(part.text, ';').map(item => field(item.text)) : [field(part.text)]
      const pair = parts[0]
      cookies.push({ id: cookies.length, source, raw: part.text, header: index, from: part.from, to: part.to,
        name: pair.name, value: pair.value ?? '', attributes: parts.slice(1), malformed: pair.value === null || !token.test(pair.name) })
    }
  })
  return { cookies, error }
}

function serializeCookie(cookie: CookieFields, source: MessageCookie['source']) {
  if (!token.test(cookie.name)) throw Error('Cookie names must be nonempty HTTP tokens without spaces or separators.')
  function safeValue(value: string, attribute = false) {
    if ([...value].some(char => char.charCodeAt(0) < 32 || char.charCodeAt(0) === 127)) throw Error('Cookie fields cannot contain control characters or line breaks.')
    if (attribute) {
      if (value.includes(';')) throw Error('Attribute values cannot contain semicolons.')
    } else {
      const quoted = value.startsWith('"') && value.endsWith('"') && value.length >= 2
      if (quoted ? /["\\]/.test(value.slice(1, -1).replace(/\\["\\]/g, '')) : /[;\s",\\]/.test(value)) throw Error('Use a quoted cookie value for spaces or separators, or URL-encode the value.')
    }
    if (source === 'Set-Cookie' && /,\s*[!#$%&'*+.^_`|~0-9A-Za-z-]+\s*=/.test(value)) throw Error('Encode commas that could be interpreted as another cookie.')
    return value
  }
  const pair = `${cookie.name}=${safeValue(cookie.value)}`
  if (source === 'Cookie') return pair
  return [pair, ...cookie.attributes.map(attribute => {
    if (!token.test(attribute.name)) throw Error('Attribute names must be nonempty HTTP tokens.')
    return attribute.name + (attribute.value === null ? '' : `=${safeValue(attribute.value, true)}`)
  })].join('; ')
}

export function applyCookieEdits(value: string, edits: Record<number, CookieFields>, input: CookieInput = 'message') {
  const parsed = readHeaders(value, input)
  if (parsed.error) throw Error(parsed.error)
  const { cookies } = parseMessageCookies(value, input)
  const replacements = parsed.headers.map(header => header.value)
  for (const cookie of [...cookies].reverse()) {
    const edit = edits[cookie.id]
    if (edit) replacements[cookie.header] = replacements[cookie.header].slice(0, cookie.from) + serializeCookie(edit, cookie.source) + replacements[cookie.header].slice(cookie.to)
  }
  if (input === 'headers') {
    parsed.headers.forEach((header, index) => {
      if (replacements[index] === header.value) return
      let parent = parsed.json as Record<string, unknown>
      const path = header.path!
      for (const key of path.slice(0, -1)) parent = parent[key] as Record<string, unknown>
      parent[path[path.length - 1]] = replacements[index]
    })
    return replacements.every((replacement, index) => replacement === parsed.headers[index].value) ? value : JSON.stringify(parsed.json, null, 2)
  }
  for (let index = parsed.headers.length - 1; index >= 0; index--) {
    const header = parsed.headers[index]
    if (replacements[index] !== header.value) value = value.slice(0, header.from) + replacements[index] + value.slice(header.to)
  }
  return value
}

export function decodedCookieValue(value: string) {
  try { const decoded = decodeURIComponent(value); return decoded === value ? undefined : decoded } catch { return undefined }
}

export function cookieJson(cookies: MessageCookie[], edits: Record<number, CookieFields> = {}) {
  return JSON.stringify(cookies.map(cookie => {
    const fields = edits[cookie.id] || cookie
    return { id: cookie.id, source: cookie.source, name: fields.name, value: fields.value, attributes: fields.attributes }
  }), null, 2)
}

export function parseCookieJsonEdits(value: string, cookies: MessageCookie[]): Record<number, CookieFields> {
  const parsed: unknown = JSON.parse(value)
  if (!Array.isArray(parsed) || parsed.length !== cookies.length) throw Error('Keep one JSON entry per cookie, preserving its id and source. Edit name, value, and attributes.')
  const seen = new Set<number>(), edits: Record<number, CookieFields> = {}
  for (const entry of parsed) {
    if (!entry || typeof entry !== 'object' || !Number.isInteger(entry.id) || !cookies[entry.id] || seen.has(entry.id) || entry.source !== cookies[entry.id].source) throw Error('Each cookie must keep its unique id and original source.')
    if (typeof entry.name !== 'string' || typeof entry.value !== 'string' || !Array.isArray(entry.attributes) || entry.attributes.some((attribute: unknown) => {
      if (!attribute || typeof attribute !== 'object') return true
      const field = attribute as Record<string, unknown>
      return typeof field.name !== 'string' || !(field.value === null || typeof field.value === 'string') || Object.keys(field).some(key => !['name', 'value'].includes(key))
    })) throw Error('Use string names and values, and an attributes array of { name, value }. A flag attribute has value: null.')
    if (Object.keys(entry).some(key => !['id', 'source', 'name', 'value', 'attributes'].includes(key))) throw Error('Supported cookie fields are id, source, name, value, and attributes.')
    if (entry.source === 'Cookie' && entry.attributes.length) throw Error('Request Cookie headers cannot carry response attributes. Edit attributes on Set-Cookie entries.')
    seen.add(entry.id)
    const original = cookies[entry.id]
    if (entry.name !== original.name || entry.value !== original.value || JSON.stringify(entry.attributes) !== JSON.stringify(original.attributes)) edits[entry.id] = { name: entry.name, value: entry.value, attributes: entry.attributes }
  }
  return edits
}
