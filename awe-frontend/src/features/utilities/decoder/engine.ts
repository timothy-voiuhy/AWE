import entities from './htmlEntities.json'

export const MAX_BYTES = 8 * 1024 * 1024
export const MAX_STEPS = 32
export type InputFormat = 'text' | 'hex' | 'base64'
export const operations = [
  ['base64-decode', 'Base64 decode', 'Decode'], ['base64-encode', 'Base64 encode', 'Encode'],
  ['base64url-decode', 'Base64url decode', 'Decode'], ['base64url-encode', 'Base64url encode', 'Encode'],
  ['utf16le-decode', 'UTF-16 LE decode', 'Decode'], ['utf16be-decode', 'UTF-16 BE decode', 'Decode'],
  ['decimal-decode', 'Decimal byte decode', 'Decode'], ['data-uri-decode', 'Data URI decode', 'Decode'],
  ['base32-decode', 'Base32 decode', 'Decode'], ['base32-encode', 'Base32 encode', 'Encode'],
  ['url-decode', 'URL percent decode', 'Decode'], ['url-encode', 'URL component encode', 'Encode'], ['url-all-encode', 'URL encode every byte', 'Encode'],
  ['form-decode', 'Form URL decode (+ → space)', 'Decode'], ['form-encode', 'Form URL encode (space → +)', 'Encode'],
  ['hex-decode', 'Hex decode', 'Decode'], ['hex-encode', 'Hex encode', 'Encode'],
  ['binary-decode', 'Binary decode', 'Decode'], ['binary-encode', 'Binary encode', 'Encode'],
  ['html-decode', 'HTML entity decode', 'Decode'], ['html-encode', 'HTML entity encode', 'Encode'],
  ['html-all-encode', 'HTML numeric encode', 'Encode'], ['unicode-decode', 'Unicode / JavaScript unescape', 'Decode'], ['unicode-encode', 'Unicode escape', 'Encode'],
  ['json-unescape', 'JSON string unescape', 'Decode'], ['json-escape', 'JSON string escape', 'Encode'],
  ['json-pretty', 'JSON pretty print', 'Text'], ['json-minify', 'JSON minify', 'Text'],
  ['gzip-decompress', 'Gzip decompress', 'Compression'], ['gzip-compress', 'Gzip compress', 'Compression'],
  ['deflate-decompress', 'Zlib decompress', 'Compression'], ['deflate-compress', 'Zlib compress', 'Compression'],
  ['sha256', 'SHA-256', 'Hash'], ['sha384', 'SHA-384', 'Hash'], ['sha512', 'SHA-512', 'Hash'], ['sha1', 'SHA-1', 'Hash'],
  ['rot13', 'ROT13', 'Text'], ['xor', 'XOR with hex key', 'Bytes'], ['reverse-bytes', 'Reverse bytes', 'Bytes'],
  ['reverse-text', 'Reverse text (code points)', 'Text'], ['uppercase', 'Uppercase', 'Text'], ['lowercase', 'Lowercase', 'Text'],
  ['trim', 'Trim whitespace', 'Text'], ['remove-whitespace', 'Remove whitespace', 'Text'], ['normalize-lines', 'Normalize line endings', 'Text'],
  ['sort-lines', 'Sort lines', 'Text'], ['unique-lines', 'Remove duplicate lines', 'Text'], ['replace', 'Find / replace (literal)', 'Text'],
] as const
export type Operation = typeof operations[number][0]
export interface Step { id: string; operation: Operation; repeat: number; enabled: boolean; argument: string; replacement: string }
export interface Trace { id: string; label: string; before: number; after: number; milliseconds: number; preview: string; binary: boolean }
export interface RunResult { bytes: Uint8Array; trace: Trace[]; error: string; failedStep?: string; milliseconds: number }
const encoder = new TextEncoder()
const operationNames = new Map<string, string>(operations.map(([id, label]) => [id, label]))
export const operationLabel = (operation: string) => operationNames.get(operation) || operation
export const makeId = () => globalThis.crypto?.randomUUID?.() || `decoder-${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`
export const makeStep = (operation: Operation = 'base64-decode'): Step => ({ id: makeId(), operation, repeat: 1, enabled: true, argument: '', replacement: '' })
export function bytesText(bytes: Uint8Array): string { try { return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes) } catch { throw Error('This operation requires valid UTF-8 text. Use hex or Base64 to inspect binary bytes.') } }
export function bytesHex(bytes: Uint8Array): string { return Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('') }
export function bytesBase64(bytes: Uint8Array): string {
  let binary = ''
  for (let offset = 0; offset < bytes.length; offset += 8192) binary += String.fromCharCode(...bytes.subarray(offset, offset + 8192))
  return btoa(binary)
}
function bounded(bytes: Uint8Array): Uint8Array { if (bytes.byteLength > MAX_BYTES) throw Error('Result exceeds the 8 MiB workspace limit.'); return bytes }
function textBytes(text: string): Uint8Array {
  if (/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(text)) throw Error('Text contains an unpaired UTF-16 surrogate; encoding would lose data.')
  return bounded(encoder.encode(text))
}
export function fromHex(value: string): Uint8Array {
  const clean = value.replace(/\s/g, '').replace(/^0x/i, '')
  if (!/^(?:[\da-f]{2})*$/i.test(clean)) throw Error('Hex input must contain complete byte pairs (whitespace and a leading 0x are allowed).')
  return bounded(Uint8Array.from(clean.match(/../g) || [], pair => parseInt(pair, 16)))
}
export function fromBase64(value: string, url = false): Uint8Array {
  const clean = value.replace(/\s/g, '')
  const pattern = url ? /^[\w-]*={0,2}$/ : /^[A-Za-z0-9+/]*={0,2}$/
  if (!pattern.test(clean) || clean.replace(/=+$/, '').length % 4 === 1 || (clean.includes('=') && clean.length % 4 !== 0)) throw Error('Invalid Base64 alphabet, length or padding.')
  try {
    const normalized = clean.replace(/-/g, '+').replace(/_/g, '/')
    const bytes = Uint8Array.from(atob(normalized), char => char.charCodeAt(0))
    if (bytesBase64(bytes).replace(/=+$/, '') !== normalized.replace(/=+$/, '')) throw Error('Non-canonical padding bits')
    return bounded(bytes)
  } catch { throw Error('Invalid Base64 data or padding bits.') }
}
export function parseInput(value: string, format: InputFormat): Uint8Array {
  if (value.length > MAX_BYTES * 3) throw Error('Input exceeds the workspace limit.')
  return format === 'hex' ? fromHex(value) : format === 'base64' ? fromBase64(value) : textBytes(value)
}
const base32Alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
function base32Encode(bytes: Uint8Array): string {
  let bits = 0, accumulator = 0, output = ''
  for (const byte of bytes) { accumulator = (accumulator << 8) | byte; bits += 8; while (bits >= 5) { bits -= 5; output += base32Alphabet[(accumulator >>> bits) & 31] } }
  if (bits) output += base32Alphabet[(accumulator << (5 - bits)) & 31]
  return output.padEnd(Math.ceil(output.length / 8) * 8, '=')
}
function base32Decode(value: string): Uint8Array {
  const clean = value.replace(/\s/g, '').toUpperCase(), raw = clean.replace(/=+$/, '')
  if (!/^[A-Z2-7]*={0,6}$/.test(clean) || ![0, 2, 4, 5, 7].includes(raw.length % 8) || (clean.includes('=') && clean.length % 8 !== 0)) throw Error('Invalid RFC 4648 Base32 input.')
  const out: number[] = []; let bits = 0, accumulator = 0
  for (const char of raw) { accumulator = (accumulator << 5) | base32Alphabet.indexOf(char); bits += 5; if (bits >= 8) { bits -= 8; out.push((accumulator >>> bits) & 255) } }
  const bytes = Uint8Array.from(out)
  if (base32Encode(bytes).replace(/=+$/, '') !== raw) throw Error('Invalid Base32 padding bits.')
  return bounded(bytes)
}
function percentDecode(bytes: Uint8Array, form: boolean): Uint8Array {
  const output: number[] = []
  for (let index = 0; index < bytes.length; index++) {
    const byte = bytes[index]
    if (byte === 37) {
      const pair = String.fromCharCode(...bytes.subarray(index + 1, index + 3))
      if (!/^[\da-f]{2}$/i.test(pair)) throw Error(`Invalid percent escape at byte ${index + 1}.`)
      output.push(parseInt(pair, 16)); index += 2
    } else output.push(form && byte === 43 ? 32 : byte)
  }
  return bounded(Uint8Array.from(output))
}
function percentEncode(bytes: Uint8Array, all = false, form = false): string {
  let output = ''
  for (const byte of bytes) {
    const char = String.fromCharCode(byte)
    output += form && byte === 32 ? '+' : !all && (form ? /[\w*.-]/ : /[\w.!~*'()-]/).test(char) ? char : `%${byte.toString(16).toUpperCase().padStart(2, '0')}`
    if (output.length > MAX_BYTES) throw Error('Percent encoding exceeds the 8 MiB limit.')
  }
  return output
}
function htmlDecode(value: string): string {
  return value.replace(/&(#x[\da-f]+|#\d+|[a-z][\da-z]*);/gi, (whole, name: string) => {
    if (!name.startsWith('#')) return (entities as Record<string, string>)[name] ?? whole
    const point = name[1].toLowerCase() === 'x' ? parseInt(name.slice(2), 16) : parseInt(name.slice(1), 10)
    if (point < 0 || point > 0x10ffff || (point >= 0xd800 && point <= 0xdfff)) throw Error('Invalid Unicode code point in HTML entity.')
    return String.fromCodePoint(point)
  })
}
function unicodeDecode(value: string): string {
  let result = ''
  const short: Record<string, string> = { b: '\b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v', '0': '\0', '\\': '\\', '/': '/', '"': '"', "'": "'" }
  for (let index = 0; index < value.length; index++) {
    if (value[index] !== '\\') { result += value[index]; continue }
    const escape = value[++index]
    if (escape === 'u' || escape === 'x') {
      const brace = escape === 'u' && value[index + 1] === '{'
      let digits: string
      if (brace) {
        const end = value.indexOf('}', index + 2)
        if (end < 0) throw Error('Unterminated Unicode escape.')
        digits = value.slice(index + 2, end); index = end
        if (!/^[\da-f]{1,6}$/i.test(digits)) throw Error('Invalid Unicode code point escape.')
      } else {
        const length = escape === 'u' ? 4 : 2; digits = value.slice(index + 1, index + 1 + length)
        if (digits.length !== length || !/^[\da-f]+$/i.test(digits)) throw Error('Incomplete or invalid Unicode escape.')
        index += length
      }
      const point = parseInt(digits, 16)
      if (point > 0x10ffff) throw Error('Unicode escape is outside the valid range.')
      result += String.fromCodePoint(point)
    } else {
      if (!(escape in short)) throw Error('Unsupported or incomplete JavaScript escape.')
      result += short[escape]
    }
  }
  return result
}

async function compress(bytes: Uint8Array, format: 'gzip' | 'deflate', decompress: boolean): Promise<Uint8Array> {
  const stream = decompress ? new DecompressionStream(format) : new CompressionStream(format)
  const reader = new Blob([bytes]).stream().pipeThrough(stream).getReader()
  const chunks: Uint8Array[] = []; let length = 0
  try {
    while (true) { const result = await reader.read(); if (result.done) break; length += result.value.length; if (length > MAX_BYTES) { await reader.cancel(); throw Error('Decompressed data exceeds the 8 MiB limit.'); } chunks.push(result.value) }
  } catch (error) { throw Error(error instanceof Error && error.message.includes('8 MiB') ? error.message : `Invalid ${format} stream or unsupported compression format.`) }
  finally { reader.releaseLock() }
  const output = new Uint8Array(length); let offset = 0
  for (const chunk of chunks) { output.set(chunk, offset); offset += chunk.length }
  return output
}
export async function applyStep(bytes: Uint8Array, step: Step): Promise<Uint8Array> {
  const expansion = step.operation === 'binary-encode' ? 9 : step.operation === 'hex-encode' ? 2 : step.operation.startsWith('base64') && step.operation.endsWith('encode') ? 4 / 3 : step.operation === 'base32-encode' ? 8 / 5 : 1
  if (Math.ceil(bytes.length * expansion) > MAX_BYTES) throw Error('Encoded data would exceed the 8 MiB limit.')
  switch (step.operation) {
    case 'utf16le-decode': case 'utf16be-decode': {
      if (bytes.length % 2) throw Error('UTF-16 requires complete two-byte code units.')
      try { return textBytes(new TextDecoder(step.operation === 'utf16le-decode' ? 'utf-16le' : 'utf-16be', { fatal: true }).decode(bytes)) }
      catch { throw Error('Invalid UTF-16 data or unpaired surrogate.') }
    }
    case 'decimal-decode': {
      const value = bytesText(bytes).trim()
      if (!/^\d{1,3}(?:[\s,;]+\d{1,3})*$/.test(value)) throw Error('Use decimal byte values separated by spaces, commas or semicolons.')
      const values = value.split(/[\s,;]+/).map(Number)
      if (values.some(value => value > 255)) throw Error('Decimal byte values must be between 0 and 255.')
      return bounded(Uint8Array.from(values))
    }
    case 'data-uri-decode': {
      const match = /^data:([^,]*),([\s\S]*)$/i.exec(bytesText(bytes))
      if (!match) throw Error('Input must be a complete data: URI.')
      return /;base64$/i.test(match[1]) ? fromBase64(match[2]) : percentDecode(textBytes(match[2]), false)
    }
    case 'base64-encode': return textBytes(bytesBase64(bytes))
    case 'base64-decode': return fromBase64(bytesText(bytes))
    case 'base64url-encode': return textBytes(bytesBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''))
    case 'base64url-decode': return fromBase64(bytesText(bytes), true)
    case 'base32-encode': return textBytes(base32Encode(bytes))
    case 'base32-decode': return base32Decode(bytesText(bytes))
    case 'hex-encode': return textBytes(bytesHex(bytes))
    case 'hex-decode': return fromHex(bytesText(bytes))
    case 'binary-encode': return textBytes(Array.from(bytes, byte => byte.toString(2).padStart(8, '0')).join(' '))
    case 'binary-decode': { const clean = bytesText(bytes).replace(/\s/g, ''); if (!/^(?:[01]{8})*$/.test(clean)) throw Error('Binary input must contain complete groups of eight bits.'); return bounded(Uint8Array.from(clean.match(/.{8}/g) || [], byte => parseInt(byte, 2))) }
    case 'url-encode': return textBytes(percentEncode(bytes))
    case 'url-all-encode': return textBytes(percentEncode(bytes, true))
    case 'url-decode': return percentDecode(bytes, false)
    case 'form-encode': return textBytes(percentEncode(bytes, false, true))
    case 'form-decode': return percentDecode(bytes, true)
    case 'html-decode': return textBytes(htmlDecode(bytesText(bytes)))
    case 'html-encode': return textBytes(bytesText(bytes).replace(/[&<>"']/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char]!)))
    case 'html-all-encode': return textBytes(Array.from(bytesText(bytes), char => `&#x${char.codePointAt(0)!.toString(16)};`).join(''))
    case 'unicode-encode': return textBytes(Array.from(bytesText(bytes), char => char.codePointAt(0)! > 0xffff ? `\\u{${char.codePointAt(0)!.toString(16)}}` : `\\u${char.charCodeAt(0).toString(16).padStart(4, '0')}`).join(''))
    case 'unicode-decode': return textBytes(unicodeDecode(bytesText(bytes)))
    case 'json-escape': return textBytes(JSON.stringify(bytesText(bytes)))
    case 'json-unescape': { const parsed: unknown = JSON.parse(bytesText(bytes)); if (typeof parsed !== 'string') throw Error('Input must be a quoted JSON string.'); return textBytes(parsed) }
    case 'json-pretty': case 'json-minify': {
      const text = bytesText(bytes); JSON.parse(text)
      // A JSON lexer preserves number lexemes and duplicate keys, unlike parse/stringify.
      const tokens = text.match(/"(?:[^"\\]|\\.)*"|true|false|null|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|[{}[\],:]/g) || []
      if (step.operation === 'json-minify') return textBytes(tokens.join(''))
      let indent = 0, out = ''
      for (let index = 0; index < tokens.length; index++) { const token = tokens[index], next = tokens[index + 1], previous = tokens[index - 1]; if (token === '{' || token === '[') { out += token; indent++; if (next !== '}' && next !== ']') out += '\n' + '  '.repeat(indent) } else if (token === '}' || token === ']') { indent--; if (previous !== '{' && previous !== '[') out += '\n' + '  '.repeat(indent); out += token } else if (token === ',') out += ',\n' + '  '.repeat(indent); else if (token === ':') out += ': '; else out += token; if (out.length > MAX_BYTES) throw Error('Formatted JSON exceeds the 8 MiB limit.') }
      return textBytes(out)
    }
    case 'gzip-compress': return compress(bytes, 'gzip', false)
    case 'gzip-decompress': return compress(bytes, 'gzip', true)
    case 'deflate-compress': return compress(bytes, 'deflate', false)
    case 'deflate-decompress': return compress(bytes, 'deflate', true)
    case 'sha1': case 'sha256': case 'sha384': case 'sha512': if (!crypto.subtle) throw Error('Hashing requires HTTPS or localhost.'); return textBytes(bytesHex(new Uint8Array(await crypto.subtle.digest(step.operation === 'sha1' ? 'SHA-1' : `SHA-${step.operation.slice(3)}`, bytes))))
    case 'xor': { const key = fromHex(step.argument); if (!key.length) throw Error('Enter a non-empty XOR key as hex bytes.'); return bounded(bytes.map((byte, index) => byte ^ key[index % key.length])) }
    case 'reverse-bytes': return bytes.slice().reverse()
    case 'reverse-text': return textBytes(Array.from(bytesText(bytes)).reverse().join(''))
    case 'rot13': return textBytes(bytesText(bytes).replace(/[a-z]/gi, char => String.fromCharCode(char.charCodeAt(0) + (char.toLowerCase() <= 'm' ? 13 : -13))))
    case 'uppercase': return textBytes(bytesText(bytes).toUpperCase())
    case 'lowercase': return textBytes(bytesText(bytes).toLowerCase())
    case 'trim': return textBytes(bytesText(bytes).trim())
    case 'remove-whitespace': return textBytes(bytesText(bytes).replace(/\s+/g, ''))
    case 'normalize-lines': return textBytes(bytesText(bytes).replace(/\r\n?/g, '\n'))
    case 'sort-lines': return textBytes(bytesText(bytes).replace(/\r\n?/g, '\n').split('\n').sort().join('\n'))
    case 'unique-lines': return textBytes([...new Set(bytesText(bytes).replace(/\r\n?/g, '\n').split('\n'))].join('\n'))
    case 'replace': {
      if (!step.argument) throw Error('Find text cannot be empty.')
      const input = bytesText(bytes); let cursor = 0, outputLength = input.length
      while (true) { const found = input.indexOf(step.argument, cursor); if (found < 0) break; outputLength += step.replacement.length - step.argument.length; if (outputLength > MAX_BYTES) throw Error('Replacement exceeds the 8 MiB limit.'); cursor = found + step.argument.length }
      return textBytes(input.split(step.argument).join(step.replacement))
    }
    default: throw Error('Unsupported recipe operation.')
  }
}
export function validateRecipe(value: unknown): Step[] {
  if (!Array.isArray(value) || value.length > MAX_STEPS) throw Error('A recipe must contain at most 32 steps.')
  const ids = new Set<string>()
  return value.map((step: unknown) => {
    if (!step || typeof step !== 'object') throw Error('Invalid recipe step.')
    const item = step as Record<string, unknown>
    if (!operationNames.has(String(item.operation)) || !Number.isInteger(item.repeat) || Number(item.repeat) < 1 || Number(item.repeat) > 10 || typeof item.enabled !== 'boolean' || typeof item.argument !== 'string' || typeof item.replacement !== 'string' || item.argument.length > 65536 || item.replacement.length > 65536) throw Error('Invalid operation, repetition count, or options in recipe.')
    const id = typeof item.id === 'string' && item.id.length < 100 && !ids.has(item.id) ? item.id : makeId(); ids.add(id)
    return { id, operation: item.operation as Operation, repeat: Number(item.repeat), enabled: item.enabled, argument: item.argument, replacement: item.replacement }
  })
}
export async function runRecipe(input: string, format: InputFormat, steps: Step[], until?: string): Promise<RunResult> {
  const started = performance.now(), trace: Trace[] = []; let bytes = new Uint8Array(), failedStep: string | undefined
  try {
    const valid = validateRecipe(steps); bytes = parseInput(input, format)
    for (const step of valid) {
      if (!step.enabled) continue
      failedStep = step.id
      const before = bytes.length, start = performance.now()
      for (let round = 0; round < step.repeat; round++) bytes = bounded(await applyStep(bytes, step))
      let preview: string, binary = false
      try { preview = bytesText(bytes).slice(0, 300) } catch { preview = bytesHex(bytes.subarray(0, 64)); binary = true }
      trace.push({ id: step.id, label: operationLabel(step.operation) + (step.repeat > 1 ? ` ×${step.repeat}` : ''), before, after: bytes.length, milliseconds: performance.now() - start, preview, binary })
      if (step.id === until) break
    }
    return { bytes, trace, error: '', milliseconds: performance.now() - started }
  } catch (error) { return { bytes, trace, failedStep, error: error instanceof Error ? error.message : 'Transformation failed.', milliseconds: performance.now() - started } }
}
export interface Suggestion { operation: Operation; reason: string }
export function detectEncodings(bytes: Uint8Array): Suggestion[] {
  const found: Suggestion[] = []
  if (bytes[0] === 0xff && bytes[1] === 0xfe) found.push({ operation: 'utf16le-decode', reason: 'UTF-16 LE byte-order mark' })
  if (bytes[0] === 0xfe && bytes[1] === 0xff) found.push({ operation: 'utf16be-decode', reason: 'UTF-16 BE byte-order mark' })
  if (bytes[0] === 0x1f && bytes[1] === 0x8b) found.push({ operation: 'gzip-decompress', reason: 'Gzip magic bytes' })
  if (bytes.length > 2 && bytes[0] === 0x78 && ((bytes[0] << 8) + bytes[1]) % 31 === 0) found.push({ operation: 'deflate-decompress', reason: 'Zlib header' })
  let text: string
  try { text = bytesText(bytes) } catch { return found }
  if (/%[\da-f]{2}/i.test(text)) found.push({ operation: 'url-decode', reason: 'Percent-encoded bytes' })
  if (/&(?:#x[\da-f]+|#\d+|[a-z][\da-z]*);/i.test(text)) found.push({ operation: 'html-decode', reason: 'HTML entities' })
  if (/\\(?:u[\da-f]{4}|u\{[\da-f]+\}|x[\da-f]{2})/i.test(text)) found.push({ operation: 'unicode-decode', reason: 'Unicode escapes' })
  if (/^\s*"(?:[^"\\]|\\.)*"\s*$/.test(text)) found.push({ operation: 'json-unescape', reason: 'Quoted JSON string' })
  const clean = text.trim()
  if (/^data:[^,]*,/i.test(clean)) found.push({ operation: 'data-uri-decode', reason: 'Data URI wrapper' })
  if (/^\d{1,3}(?:[\s,;]+\d{1,3}){2,}$/.test(clean)) found.push({ operation: 'decimal-decode', reason: 'Separated decimal bytes' })
  if (/^[A-Z2-7]+={0,6}$/.test(clean) && clean.length >= 4) { try { base32Decode(clean); found.push({ operation: 'base32-decode', reason: 'Canonical Base32' }) } catch { /* Invalid Base32 candidate. */ } }
  if (/^(?:0x)?(?:[\da-f]{2}\s*){2,}$/i.test(clean)) found.push({ operation: 'hex-decode', reason: 'Hex byte pairs' })
  if (/^(?:[01]{8}\s*){2,}$/.test(clean)) found.unshift({ operation: 'binary-decode', reason: 'Eight-bit groups' })
  if (clean.length >= 4) {
    for (const [operation, url] of [['base64-decode', false], ['base64url-decode', true]] as const) {
      if (url && !/[-_]/.test(clean)) continue
      try {
        const decoded = fromBase64(clean, url)
        if (decoded[0] === 0x1f && decoded[1] === 0x8b || decoded[0] === 0x78 && ((decoded[0] << 8) + decoded[1]) % 31 === 0) { found.push({ operation, reason: 'Base64 containing compressed data' }); break }
        const readable = bytesText(decoded)
        let hasControls = false; for (const char of readable) { const code = char.codePointAt(0)!; if (code < 32 && ![9, 10, 13].includes(code) || code === 127) { hasControls = true; break } }
        if (readable.length && !hasControls && decoded.length < bytes.length) { found.push({ operation, reason: 'Canonical Base64 containing UTF-8 text' }); break }
      } catch { /* Candidate did not validate. */ }
    }
  }
  return found
}
