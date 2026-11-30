import { createTwoFilesPatch, diffArrays, diffChars, diffWordsWithSpace } from 'diff'
import { bytesText, parseInput, type InputFormat } from '../decoder/engine'
import { compareJson, parseJson, renderJson, validatePointers, type FieldChange } from './json'

export const MAX_INPUT = 2 * 1048576
export type CompareMode = 'auto' | 'text' | 'json' | 'http' | 'bytes'
export interface CompareOptions { mode: CompareMode; ignoreCase: boolean; whitespace: 'exact' | 'trim' | 'all'; normalizeEol: boolean; sortJson: boolean; ignoredPaths: string; ignoredHeaders: string; httpJson: boolean; highlight: 'words' | 'characters'; context: number }
export const defaultOptions: CompareOptions = { mode: 'auto', ignoreCase: false, whitespace: 'exact', normalizeEol: false, sortJson: true, ignoredPaths: '', ignoredHeaders: '', httpJson: true, highlight: 'words', context: 3 }
export interface CompareInput { value: string; format: InputFormat; name: string }
export interface InlinePart { text: string; changed: boolean }
export interface DiffRow { kind: 'same' | 'added' | 'removed' | 'changed'; left?: string; right?: string; leftLine?: number; rightLine?: number; leftParts?: InlinePart[]; rightParts?: InlinePart[]; group?: number }
export interface CompareResult { bytesLeft?: Uint8Array; bytesRight?: Uint8Array; byteRowOffsets?: number[]; mode: Exclude<CompareMode, 'auto'>; rows: DiffRow[]; fields: FieldChange[]; leftText: string; rightText: string; stats: { leftBytes: number; rightBytes: number; added: number; removed: number; modified: number; groups: number; rawEqual: boolean; equivalent: boolean; byteChanges?: number; firstByte?: number }; byteRanges: Array<{ offset: number; length: number }>; patch: string; notices: string[]; milliseconds: number }
const encode = new TextEncoder()
const httpStart = /^(?:HTTP\/\d(?:\.\d)? \d{3}|[A-Z]+ \S+ HTTP\/\d)/
function equalBytes(a: Uint8Array, b: Uint8Array): boolean { return a.length === b.length && a.every((value, index) => value === b[index]) }
function normalize(value: string, options: CompareOptions): string { let out = options.normalizeEol ? value.replace(/\r\n?/g, '\n') : value; if (options.whitespace === 'trim') out = out.trim(); if (options.whitespace === 'all') out = out.replace(/\s/g, ''); return options.ignoreCase ? out.toLowerCase() : out }
function tokenizeLines(value: string): string[] { return value.match(/[^\n]*\n|[^\n]+$/g) || [] }
function bodyHttp(value: string, options: CompareOptions): { text: string; json?: string } {
  const separator = /\r?\n\r?\n/.exec(value), head = separator ? value.slice(0, separator.index) : value, body = separator ? value.slice(separator.index + separator[0].length) : ''
  const lines = head.split(/\r?\n/), start = lines.shift() || ''
  if (!httpStart.test(start)) throw Error('HTTP mode requires a request or response start line.')
  const ignored = new Set(options.ignoredHeaders.split(/[\n,]/).map(name => name.trim().toLowerCase()).filter(Boolean))
  const pairs: Array<[string, string]> = []
  for (const line of lines) {
    if (/^[ \t]/.test(line) && pairs.length) { pairs[pairs.length - 1][1] += ' ' + line.trim(); continue }
    const colon = line.indexOf(':'); if (colon < 1) throw Error('Malformed HTTP header. Use Text mode to compare the exact capture.')
    const name = line.slice(0, colon).toLowerCase()
    if (!/^[!#$%&'*+.^_`|~\w-]+$/.test(name)) throw Error('Invalid HTTP header name.')
    pairs.push([name, line.slice(colon + 1).trim()])
  }
  const kept = pairs.filter(([name]) => !ignored.has(name))
  kept.sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
  let comparisonBody = body, json: string | undefined
  const contentType = pairs.find(([name]) => name === 'content-type')?.[1] || ''
  if (options.httpJson && /(?:^|[+/])json(?:;|$)/i.test(contentType) && body.trim()) {
    try { comparisonBody = renderJson(parseJson(body), options.sortJson, validatePointers(options.ignoredPaths)); json = comparisonBody }
    catch (error) { throw Error(`HTTP JSON body: ${(error as Error).message}`) }
  }
  return { text: [start, ...kept.map(([name, content]) => `${name}: ${content}`)].join('\n') + '\n\n' + comparisonBody, json }
}
function inline(a: string, b: string, options: CompareOptions): { leftParts?: InlinePart[]; rightParts?: InlinePart[] } {
  if (a.length + b.length > 16000) return {}
  const pieces = options.highlight === 'characters' ? diffChars(a, b, { ignoreCase: options.ignoreCase, timeout: 15, maxEditLength: 2000 }) : diffWordsWithSpace(a, b, { ignoreCase: options.ignoreCase, timeout: 15, maxEditLength: 2000 })
  if (!pieces) return {}
  return { leftParts: pieces.filter(part => !part.added).map(part => ({ text: part.value, changed: part.removed })), rightParts: pieces.filter(part => !part.removed).map(part => ({ text: part.value, changed: part.added })) }
}
export function compareInputs(left: CompareInput, right: CompareInput, options: CompareOptions): CompareResult {
  const started = performance.now(), aBytes = parseInput(left.value, left.format), bBytes = parseInput(right.value, right.format), notices: string[] = []
  if (aBytes.length > MAX_INPUT || bBytes.length > MAX_INPUT) throw Error('Comparison inputs are limited to 2 MiB each.')
  let a = '', b = '', binary = false
  try { a = bytesText(aBytes); b = bytesText(bBytes) } catch { binary = true }
  let mode = options.mode
  if (mode === 'auto') {
    mode = binary || a.includes('\0') || b.includes('\0') || left.format !== 'text' || right.format !== 'text' ? 'bytes' : httpStart.test(a) && httpStart.test(b) ? 'http' : 'text'
    if (mode === 'text' && /^[\s]*[{[]/.test(a) && /^[\s]*[{[]/.test(b)) { try { parseJson(a); parseJson(b); mode = 'json' } catch { notices.push('Auto detected JSON-like input that could not be parsed losslessly; comparing raw text.') } }
  }
  if (binary && mode !== 'bytes') throw Error('Input contains non-UTF-8 bytes. Choose Bytes mode to compare it without losing data.')
  const rawLeft = a, rawRight = b
  const byteRowOffsets: number[] = []
  const rows: DiffRow[] = [], fields: FieldChange[] = [], byteRanges: Array<{ offset: number; length: number }> = []
  const stats: CompareResult['stats'] = { leftBytes: aBytes.length, rightBytes: bBytes.length, added: 0, removed: 0, modified: 0, groups: 0, rawEqual: equalBytes(aBytes, bBytes), equivalent: false }
  if (mode === 'bytes') {
    let previous = -2, byteChanges = 0, rangeCount = 0
    let currentRange: { offset: number; length: number } | undefined
    for (let index = 0; index < Math.max(aBytes.length, bBytes.length); index++) if (aBytes[index] !== bBytes[index]) {
      if (stats.firstByte === undefined) stats.firstByte = index
      byteChanges++
      const rowOffset = Math.floor(index / 16) * 16
      if (byteRowOffsets.at(-1) !== rowOffset) byteRowOffsets.push(rowOffset)
      if (index !== previous + 1) { rangeCount++; currentRange = byteRanges.length < 20000 ? { offset: index, length: 1 } : undefined; if (currentRange) byteRanges.push(currentRange) } else if (currentRange) currentRange.length++
      if (index >= aBytes.length) stats.added++; else if (index >= bBytes.length) stats.removed++; else stats.modified++
      previous = index
    }
    stats.byteChanges = byteChanges; stats.groups = rangeCount; stats.equivalent = byteChanges === 0
    if (rangeCount > 20000) notices.push('Navigation is limited to the first 20,000 changed byte ranges; the total byte count is exact.')
    return { bytesLeft: aBytes, bytesRight: bBytes, byteRowOffsets, mode, rows, fields, leftText: '', rightText: '', stats, byteRanges, patch: '', notices: ['Byte comparison uses absolute offsets. Insertions shift subsequent byte positions.'], milliseconds: performance.now() - started }
  }
  if (mode === 'json') {
    const patterns = validatePointers(options.ignoredPaths), leftNode = parseJson(a), rightNode = parseJson(b)
    fields.push(...compareJson(leftNode, rightNode, patterns))
    a = renderJson(leftNode, options.sortJson, patterns); b = renderJson(rightNode, options.sortJson, patterns)
    notices.push('JSON structure is compared losslessly. Arrays use index positions; numeric literals are kept exactly.')
  } else if (mode === 'http') {
    a = bodyHttp(a, options).text; b = bodyHttp(b, options).text
    notices.push('HTTP comparison normalizes header names/order and optional JSON bodies. Raw captures remain unchanged.')
  }
  if (encode.encode(a).length > 8 * MAX_INPUT || encode.encode(b).length > 8 * MAX_INPUT) throw Error('Formatted comparison exceeds its display limit. Use Text mode.')
  const aLines = tokenizeLines(a), bLines = tokenizeLines(b)
  if (aLines.length + bLines.length > 100000) throw Error('Too many lines for an interactive diff. Use Bytes mode or compare a smaller selection.')
  const lineOptions = mode === 'json' ? { ...options, ignoreCase: false, whitespace: 'exact' as const } : options
  if (mode === 'json' && (options.ignoreCase || options.whitespace !== 'exact')) notices.push('JSON values remain exact; text case/whitespace rules apply only in Text or HTTP modes.')
  const aKeys = aLines.map(line => normalize(line, lineOptions)), bKeys = bLines.map(line => normalize(line, lineOptions))
  const changes = diffArrays(aKeys, bKeys, { timeout: 1200, maxEditLength: 12000 })
  if (!changes) throw Error('The exact diff exceeded its complexity budget. Reduce input or use Bytes mode; no approximate diff was substituted.')
  let ai = 0, bi = 0, group = 0, highlightBudget = 0
  const inlineStarted = performance.now()
  for (let cursor = 0; cursor < changes.length; cursor++) {
    const change = changes[cursor]
    if (!change.added && !change.removed) { for (let index = 0; index < change.count; index++) { rows.push({ kind: 'same', left: aLines[ai], right: bLines[bi], leftLine: ++ai, rightLine: ++bi }) }; continue }
    group++
    const deleted: string[] = [], inserted: string[] = []
    while (cursor < changes.length && (changes[cursor].added || changes[cursor].removed)) {
      const block = changes[cursor]
      for (let index = 0; index < block.count; index++) { if (block.removed) deleted.push(aLines[ai++]); else inserted.push(bLines[bi++]) }
      cursor++
    }
    cursor--
    const aStart = ai - deleted.length, bStart = bi - inserted.length
    for (let index = 0; index < Math.max(deleted.length, inserted.length); index++) {
      const before = deleted[index], after = inserted[index], kind = before === undefined ? 'added' : after === undefined ? 'removed' : 'changed'
      const parts = kind === 'changed' && highlightBudget++ < 500 && performance.now() - inlineStarted < 250 ? inline(before, after, lineOptions) : {}
      rows.push({ kind, left: before, right: after, leftLine: before === undefined ? undefined : aStart + index + 1, rightLine: after === undefined ? undefined : bStart + index + 1, group, ...parts })
      if (kind === 'added') stats.added++; else if (kind === 'removed') stats.removed++; else stats.modified++
    }
  }
  stats.groups = group; stats.equivalent = group === 0
  if (highlightBudget > 500 || performance.now() - inlineStarted >= 250) notices.push('Inline highlights are limited to the first 500 modified lines; line differences remain complete.')
  const patch = createTwoFilesPatch(left.name.replace(/[\r\n\t]/g, '_'), right.name.replace(/[\r\n\t]/g, '_'), rawLeft, rawRight, '', '', { context: options.context, timeout: 1200, maxEditLength: 12000 })
  if (patch === undefined) notices.push('Unified patch export exceeded its complexity budget.')
  if (stats.equivalent && !stats.rawEqual) notices.push('Inputs differ in raw bytes but are equivalent under the selected comparison rules.')
  return { mode, rows, fields, leftText: a, rightText: b, stats, byteRanges, patch: patch || '', notices, milliseconds: performance.now() - started }
}
