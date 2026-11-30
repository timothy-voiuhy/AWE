import { applyStep, bytesHex, bytesText, makeStep, operationLabel, parseInput, type InputFormat, type Operation, type RunResult, type Step, type Trace } from './engine'

export type SearchMode = 'fast' | 'deep'
export interface SearchOptions { mode?: SearchMode; timeLimitMs?: number; maxStates?: number; maxAttempts?: number; maxDepth?: number; signal?: AbortSignal; onProgress?: (progress: SearchProgress) => void }
export interface SearchProgress { visited: number; attempts: number; elapsedMs: number }
export interface DecodeCandidate { id: string; steps: Step[]; score: number; preview: string; bytes: number; binary: boolean; evidence: string[] }
export interface SearchReport extends SearchProgress { mode: SearchMode; duplicates: number; limits: string[]; candidates: DecodeCandidate[]; appliedId: string | null; baselineScore: number }
export interface AutoDecodeResult { steps: Step[]; result: RunResult; report: SearchReport }
const profiles = {
  fast: { time: 250, states: 96, attempts: 256, depth: 12, beam: 12, work: 24 * 1048576, retained: 16 * 1048576, stateBytes: 2 * 1048576 },
  deep: { time: 1500, states: 320, attempts: 1000, depth: 24, beam: 24, work: 96 * 1048576, retained: 32 * 1048576, stateBytes: 8 * 1048576 },
}
interface Hint { operation: Operation; reason: string; strength: number; risk?: number }
interface Analysis { percentEncoded?: boolean; preview: string; binary: boolean; score: number; intrinsicScore: number; structured: boolean; hints: Hint[] }
interface Node { id: string; bytes: Uint8Array; steps: Step[]; trace: Trace[]; analysis: Analysis; score: number; priority: number; risk: number; evidence: string[]; order: number; children: Node[]; expanded: boolean }
function isBase64Shape(value: string): boolean {
  if (!/^[A-Za-z\d+/_-]+={0,2}$/.test(value)) return false
  const raw = value.replace(/=+$/, ''), remainder = raw.length % 4
  if (remainder === 1 || value.includes('=') && value.length % 4 !== 0) return false
  const last = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'.indexOf(raw.at(-1)!.replace('-', '+').replace('_', '/'))
  return remainder === 2 ? (last & 15) === 0 : remainder === 3 ? (last & 3) === 0 : true
}
const rot13 = (value: string) => value.replace(/[a-z]/gi, char => String.fromCharCode(char.charCodeAt(0) + (char.toLowerCase() <= 'm' ? 13 : -13)))
function fileType(bytes: Uint8Array): string | undefined {
  const first = bytesHex(bytes.subarray(0, 8))
  if (first.startsWith('89504e470d0a1a0a')) return 'PNG image'
  if (first.startsWith('ffd8ff')) return 'JPEG image'
  if (first.startsWith('474946383761') || first.startsWith('474946383961')) return 'GIF image'
  if (first.startsWith('255044462d')) return 'PDF document'
  if (first.startsWith('504b0304') || first.startsWith('504b0506')) return 'ZIP archive'
  if (first.startsWith('0061736d')) return 'WebAssembly module'
  return undefined
}
function inspect(bytes: Uint8Array, mode: SearchMode, allowSpeculation = true): Analysis {
  const hints: Hint[] = []
  if (bytes[0] === 0x1f && bytes[1] === 0x8b) hints.push({ operation: 'gzip-decompress', reason: 'Gzip magic bytes', strength: 1 })
  if (bytes.length > 2 && (bytes[0] & 15) === 8 && ((bytes[0] << 8) + bytes[1]) % 31 === 0 && bytes[0] >>> 4 <= 7) hints.push({ operation: 'deflate-decompress', reason: 'Valid zlib header', strength: 1 })
  if (bytes[0] === 0xff && bytes[1] === 0xfe) hints.push({ operation: 'utf16le-decode', reason: 'UTF-16 little-endian byte-order mark', strength: 1 })
  else if (bytes[0] === 0xfe && bytes[1] === 0xff) hints.push({ operation: 'utf16be-decode', reason: 'UTF-16 big-endian byte-order mark', strength: 1 })
  else if (bytes.length >= 8 && bytes.length % 2 === 0) {
    let evenZeros = 0, oddZeros = 0; const pairs = Math.min(bytes.length / 2, 256)
    for (let index = 0; index < pairs; index++) { if (!bytes[index * 2]) evenZeros++; if (!bytes[index * 2 + 1]) oddZeros++ }
    if (oddZeros / pairs > .55 && evenZeros / pairs < .1) hints.push({ operation: 'utf16le-decode', reason: 'Alternating zero bytes indicate UTF-16 LE', strength: .95 })
    if (evenZeros / pairs > .55 && oddZeros / pairs < .1) hints.push({ operation: 'utf16be-decode', reason: 'Alternating zero bytes indicate UTF-16 BE', strength: .95 })
  }
  const signature = fileType(bytes)
  let text: string
  try { text = bytesText(bytes) } catch { return { preview: bytesHex(bytes.subarray(0, 64)), binary: true, score: signature ? 96 : 5, intrinsicScore: signature ? 96 : 5, structured: Boolean(signature), hints } }
  const sample = text.slice(0, 8192), clean = text.trim(), compact = text.replace(/\s/g, '')
  let controls = 0, count = 0
  for (const char of sample) { const code = char.codePointAt(0)!; count++; if (code < 32 && ![9, 10, 13].includes(code) || code >= 127 && code <= 159) controls++ }
  const readable = count ? 1 - controls / count : 1
  let score = text.length ? 58 + 17 * readable - 95 * (1 - readable) : 72, structured = false
  if (/[\p{L}\p{N}]{2,}[ \t\r\n]+[\p{L}\p{N}]{2,}/u.test(sample)) score += 7
  if (readable > .99) {
    if ((clean.startsWith('{') && clean.endsWith('}')) || (clean.startsWith('[') && clean.endsWith(']'))) {
      try { if (bytes.length <= 1048576) JSON.parse(clean); structured = true; score = bytes.length <= 1048576 ? 99 : 96 } catch { /* Invalid structure should not receive a JSON bonus. */ }
    }
    if (/^(?:HTTP\/\d(?:\.\d)? \d{3}|(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS) \S+ HTTP\/)/.test(clean)) { score = 99; structured = true }
    else if (/^<(?:\?xml\b|!doctype\b|[\w:-]+(?:\s[^<>]*|))>/i.test(clean) && /<\/[\w:-]+>\s*$/.test(clean)) { score = Math.max(score, 94); structured = true }
    else if (/^https?:\/\/[^\s<>]+$/i.test(clean)) { score = Math.max(score, 94); structured = true }
  }
  if (/^data:[^,]*,/i.test(clean)) hints.push({ operation: 'data-uri-decode', reason: 'Complete data: URI wrapper', strength: 1 })
  const percent = /%[\da-f]{2}/i.test(text)
  if (percent) hints.push({ operation: 'url-decode', reason: 'Percent-encoded bytes (literal plus preserved)', strength: .95 })
  if (text.includes('+') && (percent || /^[\p{L}\p{N}]+(?:\+[\p{L}\p{N}]+)+$/u.test(clean))) hints.push({ operation: 'form-decode', reason: 'Possible form encoding: plus may represent a space', strength: percent ? .9 : .45, risk: 1 })
  if (/&(?:#x[\da-f]+|#\d+|[a-z][\da-z]*);/i.test(text)) hints.push({ operation: 'html-decode', reason: 'Semicolon-terminated HTML entities', strength: .98 })
  if (/\\(?:u[\da-f]{4}|u\{[\da-f]+\}|x[\da-f]{2})/i.test(text)) hints.push({ operation: 'unicode-decode', reason: 'Unicode or JavaScript escape sequences', strength: .98 })
  if (/^"(?:[^"\\]|\\.)*"$/.test(clean)) hints.push({ operation: 'json-unescape', reason: 'Quoted JSON string', strength: 1 })
  if (/^(?:0x)?(?:[\da-f]{2}\s*){2,}$/i.test(clean)) hints.push({ operation: 'hex-decode', reason: 'Complete hexadecimal byte pairs', strength: .9 })
  if (/^(?:[01]{8}\s*)+$/.test(clean)) hints.push({ operation: 'binary-decode', reason: 'Complete eight-bit byte groups', strength: .98 })
  if (/^\d{1,3}(?:[\s,;]+\d{1,3}){2,}$/.test(clean)) hints.push({ operation: 'decimal-decode', reason: 'Separated decimal byte values', strength: .9 })
  if (compact.length >= 4 && isBase64Shape(compact)) hints.push({ operation: /[-_]/.test(compact) ? 'base64url-decode' : 'base64-decode', reason: 'Base64 alphabet and plausible length; decode must validate padding bits', strength: /[ \t]/.test(text) && !/[=\r\n]/.test(text) ? .25 : /[=+/_-]/.test(compact) ? .9 : .65 })
  if (compact.length >= 4 && /^[A-Z2-7]+={0,6}$/.test(compact) && [0, 2, 4, 5, 7].includes(compact.replace(/=+$/, '').length % 8)) hints.push({ operation: 'base32-decode', reason: 'RFC 4648 Base32 alphabet and length', strength: .85 })
  if (allowSpeculation && !structured && text.length >= 8 && text.length <= (mode === 'deep' ? 262144 : 65536)) {
    const reversed = Array.from(clean).reverse().join('')
    // Speculative operations are admitted only if they expose a recognizable
    // envelope. This avoids turning arbitrary plaintext into a different word.
    if ((/^=[A-Za-z\d+/_=-]+$/.test(clean) || mode === 'deep' && /^[A-Za-z\d+/_=-]+$/.test(clean)) && isBase64Shape(reversed) || /^(?:>~.*~<|>[^\n]+<|.*:atad)$/s.test(clean) && inspect(new TextEncoder().encode(reversed), mode, false).hints.some(hint => hint.strength >= .9)) hints.push({ operation: 'reverse-text', reason: 'Reversal exposes a recognized encoding envelope', strength: .7, risk: 6 })
    if ((mode === 'deep' || /=$/.test(compact)) && /^[A-Za-z\d+/=_-]+$/.test(compact)) {
      const rotated = rot13(text)
      const rotatedHints = inspect(new TextEncoder().encode(rotated), mode, false).hints
      if (rotatedHints.some(hint => ['base64-decode', 'base64url-decode', 'base32-decode'].includes(hint.operation))) hints.push({ operation: 'rot13', reason: 'ROT13 may reveal another encoded envelope', strength: .4, risk: 9 })
    }
  }
  if (signature) { score = 96; structured = true }
  const intrinsicScore = Math.max(0, Math.min(100, score))
  if (!signature && !structured && hints.length) score -= Math.min(28, Math.max(...hints.map(hint => hint.strength)) * 24)
  const unique = new Map<Operation, Hint>(); for (const hint of hints) if (!unique.has(hint.operation)) unique.set(hint.operation, hint)
  return { percentEncoded: percent, preview: readable < .85 ? bytesHex(bytes.subarray(0, 64)) : sample.slice(0, 300), binary: readable < .85, score: Math.max(0, Math.min(100, score)), intrinsicScore, structured, hints: [...unique.values()].sort((a, b) => b.strength - a.strength) }
}
function fingerprint(bytes: Uint8Array): string {
  let hash = 2166136261
  const stride = Math.max(1, Math.floor(bytes.length / 4096))
  for (let index = 0; index < bytes.length; index += stride) hash = Math.imul(hash ^ bytes[index], 16777619)
  return `${bytes.length}:${hash >>> 0}`
}
function equalBytes(first: Uint8Array, second: Uint8Array): boolean { if (first.length !== second.length) return false; for (let index = 0; index < first.length; index++) if (first[index] !== second[index]) return false; return true }
export async function smartDecode(input: string, format: InputFormat, options: SearchOptions = {}): Promise<AutoDecodeResult> {
  const started = performance.now(), mode = options.mode || 'fast', profile = profiles[mode]
  const budget = Math.max(0, Math.min(options.timeLimitMs ?? profile.time, 5000)), maxStates = Math.max(1, Math.min(options.maxStates ?? profile.states, 512)), maxAttempts = Math.max(0, Math.min(options.maxAttempts ?? profile.attempts, 1600)), maxDepth = Math.max(0, Math.min(options.maxDepth ?? profile.depth, 32))
  const initial = parseInput(input, format), baseline = inspect(initial, mode), root: Node = { id: 'original', bytes: initial, steps: [], trace: [], analysis: baseline, score: baseline.score, priority: 1000, risk: 0, evidence: [], order: 0, children: [], expanded: false }
  const seen = new Map<string, Node[]>(), limits = new Set<string>(), discovered: Node[] = [], frontier = [root]
  seen.set(fingerprint(initial), [root])
  let attempts = 0, visited = 1, duplicates = 0, retained = initial.length, work = 0, lastProgress = started, serial = 0
  const progress = () => ({ visited, attempts, elapsedMs: performance.now() - started })
  const stopped = () => { if (options.signal?.aborted) { limits.add('cancelled'); return true }; if (performance.now() - started >= budget) { limits.add('time'); return true }; if (visited >= maxStates) { limits.add('states'); return true }; if (attempts >= maxAttempts) { limits.add('attempts'); return true }; return false }
  while (frontier.length && !stopped()) {
    frontier.sort((a, b) => b.priority - a.priority || a.steps.length - b.steps.length || a.order - b.order)
    const node = frontier.shift()!
    if (node.bytes.length > profile.stateBytes) { limits.add('input size'); continue }
    if (node.steps.length >= maxDepth) { if (node.analysis.hints.length) limits.add('depth'); continue }
    let fullyExpanded = true
    for (const hint of node.analysis.hints) {
      if (stopped()) { fullyExpanded = false; break }
      // Once percent/form decoding has exposed a literal plus, interpreting
      // that plus again as a space needs a new percent-encoded envelope.
      if (hint.operation === 'form-decode' && !node.analysis.percentEncoded && ['url-decode', 'form-decode'].includes(node.steps.at(-1)?.operation || '')) continue
      if (work + node.bytes.length > profile.work) { limits.add('work'); frontier.length = 0; fullyExpanded = false; break }
      attempts++; work += node.bytes.length
      const step = makeStep(hint.operation), before = performance.now()
      let bytes: Uint8Array
      try { bytes = await applyStep(node.bytes, step) } catch { continue }
      if (options.signal?.aborted) { limits.add('cancelled'); fullyExpanded = false; break }
      const hash = fingerprint(bytes), bucket = seen.get(hash)
      const duplicate = bucket?.find(value => equalBytes(value.bytes, bytes))
      if (duplicate) { duplicates++; if (duplicate !== node) node.children.push(duplicate); continue }
      if (retained + bytes.length > profile.retained) { limits.add('memory'); fullyExpanded = false; continue }
      retained += bytes.length; visited++
      const analysis = inspect(bytes, mode), steps = [...node.steps, step], risk = node.risk + (hint.risk || 0), score = Math.max(0, analysis.score - steps.length * .35 - risk)
      const trace: Trace = { id: step.id, label: operationLabel(step.operation), before: node.bytes.length, after: bytes.length, milliseconds: performance.now() - before, preview: analysis.preview, binary: analysis.binary }
      const child: Node = { id: `candidate-${++serial}`, bytes, steps, trace: [...node.trace, trace], analysis, score, priority: score + (analysis.hints.length ? 25 * Math.max(...analysis.hints.map(item => item.strength)) : 0), risk, evidence: [...node.evidence, hint.reason], order: serial, children: [], expanded: false }
      seen.set(hash, [...(bucket || []), child]); node.children.push(child)
      discovered.push(child); if (analysis.hints.length) frontier.push(child)
      if (frontier.length > profile.beam) { frontier.sort((a, b) => b.priority - a.priority || a.order - b.order); frontier.length = profile.beam; limits.add('beam') }
      if (performance.now() - lastProgress > 20) { options.onProgress?.(progress()); await new Promise(resolve => setTimeout(resolve, 0)); lastProgress = performance.now() }
    }
    node.expanded = fullyExpanded
  }
  // A readable terminal such as "test" or "1234" can itself resemble an
  // encoding. Once its credible next decodes are exhausted and produce only
  // noise, restore its readability score rather than preferring the wrapper.
  for (const node of [root, ...discovered]) {
    if (!node.expanded || node.analysis.structured || node.analysis.intrinsicScore < 60) continue
    const credible = node.children.filter(child => child.risk <= node.risk)
    if (credible.every(child => child.analysis.intrinsicScore < 55) && node.children.every(child => !child.analysis.hints.some(hint => hint.strength >= .8 && !hint.risk))) node.score = Math.max(node.score, node.analysis.intrinsicScore - node.steps.length * .35 - node.risk)
  }
  discovered.sort((a, b) => b.score - a.score || a.steps.length - b.steps.length || a.order - b.order)
  // Keep ambiguity visible. A result needs a meaningful readability/structure
  // gain before replacing input; scores express ranking, not probabilities.
  const winner = discovered.find(node => node.score >= root.score + 6 && node.score >= 60) || root
  const candidates = discovered.slice(0, 8).map(node => ({ id: node.id, steps: node.steps, score: Math.round(node.score), preview: node.analysis.preview, bytes: node.bytes.length, binary: node.analysis.binary, evidence: node.evidence }))
  const report: SearchReport = { ...progress(), mode, duplicates, limits: [...limits], candidates, appliedId: winner === root ? null : winner.id, baselineScore: Math.round(root.score) }
  options.onProgress?.(progress())
  return { steps: winner.steps, result: { bytes: winner.bytes, trace: winner.trace, error: '', milliseconds: report.elapsedMs }, report }
}
