import { describe, expect, it } from 'vitest'
import { smartDecode } from '../src/features/utilities/decoder/autoDecode'
import { bytesBase64, bytesHex, bytesText, makeStep, parseInput, runRecipe, type Operation } from '../src/features/utilities/decoder/engine'
const encode = async (value: string, operations: Operation[]) => {
  const result = await runRecipe(value, 'text', operations.map(operation => makeStep(operation)))
  expect(result.error).toBe('')
  return bytesText(result.bytes)
}

describe('contextual automatic decode search', () => {
  it.each([
    ['Base32', ['base32-encode']], ['Base64url', ['base64url-encode']], ['hex', ['hex-encode']],
    ['binary', ['binary-encode']], ['Unicode', ['unicode-encode']], ['HTML', ['html-all-encode']],
    ['JSON string', ['json-escape']], ['URL + Base32', ['base32-encode', 'url-all-encode']],
    ['Base64 + gzip', ['gzip-compress', 'base64-encode']], ['Base32 + zlib', ['deflate-compress', 'base32-encode']],
    ['HTML + JSON + URL + Base32 + gzip', ['gzip-compress', 'base32-encode', 'url-all-encode', 'json-escape', 'html-encode']],
  ] as Array<[string, Operation[]]>)('finds %s chains and produces a reproducible recipe', async (_name, operations) => {
    const original = '{"message":"hello 世界","ok":true}'
    const input = await encode(original, operations)
    const decoded = await smartDecode(input, 'text', { mode: 'deep' })
    expect(bytesText(decoded.result.bytes)).toBe(original)
    expect(decoded.report.appliedId).not.toBeNull()
    expect(decoded.report.candidates.length).toBeLessThanOrEqual(8)
    const replay = await runRecipe(input, 'text', decoded.steps)
    expect(replay.error).toBe(''); expect(bytesHex(replay.bytes)).toBe(bytesHex(decoded.result.bytes))
  })
  it.each(['test', '1234', 'longtest', 'hello'])('recognizes readable terminals that also resemble encodings: %s', async value => {
    for (const operation of ['hex-encode', 'base64-encode', 'base32-encode'] as const) {
      const source = await encode(value, [operation])
      const result = await smartDecode(source, 'text', { mode: 'deep' })
      expect(bytesText(result.result.bytes)).toBe(value)
    }
    expect((await smartDecode(value, 'text', { mode: 'deep' })).steps).toEqual([])
  })
  it.each(['utf16le-decode', 'utf16be-decode'] as const)('recognizes %s through a binary Base64 intermediate', async operation => {
    const input = 'hello UTF-16 世界', bytes: number[] = operation === 'utf16le-decode' ? [255, 254] : [254, 255]
    for (let index = 0; index < input.length; index++) { const unit = input.charCodeAt(index); bytes.push(...(operation === 'utf16le-decode' ? [unit & 255, unit >>> 8] : [unit >>> 8, unit & 255])) }
    const decoded = await smartDecode(bytesBase64(Uint8Array.from(bytes)), 'text')
    expect(bytesText(decoded.result.bytes)).toBe(input)
    expect(decoded.steps.map(step => step.operation)).toEqual(['base64-decode', operation])
  })
  it('follows decimal byte values and data URI envelopes', async () => {
    expect(bytesText((await smartDecode('104, 101, 108, 108, 111, 32, 119, 111, 114, 108, 100', 'text')).result.bytes)).toBe('hello world')
    const value = '{"ok":true}'
    const decoded = await smartDecode('data:application/json;base64,' + bytesBase64(new TextEncoder().encode(value)), 'text')
    expect(bytesText(decoded.result.bytes)).toBe(value)
    expect(decoded.steps[0].operation).toBe('data-uri-decode')
  })
  it('keeps URL and form interpretations as separate ranked alternatives', async () => {
    const decoded = await smartDecode('hello%2Bthere+world', 'text', { mode: 'deep' })
    const alternatives = await Promise.all(decoded.report.candidates.map(candidate => runRecipe('hello%2Bthere+world', 'text', candidate.steps)))
    const texts = alternatives.flatMap(result => { try { return [bytesText(result.bytes)] } catch { return [] } })
    expect(texts).toContain('hello+there+world')
    expect(texts).toContain('hello+there world')
    expect(bytesText(decoded.result.bytes)).toBe('hello+there world')
  })
  it('tries reversal only when it exposes a plausible encoding envelope', async () => {
    const encoded = bytesBase64(new TextEncoder().encode('hello world'))
    const result = await smartDecode(Array.from(encoded).reverse().join(''), 'text')
    expect(bytesText(result.result.bytes)).toBe('hello world')
    expect(result.steps.map(step => step.operation)).toEqual(['reverse-text', 'base64-decode'])
  })
  it('can bridge ROT13 into another encoding without looping forever', async () => {
    const encoded = bytesBase64(new TextEncoder().encode('{"message":"hello world"}'))
    const wrapped = await encode(encoded, ['rot13'])
    const result = await smartDecode(wrapped, 'text', { mode: 'deep' })
    expect(bytesText(result.result.bytes)).toBe('{"message":"hello world"}')
    expect(result.steps.map(step => step.operation)).toEqual(['rot13', 'base64-decode'])
    expect(result.report.visited).toBeLessThanOrEqual(320)
  })
  it('deduplicates identical results reached through different operation orders', async () => {
    const result = await smartDecode('&amp;%26', 'text', { mode: 'deep' })
    expect(result.report.duplicates).toBeGreaterThan(0)
    const values = await Promise.all(result.report.candidates.map(candidate => runRecipe('&amp;%26', 'text', candidate.steps)))
    expect(new Set(values.map(value => bytesHex(value.bytes))).size).toBe(values.length)
  })
  it.each(['plain words here', 'hello world', '{"path":"/api%20users","literal":"a+b"}', 'GET /api%20users HTTP/1.1\nHost: example.test\n\n'])('retains already meaningful input %s', async input => {
    const result = await smartDecode(input, 'text')
    expect(result.steps).toEqual([])
    expect(bytesText(result.result.bytes)).toBe(input)
  })
  it('returns recognizable binary output without losing bytes', async () => {
    const png = Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 13, 10, 26, 10, 0, 255])
    const result = await smartDecode(bytesBase64(png), 'text')
    expect(bytesHex(result.result.bytes)).toBe(bytesHex(png))
    expect(result.report.candidates[0].binary).toBe(true)
  })
  it('enforces depth, attempt, state, time and cancellation limits with explicit reports', async () => {
    const input = await encode('hello world', ['base64-encode', 'base64-encode', 'hex-encode'])
    const tests = [
      [{ maxDepth: 0 }, 'depth'], [{ maxAttempts: 0 }, 'attempts'], [{ maxStates: 1 }, 'states'], [{ timeLimitMs: 0 }, 'time'],
      [{ signal: AbortSignal.abort() }, 'cancelled'],
    ] as const
    for (const [options, limit] of tests) {
      const result = await smartDecode(input, 'text', options)
      expect(result.report.limits).toContain(limit)
      expect(result.steps).toEqual([])
      expect(result.report.attempts).toBe(0)
    }
  })
  it('leaves malformed envelopes intact and stops when no valid operation applies', async () => {
    for (const input of ['%%%%', '\\uZZZZ', 'data:text/plain;base64,%%%%']) {
      const result = await smartDecode(input, 'text')
      expect(bytesText(result.result.bytes)).toBe(input)
      expect(result.steps).toEqual([])
    }
  })
  it('bounds attempts and states while still returning discoveries and progress', async () => {
    const input = await encode('hello world', ['base64-encode', 'hex-encode'])
    const calls: number[] = []
    const result = await smartDecode(input, 'text', { maxAttempts: 1, onProgress: progress => calls.push(progress.attempts) })
    expect(result.report.attempts).toBe(1)
    expect(result.report.limits).toContain('attempts')
    expect(result.report.candidates).toHaveLength(1)
    expect(calls.at(-1)).toBe(1)
    const stateBound = await smartDecode(input, 'text', { maxStates: 2 })
    expect(stateBound.report.visited).toBe(2)
    expect(stateBound.report.limits).toContain('states')
  })
  it('reports Fast size limits without performing large speculative transformations', async () => {
    const input = 'a'.repeat(2 * 1048576 + 1)
    const result = await smartDecode(input, 'text', { timeLimitMs: 5000 })
    expect(result.report.limits).toContain('input size')
    expect(result.report.attempts).toBe(0)
    expect(result.steps).toEqual([])
  })
  it('keeps a best result found before the depth budget and exposes remaining layers', async () => {
    const input = await encode('hello world', ['base64-encode', 'url-all-encode'])
    const result = await smartDecode(input, 'text', { maxDepth: 1 })
    expect(result.report.limits).toContain('depth')
    expect(result.report.candidates.some(candidate => candidate.steps.length === 1)).toBe(true)
    expect(result.report.candidates.every(candidate => candidate.steps.length <= 1)).toBe(true)
  })
})
