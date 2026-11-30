import { describe, expect, it, vi, afterEach } from 'vitest'
import { bytesBase64, bytesHex, bytesText, detectEncodings, fromBase64, makeStep, MAX_BYTES, operations, parseInput, runRecipe, validateRecipe, type Operation } from '../src/features/utilities/decoder/engine'
import { smartDecode } from '../src/features/utilities/decoder/autoDecode'
import { loadWorkspace, newWorkspace, saveWorkspace, storageKey, validateWorkspace } from '../src/features/utilities/decoder/workspace'
const execute = (input: string, ...ids: Operation[]) => runRecipe(input, 'text', ids.map(id => makeStep(id)))
const text = (value: string) => new TextEncoder().encode(value)

describe('Decoder transformation engine', () => {
  it.each([
    ['base64-encode', 'base64-decode'], ['base64url-encode', 'base64url-decode'], ['base32-encode', 'base32-decode'],
    ['url-encode', 'url-decode'], ['url-all-encode', 'url-decode'], ['form-encode', 'form-decode'],
    ['hex-encode', 'hex-decode'], ['binary-encode', 'binary-decode'], ['html-encode', 'html-decode'],
    ['html-all-encode', 'html-decode'], ['unicode-encode', 'unicode-decode'], ['json-escape', 'json-unescape'],
    ['gzip-compress', 'gzip-decompress'], ['deflate-compress', 'deflate-decompress'],
  ] as [Operation, Operation][])('round trips UTF-8 and exact whitespace through %s / %s', async (encode, decode) => {
    const input = '  研究者 😀 + / &<>"\'\n\t\0\r\n'
    const result = await execute(input, encode, decode)
    expect(result.error).toBe(''); expect(bytesText(result.bytes)).toBe(input)
  })
  it('preserves invalid UTF-8 bytes through multiple conversions and offers explicit binary inspection', async () => {
    const result = await runRecipe('ff0080c328', 'hex', ['base64-encode', 'base64-decode', 'url-all-encode', 'url-decode', 'hex-encode', 'hex-decode'].map(id => makeStep(id as Operation)))
    expect(result.error).toBe(''); expect(bytesHex(result.bytes)).toBe('ff0080c328'); expect(() => bytesText(result.bytes)).toThrow('valid UTF-8')
  })
  it('supports repeated encoding/decoding and stage inspection', async () => {
    const first = { ...makeStep('url-encode'), repeat: 2 }, second = { ...makeStep('url-decode'), repeat: 2 }
    const encoded = await runRecipe('a b+%', 'text', [first, second], first.id)
    expect(bytesText(encoded.bytes)).toBe('a%2520b%252B%2525')
    const result = await runRecipe('a b+%', 'text', [first, second])
    expect(bytesText(result.bytes)).toBe('a b+%'); expect(result.trace).toHaveLength(2)
  })
  it.each(['a', '====', 'aGVsbG8===', 'aG=VsbG8', 'Zh==', 'Zm9=', 'a+b_', '-_8='])('rejects malformed standard Base64 %s', value => {
    expect(() => fromBase64(value)).toThrow()
  })
  it('supports unpadded Base64url and standards-based Base32 vectors', async () => {
    expect(bytesHex(fromBase64('-_8', true))).toBe('fbff')
    expect(bytesText((await execute('foobar', 'base32-encode')).bytes)).toBe('MZXW6YTBOI======')
    expect((await execute('MZ======', 'base32-decode')).error).toMatch('padding')
  })
  it('keeps URL plus literal unless form decoding is selected, and validates escapes', async () => {
    expect(bytesText((await execute('a+b%20c', 'url-decode')).bytes)).toBe('a+b c')
    expect(bytesText((await execute('a+b%20c', 'form-decode')).bytes)).toBe('a b c')
    expect((await execute('abc%G0', 'url-decode')).error).toMatch('byte 4')
    expect(bytesHex((await execute('%FF%00%80', 'url-decode')).bytes)).toBe('ff0080')
  })
  it('supports the complete named HTML entity table without executing markup', async () => {
    const result = await execute('&NotEqualTilde;&copy;&euro;&#x1F600;&lt;script&gt;', 'html-decode')
    expect(bytesText(result.bytes)).toBe('≂̸©€😀<script>')
  })
  it('handles JS code points, surrogate pairs and escaped backslashes strictly', async () => {
    expect(bytesText((await execute('\\uD83D\\uDE00 \\x41 \\u{1F600}', 'unicode-decode')).bytes)).toBe('😀 A 😀')
    expect(bytesText((await execute('\\\\u0041', 'unicode-decode')).bytes)).toBe('\\u0041')
    for (const invalid of ['\\uD800', '\\uZZZZ', '\\u{110000}', '\\x0', '\\']) expect((await execute(invalid, 'unicode-decode')).error).not.toBe('')
    expect((await execute('"\\ud800"', 'json-unescape')).error).toMatch('surrogate')
  })
  it('preserves duplicate JSON keys and large numeric literals', async () => {
    const input = '{"n":900719925474099312345,"n":1e999,"s":"x \\" y"}'
    const pretty = await execute(input, 'json-pretty')
    expect(pretty.error).toBe(''); expect(bytesText(pretty.bytes)).toContain('900719925474099312345'); expect(bytesText(pretty.bytes)).toContain('1e999')
    expect(bytesText((await execute(bytesText(pretty.bytes), 'json-minify')).bytes)).toBe(input)
  })
  it('matches standard digest vectors, and XOR preserves arbitrary bytes', async () => {
    expect(bytesText((await execute('abc', 'sha256')).bytes)).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
    const xor = { ...makeStep('xor'), argument: 'ff00' }
    const result = await runRecipe('ff00807f', 'hex', [xor, { ...xor, id: 'xor-second' }])
    expect(bytesHex(result.bytes)).toBe('ff00807f')
    expect((await execute('example', 'xor')).error).toMatch('key')
  })
  it('stops at the failed stage without silently applying later steps', async () => {
    const steps = [makeStep('base64-decode'), makeStep('hex-decode'), makeStep('uppercase')]
    const result = await runRecipe('aGVsbG8=', 'text', steps)
    expect(result.failedStep).toBe(steps[1].id); expect(bytesText(result.bytes)).toBe('hello'); expect(result.trace).toHaveLength(1)
  })
  it('smart-decodes nested representations and records the exact recipe', async () => {
    const encoded = await runRecipe('hello 世界', 'text', [{ ...makeStep('base64-encode'), repeat: 2 }, makeStep('url-all-encode')])
    const smart = await smartDecode(bytesText(encoded.bytes), 'text')
    expect(bytesText(smart.result.bytes)).toBe('hello 世界')
    expect(smart.steps.map(step => step.operation)).toEqual(['url-decode', 'base64-decode', 'base64-decode'])
    expect((await smartDecode('plain words here', 'text')).steps).toEqual([])
  })
  it('smart-decodes Base64-wrapped compressed content', async () => {
    const encoded = await execute('compressed 世界 content', 'gzip-compress', 'base64-encode')
    const result = await smartDecode(bytesText(encoded.bytes), 'text')
    expect(result.steps.map(step => step.operation)).toEqual(['base64-decode', 'gzip-decompress'])
    expect(bytesText(result.result.bytes)).toBe('compressed 世界 content')
  })
  it('stops decompression bombs and rejects invalid compressed streams', async () => {
    const data = new TextEncoder().encode('a'.repeat(MAX_BYTES + 1))
    const compressed = new Uint8Array(await new Response(new Blob([data]).stream().pipeThrough(new CompressionStream('gzip'))).arrayBuffer())
    const result = await execute(bytesBase64(compressed), 'base64-decode', 'gzip-decompress')
    expect(result.error).toMatch('8 MiB')
    expect((await execute('not a stream', 'gzip-decompress')).error).toMatch('Invalid gzip')
  })
  it('validates repeated stage IDs and handles text cleanup literally', async () => {
    const step = makeStep('trim'), validated = validateRecipe([step, step])
    expect(validated[0].id).not.toBe(validated[1].id)
    const result = await runRecipe('a.a.a', 'text', [{ ...makeStep('replace'), argument: '.', replacement: '$&' }])
    expect(bytesText(result.bytes)).toBe('a$&a$&a')
    expect(bytesText((await execute('b\r\na\r\nb', 'normalize-lines', 'unique-lines', 'sort-lines')).bytes)).toBe('a\nb')
  })
  it('bounds recipe size, repetitions and output growth', async () => {
    expect(() => validateRecipe([{ ...makeStep(), repeat: 99 }])).toThrow()
    expect(() => validateRecipe(Array.from({ length: 33 }, () => makeStep()))).toThrow()
    expect(() => validateRecipe([{ ...makeStep(), operation: 'eval' }])).toThrow()
    const result = await execute('a'.repeat(MAX_BYTES / 2 + 1), 'hex-encode')
    expect(result.error).toMatch('8 MiB')
    expect(operations.length).toBeGreaterThan(40)
  })
})

describe('Decoder persistent workspace', () => {
  afterEach(() => vi.unstubAllGlobals())
  it('validates untrusted imports and rejects duplicate buffers and unsupported operations', () => {
    const workspace = newWorkspace()
    expect(validateWorkspace(JSON.parse(JSON.stringify(workspace)))).toEqual(workspace)
    expect(() => validateWorkspace({ ...workspace, buffers: [workspace.buffers[0], workspace.buffers[0]] })).toThrow()
    expect(() => validateWorkspace({ ...workspace, version: 999 })).toThrow()
    expect(() => validateWorkspace({ ...workspace, buffers: [{ ...workspace.buffers[0], steps: [{ ...makeStep(), operation: 'execute' }] }] })).toThrow()
  })
  it('retains navigation state even when browser storage rejects writes', () => {
    vi.stubGlobal('localStorage', { getItem: () => null, setItem: () => { throw Error('Quota exceeded') } })
    const workspace = newWorkspace(); workspace.buffers[0].input = 'retain this\nexact input'
    const key = storageKey('quota-fixture')
    expect(saveWorkspace(key, workspace)).toBe(false)
    expect(loadWorkspace(key).buffers[0].input).toBe('retain this\nexact input')
    expect(storageKey('a')).not.toBe(storageKey('b')); expect(storageKey('')).toMatch('global')
  })
})
