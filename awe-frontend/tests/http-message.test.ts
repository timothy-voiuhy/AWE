import { describe, expect, it } from 'vitest'
import { contentTypeOf, detectBodyFormat, findJwts, formatMessage, replaceFormattedBody, serializeMessage, splitMessage } from '../src/features/testing/httpMessage'

const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
const token = `${encode({ alg: 'HS256', typ: 'JWT' })}.${encode({ sub: '研究者', exp: 1900000000 })}.signature`

describe('shared HTTP messages', () => {
  it('keeps repeated headers together and has exactly one header/body boundary', () => {
    const text = serializeMessage({ status_code: 200, headers: { 'Content-Type': 'application/json', 'Set-Cookie': ['a=1', 'b=2'] }, body: '{"ok":true}' })
    expect(text).toBe('HTTP/1.1 200\nContent-Type: application/json\nSet-Cookie: a=1\nSet-Cookie: b=2\n\n{"ok":true}')
    expect(contentTypeOf(text)).toBe('application/json')
    expect(splitMessage(text).body).toBe('{"ok":true}')
  })
  it('detects content from MIME types before sniffing and supports common structured bodies', () => {
    expect(detectBodyFormat('{}', 'Application/Problem+JSON; charset=utf-8')).toBe('json')
    expect(detectBodyFormat('<p>hello</p>', 'text/plain')).toBe('html')
    expect(detectBodyFormat('<root/>', 'application/xml')).toBe('xml')
    expect(detectBodyFormat('const a=1', 'application/javascript')).toBe('javascript')
    expect(detectBodyFormat('p{color:red}', 'text/css')).toBe('css')
  })
  it('formats JSON without changing headers, line endings, duplicate keys, or numeric precision', async () => {
    const head = 'POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 1\r\n\r\n'
    const original = head + '{"id":900719925474099312345,"key":1,"key":2,"escaped":"\\u0061"}'
    const formatted = await formatMessage(original, 'json')
    expect(formatted.startsWith(head)).toBe(true)
    expect(formatted).toContain('900719925474099312345')
    expect(formatted).toContain('"key": 1')
    expect(formatted).toContain('"key": 2')
    expect(formatted).toContain('\\u0061')
    expect(splitMessage(formatted).body.split('\n').length).toBeGreaterThan(3)
    expect(original).toBe(head + '{"id":900719925474099312345,"key":1,"key":2,"escaped":"\\u0061"}')
  })
  it('formats HTML, XML, JS, and CSS as text, preserving XML mixed content', async () => {
    expect(await formatMessage('<html><body><div>Hello</div><div>World</div></body></html>', 'html', true)).toContain('\n')
    const xml = '<root><!--comment--><p>Hello <b>world</b>!</p><x xml:space="preserve">  keep  </x></root>'
    const formatted = await formatMessage(xml, 'xml', true)
    expect(formatted).toContain('Hello <b>world</b>!')
    expect(formatted).toContain('  keep  ')
    expect(formatted).toContain('<!--comment-->')
    expect(await formatMessage('function x(){return 1;}', 'javascript', true)).toContain('\n')
    expect(await formatMessage('p{color:red}a{color:blue}', 'css', true)).toContain('\n')
  })
  it('rejects invalid or oversized formatting without offering a replacement', async () => {
    await expect(formatMessage('{invalid}', 'json', true)).rejects.toThrow()
    await expect(formatMessage('<root><broken></root>', 'xml', true)).rejects.toThrow()
    await expect(formatMessage('x'.repeat(1_000_001), 'html', true)).rejects.toThrow('1 MB')
  })
  it('updates an existing byte length only when formatting is applied to an editable message', () => {
    const original = 'POST / HTTP/1.1\r\nContent-Length: 1\r\n\r\nx'
    const formatted = 'POST / HTTP/1.1\r\nContent-Length: 1\r\n\r\n研究者'
    expect(replaceFormattedBody(original, formatted)).toBe('POST / HTTP/1.1\r\nContent-Length: 9\r\n\r\n研究者')
  })
})

describe('JWT discovery', () => {
  it('finds exact tokens in headers, cookies, URLs, and bodies and decodes UTF-8 locally', () => {
    const text = `Authorization: Bearer ${token}\nCookie: session=${token}; other=x\n?token=${token}&x=1\n{"token":"${token}"}`
    const matches = findJwts(text)
    expect(matches).toHaveLength(4)
    for (const match of matches) { expect(text.slice(match.from, match.to)).toBe(token); expect(match.payload.sub).toBe('研究者') }
  })
  it('supports unsigned tokens and rejects dotted identifiers or non-object payloads', () => {
    expect(findJwts(`${encode({ alg: 'none' })}.${encode({ sub: 'one' })}.`)).toHaveLength(1)
    for (const text of ['not.a.jwt', `${encode({ typ: 'JWT' })}.${encode({ sub: 'one' })}.abc`, `${encode({ alg: 'HS256' })}.${encode('hello')}.abc`, 'x'.repeat(100000)]) expect(findJwts(text)).toHaveLength(0)
  })
})
