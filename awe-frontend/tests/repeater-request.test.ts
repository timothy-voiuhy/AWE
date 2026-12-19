import { describe, expect, it } from 'vitest'
import { EditorState } from '@codemirror/state'
import { messageLineSeparator } from '../src/features/testing/httpLineEndings'
import { parseRepeaterRequest, requestContentLength, syncRawContentLength } from '../src/features/testing/repeaterRequest'

const request = { method: 'POST', url: 'https://example.test/old', headers: {}, body: '' }

describe('Repeater body framing', () => {
  it('counts UTF-8 bytes and updates all header casing variants without changing other headers', () => {
    const headers = { 'content-length': '1', 'Content-Length': '999', 'Content-Type': 'text/plain' }
    expect(requestContentLength(headers, '研究者😀\r\n')).toEqual({ 'content-length': '15', 'Content-Type': 'text/plain' })
    expect(headers['Content-Length']).toBe('999')
    expect(requestContentLength({ 'CONTENT-LENGTH': '9' }, '')).toEqual({ 'CONTENT-LENGTH': '0' })
    expect(requestContentLength({}, 'abc')).toEqual({}) // The transport supplies absent framing fields.
    expect(requestContentLength({}, '')).toEqual({})
  })
  it('omits Content-Length when Transfer-Encoding supplies framing', () => {
    expect(requestContentLength({ 'Content-Length': '4', 'Transfer-Encoding': 'chunked' }, 'abc')).toEqual({ 'Transfer-Encoding': 'chunked' })
    const value = 'POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 9\r\n\r\nabc'
    expect(syncRawContentLength(value)).toBe('POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nabc')
  })
  it.each(['\r\n', '\n'])('repairs raw lengths while preserving the complete body with %j headers', ending => {
    const body = '  研究者\r\nfirst\n\nlast  \r\n'
    const raw = ['POST /api HTTP/1.1', 'Host: example.test', 'cOnTeNt-LeNgTh: 1', 'Content-Type: text/plain', '', body].join(ending)
    const synced = syncRawContentLength(raw)
    expect(synced).toBe(raw.replace('cOnTeNt-LeNgTh: 1', `cOnTeNt-LeNgTh: ${new TextEncoder().encode(body).length}`))
    const parsed = parseRepeaterRequest(synced, request)
    expect(parsed.body).toBe(body)
    expect(parsed.url).toBe('https://example.test/api')
    expect(parsed.headers['cOnTeNt-LeNgTh']).toBe(String(new TextEncoder().encode(body).length))
    expect(parsed.headers.Host).toBeUndefined()
  })
  it('keeps absent lengths transport-managed and corrects invalid or repeated fields with an empty body', () => {
    expect(syncRawContentLength('POST / HTTP/1.1\nHost: example.test\n\n😀')).toBe('POST / HTTP/1.1\nHost: example.test\n\n😀')
    expect(syncRawContentLength('POST / HTTP/1.1\r\nContent-Length: invalid\r\ncontent-length: 8\r\n\r\n')).toBe('POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n')
    expect(syncRawContentLength('POST / HTTP/1.1\r\nContent-Length: ')).toBe('POST / HTTP/1.1\r\nContent-Length: ')
  })
})

describe('message line endings', () => {
  it.each(['a\r\nb\r\n', 'a\nb\n', 'POST / HTTP/1.1\r\nHost: example.test\r\n\r\nfirst\nsecond\r\n', ''])('round-trips %j through the editor without normalizing content', value => {
    const state = EditorState.create({ doc: value, extensions: EditorState.lineSeparator.of(messageLineSeparator(value)) })
    expect(state.sliceDoc()).toBe(value)
  })
})
