import { describe, expect, it } from 'vitest'
import { applyCookieEdits, cookieJson, decodedCookieValue, parseCookieJsonEdits, parseMessageCookies } from '../src/features/testing/httpCookies'

describe('cookie breakdown and edits', () => {
  it('preserves duplicate names, empty values, equals signs, quoted separators, and ignores body text', () => {
    const raw = 'GET / HTTP/1.1\r\ncOoKiE: sid=first; sid=second; empty=; data=abc==; quoted="a;b,c"\r\nCookie: other=1\r\n\r\nCookie: body=fake'
    const { cookies } = parseMessageCookies(raw)
    expect(cookies.map(cookie => [cookie.name, cookie.value])).toEqual([['sid', 'first'], ['sid', 'second'], ['empty', ''], ['data', 'abc=='], ['quoted', '"a;b,c"'], ['other', '1']])
    expect(applyCookieEdits(raw, { 1: { ...cookies[1], value: 'edited' } })).toBe(raw.replace('sid=second', 'sid=edited'))
  })

  it('separates repeated and combined response cookies without splitting dates or quoted values', () => {
    const raw = 'HTTP/1.1 200 OK\nSet-Cookie: sid=one; Expires=Wed, 09 Jun 2027 10:18:14 GMT; Domain=.example.test; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600; Partitioned; Priority=High; Custom=one=two\nSet-Cookie: sid=two, quoted="a,b=c"; Path=/next\n\n'
    const { cookies } = parseMessageCookies(raw)
    expect(cookies).toHaveLength(3)
    expect(cookies[0].attributes).toEqual([
      { name: 'Expires', value: 'Wed, 09 Jun 2027 10:18:14 GMT' }, { name: 'Domain', value: '.example.test' }, { name: 'Path', value: '/' },
      { name: 'Secure', value: null }, { name: 'HttpOnly', value: null }, { name: 'SameSite', value: 'Lax' }, { name: 'Max-Age', value: '3600' },
      { name: 'Partitioned', value: null }, { name: 'Priority', value: 'High' }, { name: 'Custom', value: 'one=two' },
    ])
    expect(cookies[2].value).toBe('"a,b=c"')
    expect(applyCookieEdits(raw, { 0: { ...cookies[0], value: 'updated', attributes: cookies[0].attributes.filter(attribute => attribute.name !== 'Secure') } })).toBe(raw.replace('sid=one', 'sid=updated').replace('; Secure', ''))
  })

  it('edits multiple cookies atomically while preserving untouched bytes and Content-Length', () => {
    const raw = 'POST / HTTP/1.1\r\nCookie: a=1;  b=2\r\nX-Test: preserved  \r\nContent-Length: 6\r\n\r\n研究'
    const { cookies } = parseMessageCookies(raw)
    const edits = { 0: { ...cookies[0], value: 'longer' }, 1: { ...cookies[1], name: 'renamed', value: '' } }
    expect(applyCookieEdits(raw, edits)).toBe(raw.replace('a=1', 'a=longer').replace('b=2', 'renamed='))
    expect(applyCookieEdits(raw, {})).toBe(raw)
  })

  it('handles JSON header objects, arrays of values, pairs, and grouped request/response headers', () => {
    for (const json of [
      { Cookie: 'a=1; b=2', 'Set-Cookie': ['c=3; Secure', 'd=4; Path=/'], Other: 'kept' },
      [['Cookie', 'a=1; b=2'], ['Set-Cookie', 'c=3; Secure'], ['Set-Cookie', 'd=4; Path=/'], ['Other', 'kept']],
      { request: [['Cookie', 'a=1; b=2']], response: [['Set-Cookie', 'c=3; Secure'], ['Set-Cookie', 'd=4; Path=/']] },
    ]) {
      const original = JSON.stringify(json), { cookies } = parseMessageCookies(original, 'headers')
      expect(cookies).toHaveLength(4)
      const result = applyCookieEdits(original, { 2: { ...cookies[2], value: 'changed' } }, 'headers')
      expect(JSON.parse(result)).toEqual(JSON.parse(original.replace('c=3', 'c=changed')))
      expect(applyCookieEdits(original, {}, 'headers')).toBe(original)
    }
    expect(parseMessageCookies('{broken', 'headers').error).toContain('valid JSON')
  })

  it('exposes malformed segments and safely previews URL decoding without treating plus as space', () => {
    expect(parseMessageCookies('Cookie: broken; good=1\n\n').cookies[0].malformed).toBe(true)
    expect(decodedCookieValue('hello%20world+plus')).toBe('hello world+plus')
    expect(decodedCookieValue('%ZZ')).toBeUndefined()
    expect(decodedCookieValue('plain')).toBeUndefined()
  })

  it('validates edits before changing headers', () => {
    const raw = 'Cookie: good=1\n\n', cookie = parseMessageCookies(raw).cookies[0]
    for (const edit of [{ ...cookie, name: 'bad name' }, { ...cookie, value: 'a\r\nInjected: true' }, { ...cookie, value: 'a; b=2' }, { ...cookie, value: 'a,b=2' }]) {
      expect(() => applyCookieEdits(raw, { 0: edit })).toThrow()
    }
    const response = 'Set-Cookie: good=1; Secure\n\n', responseCookie = parseMessageCookies(response).cookies[0]
    expect(() => applyCookieEdits(response, { 0: { ...responseCookie, attributes: [{ name: 'Path', value: '/; Secure' }] } })).toThrow()
    expect(() => applyCookieEdits(response, { 0: { ...responseCookie, attributes: [{ name: '', value: null }] } })).toThrow()
  })

  it('exports all cookie components as JSON and applies field and attribute edits', () => {
    const raw = 'HTTP/1.1 200 OK\r\nSet-Cookie: sid=abc; Secure; HttpOnly\r\nSet-Cookie: other=xyz\r\n\r\nbody'
    const { cookies } = parseMessageCookies(raw), json = JSON.parse(cookieJson(cookies))
    expect(json[0]).toEqual({ id: 0, source: 'Set-Cookie', name: 'sid', value: 'abc', attributes: [{ name: 'Secure', value: null }, { name: 'HttpOnly', value: null }] })
    expect(parseCookieJsonEdits(JSON.stringify(json), cookies)).toEqual({})
    json[0].value = 'changed'; json[0].attributes.push({ name: 'SameSite', value: 'Strict' })
    expect(applyCookieEdits(raw, parseCookieJsonEdits(JSON.stringify(json), cookies))).toBe(raw.replace('sid=abc; Secure; HttpOnly', 'sid=changed; Secure; HttpOnly; SameSite=Strict'))
    expect(JSON.parse(cookieJson(cookies, { 1: { ...cookies[1], value: 'staged' } }))[1].value).toBe('staged')
  })

  it('rejects invalid JSON shapes, changed identities, duplicate IDs, and unsupported fields', () => {
    const { cookies } = parseMessageCookies('Cookie: one=1; two=2\n\n'), json = JSON.parse(cookieJson(cookies))
    for (const candidate of [null, {}, [], [json[0], json[0]], [{ ...json[0], source: 'Set-Cookie' }, json[1]], [{ ...json[0], value: 7 }, json[1]], [{ ...json[0], extra: 1 }, json[1]], [{ ...json[0], attributes: [{ name: 'Secure', value: null }] }, json[1]]]) {
      expect(() => parseCookieJsonEdits(JSON.stringify(candidate), cookies)).toThrow()
    }
    expect(() => parseCookieJsonEdits('{broken', cookies)).toThrow()
  })
})
