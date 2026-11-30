import { describe, it, expect } from 'vitest'
import { applyPatch } from 'diff'
import { compareInputs, defaultOptions, type CompareOptions } from '../src/features/utilities/comparer/engine'
import { compareJson, parseJson, renderJson, validatePointers } from '../src/features/utilities/comparer/json'
import { newComparison, validateComparerWorkspace } from '../src/features/utilities/comparer/workspace'
const compare = (left: string, right: string, options: Partial<CompareOptions> = {}) => compareInputs({ value: left, format: 'text', name: 'original.txt' }, { value: right, format: 'text', name: 'modified.txt' }, { ...defaultOptions, mode: 'text', ...options })

describe('professional Comparer engine', () => {
 it('aligns an insertion without marking the following lines changed', () => {
  const result = compare('one\ntwo\nthree\n', 'one\ninserted\ntwo\nthree\n')
  expect(result.stats).toMatchObject({ added: 1, removed: 0, modified: 0, groups: 1 })
  expect(result.rows.filter(row => row.kind === 'same').map(row => row.left)).toEqual(['one\n', 'two\n', 'three\n'])
  expect(result.rows.find(row => row.left === 'two\n')).toMatchObject({ leftLine: 2, rightLine: 3 })
 })
 it('aligns deletions and replacements and marks inline word/code-point differences', () => {
  const result = compare('prefix\nold 世界\nremove me\nsuffix\n', 'prefix\nnew 世界\nsuffix\n')
  expect(result.stats).toMatchObject({ modified: 1, removed: 1, added: 0 })
  expect(result.rows.find(row => row.kind === 'changed')?.leftParts?.filter(part => part.changed).map(part => part.text).join('')).toBe('old')
  const unicode = compare('😀a', '😀b', { highlight: 'characters' })
  expect(unicode.rows[0].leftParts).toContainEqual({ text: '😀', changed: false })
 })
 it('counts empty files, empty lines, EOF and CRLF accurately', () => {
  expect(compare('', '').rows).toEqual([])
  expect(compare('', '\n').stats.added).toBe(1)
  expect(compare('a\n', 'a').stats.equivalent).toBe(false)
  expect(compare('a\r\n', 'a\n').stats.equivalent).toBe(false)
  expect(compare('a\r\n', 'a\n', { normalizeEol: true }).stats).toMatchObject({ equivalent: true, rawEqual: false })
 })
 it('shows normalized equivalence separately from raw byte identity', () => {
  const result = compare(' Foo \n', 'foo\n', { ignoreCase: true, whitespace: 'trim' })
  expect(result.stats).toMatchObject({ equivalent: true, rawEqual: false, groups: 0 })
  expect(result.notices.join(' ')).toContain('raw bytes')
  expect(applyPatch(' Foo \n', result.patch)).toBe('foo\n')
 })
 it('exports a raw unified patch that reproduces exact original content', () => {
  const a = 'line one\r\nlast line', b = 'line one\r\ninserted\r\nlast line\r\n'
  const result = compare(a, b)
  expect(applyPatch(a, result.patch)).toBe(b)
  expect(result.patch).toContain('No newline at end of file')
 })
 it('compares JSON object order and escaped strings without losing numeric lexemes', () => {
  const result = compare('{"n":900719925474099312345,"a":"\\u0061"}', '{"a":"a","n":900719925474099312345}', { mode: 'json' })
  expect(result.stats).toMatchObject({ rawEqual: false, equivalent: true }); expect(result.fields).toEqual([])
  const changed = compare('{"n":900719925474099312345}', '{"n":900719925474099312346}', { mode: 'json' })
  expect(changed.fields).toEqual([{ path: '/n', kind: 'changed', left: '900719925474099312345', right: '900719925474099312346' }])
  expect(applyPatch('{"n":900719925474099312345}', changed.patch)).toBe('{"n":900719925474099312346}')
 })
 it('supports JSON Pointer exclusions, wildcard paths, escaped names and index-based arrays', () => {
  const a = '{"a/b":{"~key":1},"items":[{"id":1,"nonce":"old"}],"time":"old"}', b = '{"a/b":{"~key":2},"items":[{"id":1,"nonce":"new"}],"time":"new"}'
  const result = compare(a, b, { mode: 'json', ignoredPaths: '/items/*/nonce\n/time' })
  expect(result.fields).toEqual([{ path: '/a~1b/~0key', kind: 'changed', left: '1', right: '2' }])
  expect(() => validatePointers('not/a/pointer')).toThrow('JSON Pointer')
 })
 it('keeps JSON values exact when text-only normalization preferences are enabled', () => {
  const result = compare('{"role":"Admin User"}', '{"role":"adminuser"}', { mode:'json', ignoreCase:true, whitespace:'all' })
  expect(result.stats.equivalent).toBe(false)
  expect(result.fields).toHaveLength(1)
  expect(result.notices.join(' ')).toContain('JSON values remain exact')
 })
 it('rejects excessive structural results and deep nesting without approximating', () => {
  const array=Array.from({length:10001},(_,index)=>index)
  expect(()=>compareJson(parseJson('[]'),parseJson(JSON.stringify(array)))).toThrow('10,000')
  expect(()=>parseJson('['.repeat(130)+'0'+']'.repeat(130))).toThrow('128')
 })
 it('handles missing fields, scalar/array type changes and empty structures', () => {
  const fields = compareJson(parseJson('{"a":1,"list":[]}'), parseJson('{"list":[null],"b":false}'))
  expect(fields.map(field => [field.path, field.kind])).toEqual([['/a','removed'],['/b','added'],['/list/0','added']])
  expect(renderJson(parseJson('{"__proto__":{"safe":true}}'))).toContain('__proto__')
 })
 it('rejects duplicate JSON keys for structured mode while Auto falls back to raw text', () => {
  expect(() => compare('{"a":1,"a":2}', '{}', { mode: 'json' })).toThrow('Duplicate JSON key')
  const auto = compare('{"a":1,"a":2}', '{}', { mode: 'auto' })
  expect(auto.mode).toBe('text'); expect(auto.notices.join(' ')).toContain('raw text')
 })
 it('keeps regex-like ignored paths literal and validates malformed escapes', () => {
  expect(() => validatePointers('/bad~2path')).toThrow()
  const result = compare('{"a.*":1,"abc":2}', '{"a.*":3,"abc":4}', { mode: 'json', ignoredPaths: '/a.*' })
  expect(result.fields.map(field => field.path)).toEqual(['/abc'])
 })
 it('normalizes HTTP header case/order but preserves duplicate-value ordering', () => {
  const a = 'HTTP/1.1 200 OK\r\nDate: old\r\nX-Test: one\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\nbody'
  const b = 'HTTP/1.1 200 OK\nx-test: one\nset-cookie: a=1\nset-cookie: b=2\ndate: new\n\nbody'
  expect(compare(a, b, { mode: 'http', ignoredHeaders: 'date' }).stats.equivalent).toBe(true)
  expect(compare(a, b.replace('a=1\nset-cookie: b=2', 'b=2\nset-cookie: a=1'), { mode: 'http', ignoredHeaders: 'date' }).stats.equivalent).toBe(false)
 })
 it('formats only the HTTP JSON body and preserves the start line and headers', () => {
  const a = 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"b":2,"a":1}', b = 'HTTP/1.1 200 OK\ncontent-type: application/json\n\n{\n"a":1, "b":2\n}'
  const result = compare(a, b, { mode: 'http' })
  expect(result.leftText).toMatch(/^HTTP\/1.1 200 OK\ncontent-type: application\/json\n\n\{/)
  expect(result.stats.equivalent).toBe(true)
  expect(() => compare('bad header', b, { mode: 'http' })).toThrow('start line')
 })
 it('compares arbitrary non-UTF-8 bytes by exact offsets without replacement characters', () => {
  const result = compareInputs({ value: 'ff0080aa', format: 'hex', name: 'a.bin' }, { value: '/wCBqrs=', format: 'base64', name: 'b.bin' }, { ...defaultOptions })
  expect(result.mode).toBe('bytes'); expect(result.stats).toMatchObject({ modified: 1, added: 1, byteChanges: 2, firstByte: 2 })
  expect(result.byteRanges).toEqual([{ offset: 2, length: 1 }, { offset: 4, length: 1 }]); expect(result.byteRowOffsets).toEqual([0])
  expect(result.bytesLeft).toEqual(Uint8Array.from([255,0,128,170]))
  expect(() => compareInputs({ value: 'ff', format: 'hex', name: '' }, { value: '', format: 'text', name: '' }, { ...defaultOptions, mode: 'text' })).toThrow('non-UTF-8')
 })
 it('does not attach an ignored folded header to the previous retained header', () => {
  const a='HTTP/1.1 200 OK\nX-Keep: value\nX-Ignore: old\n continuation old\nContent-Type: application/json\n\n{"b":2,"a":1}'
  const b='HTTP/1.1 200 OK\nx-keep: value\nx-ignore: new\n continuation new\ncontent-type: application/json\n\n{"a":1,"b":2}'
  const result=compare(a,b,{mode:'http',ignoredHeaders:'x-ignore, content-type'})
  expect(result.stats.equivalent).toBe(true)
  expect(result.leftText).toContain('x-keep: value\n\n{')
 })
 it('uses the empty JSON Pointer for a root change and a slash for an empty property name', () => {
  expect(compareJson(parseJson('1'),parseJson('2'))[0].path).toBe('')
  expect(compareJson(parseJson('{"":1}'),parseJson('{"":2}'))[0].path).toBe('/')
 })
 it('automatically recognizes NUL-containing UTF-8 as binary data', () => {
  const result=compare('a\0b','a\0c',{mode:'auto'})
  expect(result.mode).toBe('bytes'); expect(result.stats.firstByte).toBe(2)
 })
 it('validates imported workspaces and limits resource use', () => {
  const pair = newComparison(), workspace = { version: 1, activeId: pair.id, comparisons: [pair] }
  expect(validateComparerWorkspace(workspace)).toEqual(workspace)
  expect(() => validateComparerWorkspace({ ...workspace, comparisons: [pair, pair] })).toThrow()
  expect(() => validateComparerWorkspace({ ...workspace, comparisons: [{ ...pair, options: { ...pair.options, context: -1 } }] })).toThrow()
  expect(() => compare('x'.repeat(2 * 1048576 + 1), '')).toThrow('2 MiB')
 })
})
