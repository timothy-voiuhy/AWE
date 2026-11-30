import { describe, expect, it } from 'vitest'
import { codeBlockAt, fitsNote, jsonAttachmentInSelection, jsonBlock, prettyJson } from '../src/features/notes/json'

describe('JSON note capture', () => {
  it('pretty prints without changing target evidence values or duplicate keys', () => {
    const raw = '{"id":9007199254740993,"ratio":1.234567890123456789,"id":1e+30,"nested":[{},[],{"text":"brace } and \\" quote"}]}'
    const formatted = prettyJson(raw)
    expect(formatted).toContain('"id": 9007199254740993')
    expect(formatted).toContain('"ratio": 1.234567890123456789')
    expect(formatted).toContain('"id": 1e+30')
    expect(formatted).toContain('"nested": [\n    {},\n    [],\n    {')
    expect(prettyJson(formatted)).toBe(formatted)
  })
  it('rejects invalid JSON without repairing or discarding data', () => {
    expect(() => prettyJson('{"paths":')).toThrow()
    expect(() => prettyJson('{"number":NaN}')).toThrow()
  })
  it('locates the current fenced block without treating adjacent Markdown as JSON', () => {
    const source = 'Before\n```json\n{"one":1}\n```\n\nBetween\n~~~json\n{"two":2}\n~~~\nAfter'
    const block = codeBlockAt(source, source.indexOf('"two"'))!
    expect(source.slice(block.from, block.to)).toBe('{"two":2}\n')
    expect(block.language).toBe('json')
    expect(codeBlockAt(source, source.indexOf('Between'))).toBeUndefined()
    expect(codeBlockAt(source, source.indexOf('After'))).toBeUndefined()
    expect(jsonBlock('{"example":"```"}').startsWith('````json\n')).toBe(true)
  })
  it('checks both character and UTF-8 limits before pasting inline', () => {
    expect(fitsNote('a'.repeat(500_000))).toBe(true)
    expect(fitsNote('a'.repeat(500_001))).toBe(false)
    expect(fitsNote('界'.repeat(400_000))).toBe(false)
  })
})

describe('formatting a JSON attachment reference', () => {
  const attachment = { id: 'json-file', name: 'pasted-json-123.json', path: '.attachments/abc.json', media_type: 'application/octet-stream', size: 1000, created_at: '' }
  const other = { ...attachment, id: 'other-json', name: 'other.json', path: '.attachments/other.json' }
  it('finds an attachment from a selected Markdown link in a nested folder', () => {
    const source = '# Evidence\n\n[pasted-json-123.json](../../.attachments/abc.json)\n'
    const start = source.indexOf('[pasted')
    expect(jsonAttachmentInSelection(source, start, source.length, 'Research/API', [attachment])?.id).toBe('json-file')
    expect(jsonAttachmentInSelection(source, start + 5, start + 5, 'Research/API', [attachment])?.id).toBe('json-file')
  })
  it('opens the single linked document when the caret is elsewhere in the note', () => {
    const source = '# Evidence\n\n[pasted-json-123.json](.attachments/abc.json)\n'
    expect(jsonAttachmentInSelection(source, 0, 0, '', [attachment])?.id).toBe('json-file')
  })
  it('does not choose an arbitrary document when several attachments are selected', () => {
    const source = '[first](.attachments/abc.json)\n[second](.attachments/other.json)'
    expect(jsonAttachmentInSelection(source, 0, source.length, '', [attachment, other])).toBeUndefined()
    const caret = source.indexOf('[second]') + 2
    expect(jsonAttachmentInSelection(source, caret, caret, '', [attachment, other])?.id).toBe('other-json')
  })
  it('ignores literal links inside fenced code examples', () => {
    const source = '```json\n{"example":"[JSON](.attachments/abc.json)"}\n```'
    expect(jsonAttachmentInSelection(source, 0, source.length, '', [attachment])).toBeUndefined()
  })
})
