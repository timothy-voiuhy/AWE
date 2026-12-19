import { describe, expect, it } from 'vitest'
import { createRequire } from 'node:module'
import { defaultSettings, validateSettings } from '../src/features/settings/preferences'
import { addUserAgents, importUserAgents } from '../src/features/settings/user-agents'
const native = createRequire(import.meta.url)('../../awe-desktop/src/app-settings.cjs') as { validateSettings: (value: unknown, partial?: boolean) => unknown }

describe('application settings contracts', () => {
 it('keeps native and browser validation in agreement across defaults and valid custom preferences', () => {
  const settings = defaultSettings(); settings.appearance.theme = 'light'; settings.editor.lineHeight = 1.75; settings.terminal.scrollback = 25000; settings.browser.zoom = 150; settings.browser.startPage = 'https://example.test/path?q=one'; settings.browser.defaultSession = 'test-session'; settings.browser.downloadDirectory = '/tmp/downloads'
  expect(validateSettings(settings)).toEqual(native.validateSettings(settings))
 })
 it('fills newly introduced fields while retaining existing choices', () => {
  const old = { version: 1, appearance: { theme: 'midnight' }, editor: { pretty: false } }
  const upgraded = validateSettings(old, true)
  expect(upgraded.appearance.theme).toBe('midnight'); expect(upgraded.editor.pretty).toBe(false); expect(upgraded.browser.defaultSession).toBe('default')
  expect(upgraded).toEqual(native.validateSettings(old, true))
 })
 it.each([['appearance', 'uiScale', 101], ['appearance', 'theme', 'unsupported'], ['editor', 'fontSize', NaN], ['editor', 'fontSize', 12.5], ['editor', 'tabSize', 3], ['browser', 'startPage', 'file:///private'], ['browser', 'startPage', 'https://user:secret@example.test'], ['browser', 'defaultSession', '../escape'], ['browser', 'userAgent', 'new\r\nheader'], ['workspace', 'confirmQuit', 'yes']])('rejects an invalid %s.%s value in both processes', (section, field, value) => {
  const settings = defaultSettings() as unknown as Record<string, Record<string, unknown>>; settings[section as string][field as string] = value
  expect(() => validateSettings(settings)).toThrow(); expect(() => native.validateSettings(settings)).toThrow()
 })
 it('produces independent immutable-by-convention snapshots without sharing defaults', () => {
  const input = defaultSettings(), result = validateSettings(input)
  result.appearance.theme = 'contrast'; expect(input.appearance.theme).toBe('dark'); expect(defaultSettings().appearance.theme).toBe('dark')
 })
 it('rejects wrong versions, unknown options, and prototype-shaped import data', () => {
  for (const data of [{ version: 9 }, { ...defaultSettings(), extension: {} }, JSON.parse('{"version":1,"__proto__":{"polluted":true}}')]) expect(() => validateSettings(data, true)).toThrow()
 })
 it('upgrades older complete exports without losing their custom user agent', () => {
  const settings = JSON.parse(JSON.stringify(defaultSettings()))
  delete settings.browser.userAgents; settings.browser.userAgent = 'Existing browser/1'
  const upgraded = validateSettings(settings)
  expect(upgraded.browser.userAgents).toEqual([]); expect(upgraded.browser.userAgent).toBe('Existing browser/1')
  expect(upgraded).toEqual(native.validateSettings(settings))
 })
 it('upgrades existing editor preferences with optional line-ending markers disabled', () => {
  const settings = JSON.parse(JSON.stringify(defaultSettings()))
  delete settings.editor.lineEndings
  const upgraded = validateSettings(settings)
  expect(upgraded.editor.lineEndings).toBe(false)
  expect(upgraded).toEqual(native.validateSettings(settings))
  settings.editor.lineEndings = true
  expect(validateSettings(settings).editor.lineEndings).toBe(true)
 })
 it('deduplicates collections and copies them independently of inputs and defaults', () => {
  const settings = defaultSettings(); settings.browser.userAgents = ['Browser/1', 'Browser/2', 'Browser/1']; settings.browser.userAgent = 'Browser/2'
  const clean = validateSettings(settings)
  expect(clean).toEqual(native.validateSettings(settings)); expect(clean.browser.userAgents).toEqual(['Browser/1', 'Browser/2'])
  clean.browser.userAgents.push('Browser/3'); expect(settings.browser.userAgents).toHaveLength(3)
  settings.browser.userAgents.push('Browser/4'); expect(defaultSettings().browser.userAgents).toEqual([])
 })
 it.each([null, 'Browser/1', [1], [''], [' padded '], ['bad\r\nHeader: value'], ['bad\u0001value'], ['x'.repeat(513)], Array(10001).fill('Browser/1')].map(value => [value]))('rejects malformed or oversized collections in both processes (%#)', value => {
  const settings = defaultSettings(); settings.browser.userAgents = value as string[]
  expect(() => validateSettings(settings)).toThrow(); expect(() => native.validateSettings(settings)).toThrow()
 })
})

describe('pasted user-agent collections', () => {
 it('handles common newline formats, whitespace and repeated entries without changing the original collection', () => {
  const existing = ['Browser/1']
  expect(addUserAgents(existing, ' Browser/1 \r\n\r\nBrowser/2\rBrowser/3\nBrowser/2\n')).toEqual({ values: ['Browser/1', 'Browser/2', 'Browser/3'], added: 2, duplicates: 2 })
  expect(existing).toEqual(['Browser/1'])
 })
 it('rejects an invalid batch atomically with a useful line number', () => {
  expect(() => addUserAgents([], 'Browser/1\nbad\u0001agent')).toThrow('line 2')
  expect(() => addUserAgents([], 'x'.repeat(513))).toThrow('512')
  expect(() => addUserAgents([], '\n \r\n')).toThrow('at least one')
 })
 it('accepts a large collection and enforces capacity after deduplication', () => {
  const input = Array.from({ length: 10000 }, (_, index) => `Browser/${index}`).join('\n')
  const result = addUserAgents([], input)
  expect(result.added).toBe(10000)
  expect(addUserAgents(result.values, 'Browser/1').added).toBe(0)
  expect(() => addUserAgents(result.values, 'Another/1')).toThrow('10,000')
 })
 it('imports UTF-8 text lists and JSON string arrays using the same duplicate handling', async () => {
  const file = (name: string, text: string) => ({ name, size: Buffer.byteLength(text), text: async () => text })
  expect(await importUserAgents(['Browser/1'], file('agents.txt', '\uFEFFBrowser/1\r\nBrowser/2\r\n'))).toEqual({ values: ['Browser/1', 'Browser/2'], added: 1, duplicates: 1 })
  expect(await importUserAgents(['Browser/1'], file('agents.JSON', '["Browser/2","Browser/1","Browser/2"]'))).toEqual({ values: ['Browser/1', 'Browser/2'], added: 1, duplicates: 2 })
 })
 it('rejects oversized files, malformed JSON and embedded line breaks atomically', async () => {
  const file = (text: string) => ({ name: 'agents.json', size: text.length, text: async () => text })
  for (const text of ['invalid', '{}', '[42]', '["Browser/1","bad\\nagent"]']) await expect(importUserAgents(['Existing/1'], file(text))).rejects.toThrow()
  let read = false
  await expect(importUserAgents([], { name: 'large.txt', size: 5 * 1024 * 1024 + 1, text: async () => { read = true; return 'Browser/1' } })).rejects.toThrow('5 MB')
  expect(read).toBe(false)
 })
})
