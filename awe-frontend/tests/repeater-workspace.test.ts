import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushRepeaterWorkspace, getRepeaterSnapshot, newRequestTab, repeaterKey, updateRepeaterWorkspace, validateRepeaterWorkspace } from '../src/features/testing/repeaterWorkspace'

let sequence = 0, storage: Map<string, string>, writes: ReturnType<typeof vi.fn>
const project = () => `repeater-test-${++sequence}`
beforeEach(() => {
 vi.useFakeTimers(); storage = new Map(); writes = vi.fn((key: string, value: string) => storage.set(key, value))
 vi.stubGlobal('localStorage', { getItem: (key: string) => storage.get(key) ?? null, setItem: writes })
})
afterEach(() => { vi.runOnlyPendingTimers(); vi.useRealTimers(); vi.unstubAllGlobals() })

describe('Repeater workspaces', () => {
 it('migrates existing request tabs without changing their content', () => {
  const id = project(), tab = newRequestTab()
  storage.set(`awe-repeater-tabs-${id}`, JSON.stringify([{ id: tab.id, name: 'Existing', method: 'POST', url: 'https://example.test/path', headers: { 'X-Exact': 'kept' }, body: '  original\r\nbody  ' }]))
  const workspace = getRepeaterSnapshot(id).workspace
  expect(workspace.tabs[0]).toMatchObject({ name: 'Existing', body: '  original\r\nbody  ', requestMode: 'structured', responseMode: 'raw' })
  expect(workspace.activeId).toBe(tab.id)
  flushRepeaterWorkspace(id)
  expect(JSON.parse(storage.get(repeaterKey(id))!).tabs[0].headers).toEqual({ 'X-Exact': 'kept' })
 })
 it('retains the active tab, full response, unfinished drafts and individual view choices', () => {
  const id = project(), first = newRequestTab(), second = newRequestTab()
  Object.assign(second, { requestMode: 'raw', responseMode: 'render', rawDraft: 'unfinished\r\n\r\n  exact bytes ', headersDraft: '{unfinished', response: { status_code: 201, reason: 'Created', headers: { 'Content-Type': 'text/html' }, body: '<p>response</p>', elapsed_ms: 17, body_truncated: false } })
  updateRepeaterWorkspace(id, () => ({ version: 1, tabs: [first, second], activeId: second.id })); flushRepeaterWorkspace(id)
  const restored = validateRepeaterWorkspace(JSON.parse(storage.get(repeaterKey(id))!))
  expect(restored.activeId).toBe(second.id); expect(restored.tabs[1]).toMatchObject(second)
  expect(restored.tabs[0].requestMode).toBe('structured'); expect(restored.tabs[0].response).toBeUndefined()
 })
 it('keeps different projects independent and accepts late responses into their original workspace', () => {
  const alpha = project(), beta = project(), original = getRepeaterSnapshot(alpha).workspace
  updateRepeaterWorkspace(alpha, current => ({ ...current, tabs: current.tabs.map(tab => ({ ...tab, sending: true, body: 'Alpha' })) }))
  const untouched = getRepeaterSnapshot(beta).workspace
  updateRepeaterWorkspace(alpha, current => ({ ...current, tabs: current.tabs.map(tab => ({ ...tab, sending: false, response: { status_code: 200, reason: 'OK', headers: {}, body: 'Late response', elapsed_ms: 9, body_truncated: false } })) }))
  expect(getRepeaterSnapshot(beta).workspace).toBe(untouched)
  expect(getRepeaterSnapshot(alpha).workspace.activeId).toBe(original.activeId)
  expect(getRepeaterSnapshot(alpha).workspace.tabs[0].response?.body).toBe('Late response')
 })
 it('debounces durable writes while keeping each edit available immediately', () => {
  const id = project()
  for (let index = 0; index < 20; index++) updateRepeaterWorkspace(id, current => ({ ...current, tabs: current.tabs.map(tab => ({ ...tab, body: String(index) })) }))
  expect(getRepeaterSnapshot(id).workspace.tabs[0].body).toBe('19'); expect(writes).not.toHaveBeenCalled()
  vi.advanceTimersByTime(150); expect(writes).toHaveBeenCalledTimes(1)
  expect(JSON.parse(storage.get(repeaterKey(id))!).tabs[0].body).toBe('19')
 })
 it('keeps active network work in memory and never restores an automatic resend after reload', () => {
  const id = project(); updateRepeaterWorkspace(id, current => ({ ...current, tabs: current.tabs.map(tab => ({ ...tab, sending: true })) }))
  flushRepeaterWorkspace(id); expect(getRepeaterSnapshot(id).workspace.tabs[0].sending).toBe(true)
  const persisted = JSON.parse(storage.get(repeaterKey(id))!)
  expect(persisted.tabs[0]).not.toHaveProperty('sending'); expect(validateRepeaterWorkspace(persisted).tabs[0].sending).toBe(false)
 })
 it('retains working state when browser storage fails and retries saving successfully', () => {
  const id = project(); updateRepeaterWorkspace(id, current => ({ ...current, tabs: current.tabs.map(tab => ({ ...tab, rawDraft: 'Do not lose this', requestMode: 'raw' })) }))
  writes.mockImplementationOnce(() => { throw Error('Quota exceeded') }); flushRepeaterWorkspace(id)
  expect(getRepeaterSnapshot(id).storageError).toContain('app session')
  expect(getRepeaterSnapshot(id).workspace.tabs[0].rawDraft).toBe('Do not lose this')
  flushRepeaterWorkspace(id); expect(getRepeaterSnapshot(id).storageError).toBe(''); expect(storage.has(repeaterKey(id))).toBe(true)
 })
 it('repairs a missing active selection and rejects corrupt workspace contents', () => {
  const first = newRequestTab(), base = { version: 1, activeId: 'missing', tabs: [first] }
  expect(validateRepeaterWorkspace(base).activeId).toBe(first.id)
  for (const invalid of [{}, { ...base, tabs: [] }, { ...base, tabs: [first, first] }, { ...base, tabs: [{ ...first, rawDraft: 42 }] }, { ...base, tabs: [{ ...first, requestMode: 'unknown' }] }, { ...base, tabs: [{ ...first, response: {} }] }]) expect(() => validateRepeaterWorkspace(invalid)).toThrow()
 })
})
