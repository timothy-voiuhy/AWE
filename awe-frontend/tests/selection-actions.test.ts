import { describe, expect, it, vi } from 'vitest'
import { actionAvailability, SelectionActionRegistry, type SelectionAction } from '../src/features/selection/registry'
import { browserUrl, nextSelection, resultSelection, selectionTargets, trafficSelection, type SelectionContext } from '../src/features/selection/model'
import type { StoredResult, TrafficEntry } from '../src/api/client'
const context: SelectionContext = { projectId: 'one', surface: 'results', items: [{ id: 'a', label: 'A', kind: 'url', value: 'http://a.test:8080/Admin?Q=One', urls: ['http://a.test:8080/Admin?Q=One'] }] }
const action = (id: string, extra: Partial<SelectionAction> = {}): SelectionAction => ({ id, label: id, group: 'tools', execute: vi.fn(), ...extra })
describe('subscribable action registry', () => {
  it('registers future tools without editing surfaces, publishes stable snapshots, and disposes safely', async () => {
    const registry = new SelectionActionRegistry(), listener = vi.fn(), services = { command: vi.fn() }
    const unsubscribe = registry.subscribe(listener), future = action('future')
    const initial = registry.getSnapshot(), dispose = registry.register(future)
    expect(registry.getSnapshot()).not.toBe(initial)
    expect(registry.getSnapshot()).toBe(registry.getSnapshot())
    await registry.execute('future', context, services)
    expect(future.execute).toHaveBeenCalledWith(context, services)
    expect(() => registry.register(action('future'))).toThrow(/already registered/)
    dispose(); const replacement = registry.register(action('future')); dispose()
    expect(registry.getSnapshot()).toHaveLength(1)
    replacement(); await expect(registry.execute('future', context, services)).rejects.toThrow(/no longer/)
    expect(listener).toHaveBeenCalledTimes(4); unsubscribe()
  })
  it('rechecks eligibility at execution and rejects mixed unsupported selections', async () => {
    const registry = new SelectionActionRegistry(), run = vi.fn()
    registry.register(action('single', { execute: run }))
    const mixed = { ...context, items: [...context.items, { ...context.items[0], id: 'b', kind: 'record', urls: [] }] }
    expect(actionAvailability(action('urls', { kinds: ['url'], multiple: true }), mixed)).toMatch(/unsupported/)
    await expect(registry.execute('single', mixed, { command: vi.fn() })).rejects.toThrow(/Select one/)
    expect(run).not.toHaveBeenCalled()
    expect(actionAvailability(action('bad', { available: () => { throw new Error('plugin') } }), context)).toBe('Action is unavailable')
  })
  it('orders groups consistently, keeps removal last and hides surface-specific actions', () => {
    const registry = new SelectionActionRegistry()
    registry.register(action('delete', { group: 'danger' })); registry.register(action('tool')); registry.register(action('open', { group: 'open' }))
    expect(registry.getSnapshot().map(item => item.id)).toEqual(['open', 'tool', 'delete'])
    expect(actionAvailability(action('traffic', { surfaces: ['history'] }), context)).toBe(false)
  })
})
describe('collection selection and target adapters', () => {
  it('supports click, toggle, shift range and additive range', () => {
    const order = ['a', 'b', 'c', 'd']
    expect([...nextSelection(order, new Set(['d']), 'b', '', {})]).toEqual(['b'])
    expect([...nextSelection(order, new Set(['a']), 'a', '', { toggle: true })]).toEqual([])
    expect([...nextSelection(order, new Set(), 'd', 'b', { range: true })]).toEqual(['b', 'c', 'd'])
    expect([...nextSelection(order, new Set(['a']), 'd', 'c', { range: true, toggle: true })]).toEqual(['a', 'c', 'd'])
  })
  it('preserves already-probed schemes, ports and case; does not synthesize URLs for bare tool inputs', () => {
    const item = resultSelection({ category: 'subdomain', result_key: 'a.test', data: { domain: 'a.test', urls: ['http://a.test:8080/Admin?Q=One', 'https://a.test:8443/private'] }, reviewed: false } as StoredResult)
    expect(selectionTargets({ ...context, items: [item] }).map(target => target.value)).toEqual(item.urls)
    expect(item.kind).toBe('subdomain')
    expect(selectionTargets({ ...context, items: [item] }, ['subdomain']).map(target => target.value)).toEqual(['a.test'])
    expect(actionAvailability(action('host-tool', { kinds: ['subdomain'] }), { ...context, items: [item] })).toBe(true)
    expect(actionAvailability(action('url-tool', { kinds: ['url'] }), { ...context, items: [item] })).toBe(true)
    const bare = resultSelection({ category: 'subdomain', result_key: 'b.test', data: { domain: 'b.test' } } as StoredResult)
    expect(bare.kind).toBe('subdomain'); expect(bare.urls).toEqual([]); expect(browserUrl(bare)).toBe('https://b.test')
    expect(selectionTargets({ ...context, items: [item, item, bare] })).toHaveLength(3)
  })
  it('does not pass request credentials or body into selection snapshots', () => {
    const item = trafficSelection({ id: 'request', host: 'a.test', path: '/private', method: 'POST', request: { url: 'http://a.test:8080/private', headers: { Authorization: 'secret' }, body: 'password' } } as unknown as TrafficEntry)
    expect(item.urls).toEqual(['http://a.test:8080/private'])
    expect(JSON.stringify(item)).not.toMatch(/secret|password|Authorization/)
  })
  it('rejects credential URLs, preserves fuzz paths and session-scoped removal metadata', () => {
    const fuzz = resultSelection({ category: 'fuzz', result_key: 'f', data: { url: 'https://a.test/', path: '/Admin' } } as StoredResult, 'session')
    expect(fuzz.value).toBe('https://a.test/Admin'); expect(fuzz.result?.sessionId).toBe('session')
    const invalid = resultSelection({ category: 'http', result_key: 'bad', data: { url: 'https://user:password@a.test/' } } as StoredResult)
    expect(invalid.kind).toBe('record'); expect(browserUrl(invalid)).toBeNull()
  })
})
