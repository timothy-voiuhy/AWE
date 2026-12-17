import { beforeEach, describe, expect, it, vi } from 'vitest'
import { navigationKey, scrollRouteKey, readNavigationValue, writeNavigationValue } from '../src/features/navigation/navigationStore'
beforeEach(() => { vi.stubGlobal('sessionStorage', {}) })
describe('tab-local navigation state', () => {
  it('scopes keys to both the owner and the project/view', () => {
    const a = navigationKey('alice', 'project-a:selection'), b = navigationKey('alice', 'project-b:selection'), c = navigationKey('bob', 'project-a:selection')
    writeNavigationValue(a, ['one'])
    expect(readNavigationValue(a, [])).toEqual(['one'])
    expect(readNavigationValue(b, [])).toEqual([])
    expect(readNavigationValue(c, [])).toEqual([])
  })
  it('continues working when browser storage is blocked', () => {
    vi.stubGlobal('sessionStorage', { getItem: () => { throw Error('blocked') }, setItem: () => { throw Error('quota') } })
    const key = navigationKey('private', 'scroll')
    expect(readNavigationValue(key, 0)).toBe(0)
    writeNavigationValue(key, 1200)
    expect(readNavigationValue(key, 0)).toBe(1200)
  })
  it('rejects malformed persisted records and wrong primitive types', () => {
    vi.stubGlobal('sessionStorage', { getItem: () => '{bad' })
    expect(readNavigationValue(navigationKey('corrupt', 'one'), 'default')).toBe('default')
    vi.stubGlobal('sessionStorage', { getItem: () => '"not a number"' })
    expect(readNavigationValue(navigationKey('corrupt', 'two'), 0)).toBe(0)
    writeNavigationValue(navigationKey('corrupt', 'three'), { ids: 'bad' })
    expect(readNavigationValue(navigationKey('corrupt', 'three'), { ids: [] }, value => !!value && typeof value === 'object' && 'ids' in value && Array.isArray(value.ids))).toEqual({ ids: [] })
  })
})

it('shares run-history scroll state between inspected runs without crossing projects', () => {
  expect(scrollRouteKey('/projects/alpha/runs/one')).toBe('/projects/alpha/runs')
  expect(scrollRouteKey('/projects/alpha/runs/two')).toBe('/projects/alpha/runs')
  expect(scrollRouteKey('/projects/beta/runs/one')).toBe('/projects/beta/runs')
  expect(scrollRouteKey('/projects/alpha/results')).toBe('/projects/alpha/results')
})
