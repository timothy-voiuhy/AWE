import { describe, expect, it } from 'vitest'
import type { TrafficEntry } from '../src/api/client'
import { buildSiteTrees, hostBranchId, pathBranchId, requestBranchIds, setBranchExpanded } from '../src/features/proxy/sitemapState'
const entry = (host: string, path: string, id: string): TrafficEntry => ({ id, host, path, method: 'GET', status_code: 200, timestamp: '', tool_source: null, request: {}, response: {} })
describe('sitemap branch identity and expansion', () => {
  it('reveals every ancestor of a linked request without opening sibling paths', () => {
    expect(requestBranchIds(entry('example.test', '/api/v1/users', 'one'))).toEqual([
      hostBranchId('example.test'), pathBranchId('example.test', '/api'), pathBranchId('example.test', '/api/v1'), pathBranchId('example.test', '/api/v1/users'),
    ])
    expect(requestBranchIds(entry('example.test', '/', 'root'))).toEqual([hostBranchId('example.test'), pathBranchId('example.test', '')])
    expect(hostBranchId('example.test')).not.toBe(pathBranchId('example.test', ''))
    expect(pathBranchId('one.test:443', '/api')).not.toBe(pathBranchId('one.test', '/443/api'))
  })
  it('preserves child expansion when a parent is collapsed and ignores duplicate toggle events', () => {
    const parent = hostBranchId('example.test'), child = pathBranchId('example.test', '/api')
    const expanded = [parent, child]
    expect(setBranchExpanded(expanded, parent, true)).toBe(expanded)
    const closed = setBranchExpanded(expanded, parent, false)
    expect(closed).toEqual([child])
    expect(setBranchExpanded(closed, parent, true)).toEqual([child, parent])
    expect(setBranchExpanded([], parent, false)).toEqual([])
  })
  it('keeps host trees independent and counts all descendants', () => {
    const trees = buildSiteTrees([entry('one.test', '/api/v1/users', 'one'), entry('one.test', '/api/v1/admin', 'two'), entry('two.test', '/', 'three')])
    expect(trees.map(tree => [tree.host, tree.count])).toEqual([['one.test', 2], ['two.test', 1]])
    expect(trees[0].root.children.get('api')!.count).toBe(2)
    expect(trees[0].root.children.get('api')!.children.get('v1')!.count).toBe(2)
    expect(trees[1].root.children.get('/')!.entries[0].id).toBe('three')
  })
})
