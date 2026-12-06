import { describe, expect, it } from 'vitest'
import { navigationProjectId, projectNavigationState, readProjectNavigation } from '../src/hooks/projectNavigation'

describe('project navigation for global tools', () => {
 it('uses the project route before transferred or remembered context', () => {
  expect(navigationProjectId('/projects/alpha/repeater', { projectId: 'beta' }, 'gamma')).toBe('alpha')
  expect(navigationProjectId('/comparer', { projectId: 'beta' }, 'gamma')).toBe('beta')
 })
 it('retains context across general pages and nested settings', () => {
  for (const path of ['/projects', '/docker', '/database', '/proxy', '/settings', '/settings/workspace', '/decoder', '/comparer', '/vault']) {
   expect(navigationProjectId(path, { projectId: 'alpha' })).toBe('alpha')
   expect(navigationProjectId(path, null, 'beta')).toBe('beta')
  }
 })
 it('keeps standalone pages free of project context before a project is opened', () => {
  expect(navigationProjectId('/decoder', null)).toBeUndefined()
  expect(navigationProjectId('/settings', null, '../outside')).toBeUndefined()
 })
 it('keeps only a valid project identity after consuming transferred text', () => {
  expect(readProjectNavigation({ projectId: 'alpha', input: 'selected text', source: 'Response', compareSide: 'left' })).toEqual({ projectId: 'alpha' })
  for (const value of [undefined, null, '', '../outside', 'alpha/history', 'a?x=1', 42, {}, 'x'.repeat(129)]) expect(projectNavigationState(value)).toBeNull()
  expect(readProjectNavigation({ input: 'standalone selection' })).toBeNull()
 })
})
