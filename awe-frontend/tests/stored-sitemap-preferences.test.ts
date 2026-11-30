import { afterEach, expect, it, vi } from 'vitest'
import { readStoredValue, writeStoredValue } from '../src/hooks/useStoredState'
afterEach(() => vi.unstubAllGlobals())
it('restores sitemap preferences from the desktop workspace when the HTTP origin changes', () => {
  const getPreference = vi.fn(() => ['saved-branch'])
  vi.stubGlobal('window', { aweDesktop: { getPreference } })
  vi.stubGlobal('localStorage', { getItem: () => null })
  expect(readStoredValue('awe-sitemap:alpha:expanded', [])).toEqual(['saved-branch'])
  expect(readStoredValue('awe-sitemap:beta:expanded', [], value => Array.isArray(value) && value.length === 0)).toEqual([])
})
it('writes sitemap choices to desktop preferences and browser storage', () => {
  const setPreference = vi.fn(), setItem = vi.fn()
  vi.stubGlobal('window', { aweDesktop: { setPreference } })
  vi.stubGlobal('localStorage', { setItem })
  writeStoredValue('awe-sitemap:alpha:expanded', ['branch'])
  expect(setPreference).toHaveBeenCalledWith('awe-sitemap:alpha:expanded', ['branch'])
  expect(setItem).toHaveBeenCalledWith('awe-sitemap:alpha:expanded', '["branch"]')
  setPreference.mockClear()
  writeStoredValue('awe-docker-tab', 'images')
  expect(setPreference).not.toHaveBeenCalled()
})
it('keeps browser deployments working without the desktop bridge', () => {
  vi.stubGlobal('window', {})
  vi.stubGlobal('localStorage', { getItem: () => '["web-branch"]' })
  expect(readStoredValue('awe-sitemap:alpha:expanded', [])).toEqual(['web-branch'])
})
