import { describe, expect, it } from 'vitest'
import type { ScopeConfig, ScopeEntry } from '../src/api/client'
import { trafficScopeFilter } from '../src/features/projects/trafficScope'

const entry = (url: string) => ({ host: new URL(url).host, path: new URL(url).pathname, request: { url } })
const scope = (entries: ScopeEntry[] = [], include_subdomains = true): ScopeConfig => ({ entries, include_subdomains })
const rule = (value: string, entry_type: ScopeEntry['entry_type'] = 'domain', in_scope = true): ScopeEntry => ({ value, entry_type, in_scope })

describe('overview traffic scope', () => {
  it('uses the saved target as the default boundary and respects the subdomain setting', () => {
    const matches = trafficScopeFilter('https://example.test', scope())
    expect(matches(entry('https://example.test/api'))).toBe(true)
    expect(matches(entry('https://api.example.test/api'))).toBe(true)
    expect(matches(entry('https://example.test.evil.test/api'))).toBe(false)
    expect(matches(entry('https://other.test/api'))).toBe(false)
    expect(trafficScopeFilter('example.test', scope([], false))(entry('https://api.example.test/api'))).toBe(false)
  })
  it('applies saved inclusions and gives exclusions priority', () => {
    const matches = trafficScopeFilter('https://old.test', scope([rule('example.test'), rule('private.example.test', 'domain', false)]))
    expect(matches(entry('https://api.example.test/api'))).toBe(true)
    expect(matches(entry('https://private.example.test/api'))).toBe(false)
    expect(matches(entry('https://child.private.example.test/api'))).toBe(false)
    expect(matches(entry('https://old.test/api'))).toBe(false)
  })
  it('matches wildcard apex and descendants even with automatic subdomains disabled', () => {
    const matches = trafficScopeFilter('https://old.test', scope([rule('*.example.test', 'wildcard')], false))
    for (const url of ['https://example.test/', 'https://one.example.test/', 'https://deep.one.example.test/']) expect(matches(entry(url))).toBe(true)
    expect(matches(entry('https://example.test.attacker.test/'))).toBe(false)
  })
  it('applies URL path and origin restrictions, including URL exclusions', () => {
    const matches = trafficScopeFilter('https://example.test', scope([rule('https://example.test:8443/api/', 'url'), rule('https://example.test:8443/api/private', 'url', false)]))
    expect(matches(entry('https://example.test:8443/api/users?q=one'))).toBe(true)
    for (const url of ['https://example.test:8443/outside', 'https://example.test/api/users', 'http://example.test:8443/api/users', 'https://example.test:8443/api/private/key']) expect(matches(entry(url))).toBe(false)
  })
  it('matches regex hosts and exclusions without treating malformed expressions as open scope', () => {
    const matches = trafficScopeFilter('https://old.test', scope([rule('^(?:api|app)\\.example\\.test$', 'regex'), rule('^app\\.', 'regex', false), rule('[', 'regex')]))
    expect(matches(entry('https://API.example.test/users'))).toBe(true)
    expect(matches(entry('https://app.example.test/users'))).toBe(false)
    expect(matches(entry('https://unrelated.test/users'))).toBe(false)
  })
  it('handles list summaries without request URLs and rejects malformed or non-web URLs', () => {
    const matches = trafficScopeFilter('https://example.test', scope())
    expect(matches({ host: 'example.test:8443', path: '/api', request: {} })).toBe(true)
    expect(matches({ host: 'example.test', path: '/', request: { url: 'file:///etc/passwd' } })).toBe(false)
    expect(matches({ host: '', path: '/', request: {} })).toBe(false)
  })
})
