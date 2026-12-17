import { describe, expect, it } from 'vitest'
import { browserAddress } from '../src/features/browser/browserAddress'

describe('browser address or Google search', () => {
  it.each([
    ['example.com', 'https://example.com/'],
    [' example.com/path?q=a#b ', 'https://example.com/path?q=a#b'],
    ['example.com:8080/path', 'https://example.com:8080/path'],
    ['//example.com/path', 'https://example.com/path'],
    ['localhost:3000/path', 'http://localhost:3000/path'],
    ['localhost:443/path', 'http://localhost:443/path'],
    ['app.localhost:443', 'http://app.localhost:443/'],
    ['127.0.0.1:9000/a', 'http://127.0.0.1:9000/a'],
    ['192.168.1.2', 'http://192.168.1.2/'],
    ['[::1]:8080/path', 'http://[::1]:8080/path'],
    ['intranet:8080/path', 'https://intranet:8080/path'],
    ['intranet/dashboard', 'https://intranet/dashboard'],
    ['http://example.com/a b', 'http://example.com/a%20b'],
    ['https://localhost:8443/a', 'https://localhost:8443/a'],
    ['bücher.de', 'https://xn--bcher-kva.de/'],
    ['about:blank', 'about:blank'],
    ['chrome-extension://fixture/options.html', 'chrome-extension://fixture/options.html'],
  ])('opens %s as an address', (input, expected) => expect(browserAddress(input)).toBe(expected))

  it.each(['cats', 'how does HTTP/3 work?', '  weather in Kampala  ', 'site:example.com quic', 'site:example.com', 'C++ & Rust #1', '1+1', '日本語の検索', 'hello?world'])('searches for %s without losing query characters', input => {
    const url = new URL(browserAddress(input))
    expect(url.origin + url.pathname).toBe('https://www.google.com/search')
    expect(url.searchParams.get('q')).toBe(input.trim())
    expect(url.hash).toBe('')
  })

  it.each(['', '  ', 'javascript:alert(1)', 'file:///etc/passwd', 'data:text/html,test', 'https://user:secret@example.com', 'user@example.com', 'http://', 'http://['])('rejects invalid or restricted input %s', input => expect(() => browserAddress(input)).toThrow())
})
