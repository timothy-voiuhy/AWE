import type { ScopeConfig, ScopeEntry, TrafficEntry } from '../../api/client'

type Candidate = { url: URL; host: string }
const escaped = (value: string) => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
function hostname(value: string) {
  try { return new URL(value.includes('://') ? value : `https://${value}`).hostname.toLowerCase().replace(/\.$/, '') } catch { return '' }
}

/** Compile once per saved scope, rather than once for each captured request. */
export function trafficScopeFilter(target: string, scope: ScopeConfig) {
  const targetHost = hostname(target)
  function compile(entry: ScopeEntry): (candidate: Candidate) => boolean {
    const value = entry.value.trim()
    if (entry.entry_type === 'regex') {
      try { const expression = new RegExp(value, 'i'); return candidate => expression.test(candidate.host) } catch { return () => false }
    }
    if (entry.entry_type === 'url') {
      try {
        const prefix = new URL(value.includes('://') ? value : `https://${value}`).href
        return candidate => candidate.url.href.startsWith(prefix)
      } catch { return () => false }
    }
    if (entry.entry_type === 'wildcard') {
      const pattern = value.toLowerCase().replace(/\.$/, '')
      const expression = new RegExp(`^${escaped(pattern).replace(/\\\*/g, '.*').replace(/\\\?/g, '.')}$`, 'i')
      const apex = pattern.startsWith('*.') ? pattern.slice(2) : ''
      return candidate => candidate.host === apex || expression.test(candidate.host)
    }
    const domain = hostname(value.replace(/^\*\./, ''))
    return candidate => Boolean(domain) && (candidate.host === domain || (scope.include_subdomains && candidate.host.endsWith(`.${domain}`)))
  }
  const included = scope.entries.filter(entry => entry.in_scope).map(compile)
  const excluded = scope.entries.filter(entry => !entry.in_scope).map(compile)
  return (entry: Pick<TrafficEntry, 'host' | 'path' | 'request'>) => {
    let url: URL
    try { url = new URL(typeof entry.request?.url === 'string' && entry.request.url ? entry.request.url : `https://${entry.host}${entry.path || '/'}`) } catch { return false }
    if (!['http:', 'https:'].includes(url.protocol)) return false
    const candidate = { url, host: url.hostname.toLowerCase().replace(/\.$/, '') }
    if (excluded.some(matches => matches(candidate))) return false
    if (included.length) return included.some(matches => matches(candidate))
    return !targetHost || candidate.host === targetHost || (scope.include_subdomains && candidate.host.endsWith(`.${targetHost}`))
  }
}
