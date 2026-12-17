import type { StoredResult, TrafficEntry } from '../../api/client'

export const SELECTION_LIMIT = 1000
export interface SelectionItem {
  id: string
  label: string
  kind: string
  value: string
  urls: string[]
  result?: { category: string; key: string; sessionId?: string; reviewed: boolean }
  trafficId?: string
}
export interface SelectionContext { projectId: string; surface: string; items: readonly SelectionItem[] }
export interface SelectionTarget { kind: string; value: string; surface: string; source_id: string }
export function endpointSelection(projectId: string, surface: string, value: string, sourceId: string): SelectionContext | null {
  const url = httpUrl(value)
  return url ? { projectId, surface, items: [{ id: sourceId, label: url, kind: 'url', value: url, urls: [url] }] } : null
}
export function httpUrl(value: unknown): string | null {
  if (typeof value !== 'string' || !/^https?:\/\//i.test(value)) return null
  try {
    const url = new URL(value)
    return url.hostname && !url.username && !url.password && !/[\s\\]/.test(value) ? value : null
  } catch { return null }
}
export function resultSelection(result: StoredResult, sessionId = 'all'): SelectionItem {
  const data = result.data
  let url = httpUrl(data.url ?? data.endpoint)
  if (result.category === 'fuzz' && url && data.path) {
    try { url = httpUrl(new URL(String(data.path), url).href) } catch { /* retain base */ }
  }
  if (!url && result.category === 'portscan' && data.host) {
    const host = String(data.host), port = String(data.port ?? '')
    url = httpUrl(`${['443', '8443'].includes(port) ? 'https' : 'http'}://${host.includes(':') && !host.startsWith('[') ? `[${host}]` : host}${port ? `:${port}` : ''}`)
  }
  const known = Array.isArray(data.urls) ? data.urls.map(httpUrl).filter((value): value is string => !!value) : []
  const urls = [...new Set([...(url ? [url] : []), ...known])]
  const host = ['subdomain', 'dns'].includes(result.category) ? String(data.domain ?? data.name ?? result.result_key).trim() : ''
  return {
    id: JSON.stringify([result.category, result.result_key]), label: result.result_key,
    kind: host ? ((/^(?:\d{1,3}\.){3}\d{1,3}$/.test(host) || host.startsWith('[')) ? 'ip' : 'subdomain') : urls.length ? 'url' : 'record',
    value: host || urls[0] || result.result_key, urls,
    result: { category: result.category, key: result.result_key, reviewed: result.reviewed, ...(sessionId === 'all' ? {} : { sessionId }) },
  }
}
export function trafficSelection(entry: TrafficEntry): SelectionItem {
  const request = entry.request
  const explicit = httpUrl(request.url ?? request.endpoint)
  const scheme = request.scheme === 'http' || request.protocol === 'http' || request.tls === false ? 'http' : 'https'
  const url = explicit || httpUrl(`${scheme}://${entry.host}${entry.path.startsWith('/') ? '' : '/'}${entry.path}`)
  return { id: entry.id, label: `${entry.method} ${entry.host}${entry.path}`, kind: url ? 'url' : 'record', value: url || entry.path, urls: url ? [url] : [], trafficId: entry.id }
}
export function browserUrl(item: SelectionItem): string | null {
  return item.urls[0] || (['domain', 'subdomain', 'ip'].includes(item.kind) ? httpUrl(`https://${item.value}`) : null)
}
export function itemTargets(item: SelectionItem, acceptedKinds?: readonly string[]): Array<{ kind: string; value: string }> {
  if (item.urls.length && (!acceptedKinds || acceptedKinds.includes('url') || acceptedKinds.includes('endpoint'))) {
    const kind = !acceptedKinds || acceptedKinds.includes('url') ? 'url' : 'endpoint'
    return item.urls.map(value => ({ kind, value }))
  }
  return !acceptedKinds || acceptedKinds.includes(item.kind) ? [{ kind: item.kind, value: item.value }] : []
}
export function selectionTargets(context: SelectionContext, acceptedKinds?: readonly string[]): SelectionTarget[] {
  const targets: SelectionTarget[] = []
  const seen = new Set<string>()
  for (const item of context.items) {
    for (const { kind, value } of itemTargets(item, acceptedKinds)) {
      const key = JSON.stringify([kind, value])
      if (seen.has(key)) continue
      seen.add(key); targets.push({ kind, value, surface: context.surface, source_id: item.id })
    }
  }
  return targets
}
export function nextSelection(order: string[], current: ReadonlySet<string>, id: string, anchor: string, modifiers: { toggle?: boolean; range?: boolean }): Set<string> {
  if (modifiers.range && order.includes(anchor)) {
    const a = order.indexOf(anchor), b = order.indexOf(id)
    if (b < 0) return new Set(current)
    return new Set([...(modifiers.toggle ? current : []), ...order.slice(Math.min(a, b), Math.max(a, b) + 1)])
  }
  if (modifiers.toggle) { const next = new Set(current); if (next.has(id)) next.delete(id); else next.add(id); return next }
  return new Set([id])
}
