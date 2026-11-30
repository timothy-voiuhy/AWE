import type { TrafficEntry } from '../../api/client'

export interface SiteNode { name: string; path: string; count: number; children: Map<string, SiteNode>; entries: TrafficEntry[] }
export interface SiteTree { host: string; root: SiteNode; count: number }
export const hostBranchId = (host: string) => JSON.stringify(['host', host])
export const pathBranchId = (host: string, path: string) => JSON.stringify(['path', host, path])
export const stringArray = (value: unknown) => Array.isArray(value) && value.every(item => typeof item === 'string')

function paths(path: string) {
  const segments = path.split('/').filter(Boolean)
  let current = ''
  return (segments.length ? segments : ['/']).map(name => {
    current = name === '/' ? '' : `${current}/${name}`
    return { name, path: current }
  })
}
export function requestBranchIds(entry: Pick<TrafficEntry, 'host' | 'path'>) {
  return [hostBranchId(entry.host), ...paths(entry.path).map(node => pathBranchId(entry.host, node.path))]
}
export function setBranchExpanded(previous: string[], id: string, open: boolean) {
  if (previous.includes(id) === open) return previous
  return open ? [...previous, id] : previous.filter(value => value !== id)
}
export function buildSiteTrees(entries: TrafficEntry[]): SiteTree[] {
  const hosts = new Map<string, SiteTree>()
  for (const entry of entries) {
    let tree = hosts.get(entry.host)
    if (!tree) {
      tree = { host: entry.host, root: { name: '', path: '', count: 0, children: new Map(), entries: [] }, count: 0 }
      hosts.set(entry.host, tree)
    }
    tree.count += 1
    tree.root.count += 1
    let node = tree.root
    for (const part of paths(entry.path)) {
      if (!node.children.has(part.name)) node.children.set(part.name, { ...part, count: 0, children: new Map(), entries: [] })
      node = node.children.get(part.name)!
      node.count += 1
    }
    node.entries.push(entry)
  }
  return [...hosts.values()].sort((a, b) => a.host.localeCompare(b.host))
}
