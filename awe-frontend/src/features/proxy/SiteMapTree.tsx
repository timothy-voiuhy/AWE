import type { MouseEvent } from 'react'
import type { useCollectionSelection } from '../selection/useCollectionSelection'
import { trafficSelection } from '../selection/model'
import type { TrafficEntry } from '../../api/client'
import { hostBranchId, pathBranchId, type SiteNode, type SiteTree } from './sitemapState'

interface Props {
  selection?: ReturnType<typeof useCollectionSelection>
  trees: SiteTree[]; selected: string; expanded: string[]
  onExpand: (id: string, open: boolean) => void
  onSelect: (entry: TrafficEntry, event: MouseEvent<HTMLButtonElement>) => void
  onDelete: (host: string, path: string) => void
  onScope: (host: string, path: string, included: boolean) => void
}
function BranchActions({ host, path, onDelete, onScope }: Pick<Props, 'onDelete' | 'onScope'> & { host: string; path: string }) {
  return <span className="tree-actions">
    <button onClick={event => { event.preventDefault(); onScope(host, path, true) }}>+Scope</button>
    <button onClick={event => { event.preventDefault(); onScope(host, path, false) }}>−Scope</button>
    <button className="danger" onClick={event => { event.preventDefault(); onDelete(host, path) }}>Delete</button>
  </span>
}
function PathBranch({ host, node, ...props }: Omit<Props, 'trees'> & { host: string; node: SiteNode }) {
  const id = pathBranchId(host, node.path), open = props.expanded.includes(id)
  return <details className="site-tree-node" open={open} onToggle={event => {
    if (event.target === event.currentTarget) props.onExpand(id, event.currentTarget.open)
  }}>
    <summary aria-label={`Path ${host}${node.path || '/'}`} aria-expanded={open}><code>{node.name}</code><span>{node.count}</span><BranchActions host={host} path={node.path} onDelete={props.onDelete} onScope={props.onScope} /></summary>
    {node.entries.map(entry => <div key={entry.id} className="site-tree-selection-row" {...props.selection?.rowProps(trafficSelection(entry))}>{props.selection?.checkbox(trafficSelection(entry))}<button type="button" className={`site-tree-leaf ${props.selected === entry.id ? 'selected' : ''}`} data-traffic-id={entry.id} aria-pressed={props.selected === entry.id} onClick={event => props.onSelect(entry, event)} key={entry.id}>
      <b>{entry.method}</b><span>{entry.path}</span><i className={entry.status_code >= 500 ? 'status-5' : entry.status_code >= 400 ? 'status-4' : entry.status_code >= 300 ? 'status-3' : 'status-2'}>{entry.status_code}</i>
    </button>{props.selection?.trigger(trafficSelection(entry))}</div>)}
    {[...node.children.values()].sort((a, b) => a.name.localeCompare(b.name)).map(child => <PathBranch host={host} node={child} {...props} key={child.path} />)}
  </details>
}
export function SiteMapTree({ trees, ...props }: Props) {
  return <>{trees.map(tree => {
    const id = hostBranchId(tree.host), open = props.expanded.includes(id)
    return <details open={open} onToggle={event => {
      if (event.target === event.currentTarget) props.onExpand(id, event.currentTarget.open)
    }} key={tree.host}>
      <summary aria-label={`Host ${tree.host}`} aria-expanded={open}><b>{tree.host}</b><span>{tree.count}</span><BranchActions host={tree.host} path="" onDelete={props.onDelete} onScope={props.onScope} /></summary>
      {[...tree.root.children.values()].sort((a, b) => a.name.localeCompare(b.name)).map(node => <PathBranch host={tree.host} node={node} {...props} key={node.path} />)}
    </details>
  })}</>
}
