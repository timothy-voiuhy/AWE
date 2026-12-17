import { useEffect, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { staticAnalysisApi } from './staticAnalysisApi'

export function TechnologyProvidersDialog({ project, onClose }: { project: string; onClose: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null), [page, setPage] = useState(1)
  const providers = useQuery({ queryKey: ['static-analysis', project, 'technology-providers'], queryFn: () => staticAnalysisApi.technologyProviders(project) })
  const outputs = useQuery({ queryKey: ['static-analysis', project, 'technology-outputs', page], queryFn: () => staticAnalysisApi.technologyOutputs(project, page), refetchInterval: 5000 })
  useEffect(() => { dialog.current?.showModal() }, [])
  const pages = Math.max(1, Math.ceil((outputs.data?.total || 0) / 50))
  return <dialog ref={dialog} className="technology-providers-dialog" aria-labelledby="technology-providers-title" onCancel={onClose} onClose={onClose}>
    <header><h2 id="technology-providers-title">Technology providers</h2><button type="button" onClick={onClose} aria-label="Close technology providers">×</button></header>
    <div className="technology-providers-content">
      {providers.data && <><p><b>Passive analyzer</b> · {providers.data.passive_provider.technologies} built-in technology signatures · {providers.data.passive_provider.signature_pack}</p><p className="muted">Inspects saved headers, cookies, HTML and script references. Runtime JavaScript and live DOM values are not collected.</p><h3>Registered transforms</h3>{providers.data.transforms.length ? <ul>{providers.data.transforms.map(tool => <li key={tool.id}>{tool.name} <small>· {tool.mode}</small></li>)}</ul> : <p className="muted">No technology transforms registered.</p>}</>}
      <p><Link to={`/projects/${project}/network/transforms`} onClick={onClose}>Manage transforms</Link> · <Link to="/docker" onClick={onClose}>Custom Docker tools</Link> · <Link to={`/projects/${project}/network/docs?doc=service-discovery`} onClick={onClose}>Provider contract and setup</Link></p>
      <h3>Tool outputs · {outputs.data?.total || 0}</h3>
      <div className="technology-outputs-scroll">{outputs.data?.items.length ? <table><thead><tr><th>Technology</th><th>Endpoint</th><th>Provider</th><th>Confidence</th></tr></thead><tbody>{outputs.data.items.map(item => <tr key={item.id}><td>{item.name}{item.version && ` ${item.version}`}</td><td><code>{item.url}</code></td><td title={item.source_id}>{item.source}</td><td>{Math.round(item.confidence * 100)}%</td></tr>)}</tbody></table> : <p className="muted">No tool outputs yet. Passive detections appear in the Technologies category.</p>}</div>
      {(providers.error || outputs.error) && <p role="alert" className="error">{providers.error?.message || outputs.error?.message}<button type="button" onClick={() => { void providers.refetch(); void outputs.refetch() }}>Retry</button></p>}
    </div>
    <footer><button type="button" disabled={page <= 1} onClick={() => setPage(value => value - 1)} aria-label="Previous technology outputs">‹</button><span>Page {page} / {pages}</span><button type="button" disabled={page >= pages} onClick={() => setPage(value => value + 1)} aria-label="Next technology outputs">›</button><button type="button" onClick={onClose}>Done</button></footer>
  </dialog>
}
