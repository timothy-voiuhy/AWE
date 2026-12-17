import { useCallback, useEffect, useRef, useState, type MouseEvent } from 'react'
import { createPortal } from 'react-dom'
import { browserRequest, desktop, type DesktopExtension, type DesktopExtensionState } from '../../api/desktop'

export function BrowserExtensions({ projectId, tabId, open, onClose }: { projectId: string; tabId: string; open: boolean; onClose: () => void }) {
  const [state, setState] = useState<DesktopExtensionState>({ context: 'default', error: '', extensions: [] })
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [url, setUrl] = useState('')
  const dialog = useRef<HTMLDialogElement>(null)
  const current = useRef('')
  const sequence = useRef(0)
  const key = `${projectId}/${tabId}`
  current.current = key

  const refresh = useCallback(async () => {
    if (current.current !== `${projectId}/${tabId}`) return
    if (!tabId) { setState({ context: 'default', error: '', extensions: [] }); return }
    const version = ++sequence.current
    try {
      const next = await browserRequest<DesktopExtensionState>('extensions', { project: projectId, id: tabId, command: 'list' })
      if (version === sequence.current && current.current === `${projectId}/${tabId}`) setState(next)
    } catch (e) { if (version === sequence.current && current.current === `${projectId}/${tabId}`) setError((e as Error).message) }
  }, [projectId, tabId])

  useEffect(() => {
    setState({ context: 'default', error: '', extensions: [] })
    setError('')
    setBusy(false)
    void refresh()
    const interval = window.setInterval(() => { if (!document.hidden) void refresh() }, 2000)
    const unsubscribe = desktop()!.subscribe(value => {
      if (value && typeof value === 'object' && 'extensionsChanged' in value && 'project' in value && value.project === projectId) void refresh()
    })
    return () => { sequence.current++; window.clearInterval(interval); unsubscribe() }
  }, [refresh, projectId])

  useEffect(() => {
    if (open && !dialog.current?.open) dialog.current?.showModal()
    else if (!open && dialog.current?.open) dialog.current.close()
  }, [open])

  async function command(operation: string, values: Record<string, unknown> = {}) {
    if (!tabId) return
    const commandKey = key
    sequence.current++
    setBusy(true); setError('')
    try {
      await browserRequest('extensions', { project: projectId, id: tabId, command: operation, ...values })
      if (current.current === commandKey) await refresh()
      return true
    } catch (e) { if (current.current === commandKey) { await refresh(); if (current.current === commandKey) setError((e as Error).message) } return false }
    finally { if (current.current === commandKey) setBusy(false) }
  }

  function activate(extension: DesktopExtension, event: MouseEvent<HTMLButtonElement>) {
    const rect = event.currentTarget.getBoundingClientRect()
    if (dialog.current?.open) { dialog.current.close(); onClose() }
    void command('action', { extensionId: extension.id, bounds: { x: rect.x, y: rect.y, width: rect.width, height: rect.height } })
  }
  function setEnabled(extension: DesktopExtension, enabled: boolean) {
    setState(current => ({ ...current, extensions: current.extensions.map(item => item.id === extension.id ? { ...item, enabled } : item) }))
    void command('set-enabled', { extensionId: extension.id, enabled })
  }

  return <>
    {state.extensions.some(extension => extension.enabled && extension.loaded && extension.pinned && extension.hasAction) && <div className="browser-extension-actions" aria-label="Extension actions">
      {state.extensions.filter(extension => extension.enabled && extension.loaded && extension.pinned && extension.hasAction).map(extension => <button type="button" key={extension.id} className="browser-extension-action" title={extension.title} aria-label={`Open ${extension.name}`} onClick={event => activate(extension, event)}>
        {extension.icon ? <img src={extension.icon} alt="" /> : <span aria-hidden="true">{extension.name.slice(0, 1)}</span>}
        {extension.badge && <small>{extension.badge}</small>}
      </button>)}
    </div>}
    {!open && error && <button className="browser-extension-error" type="button" title={error} aria-label={`Extension error: ${error}`} onClick={() => { setError(''); void refresh() }}>!</button>}
    {createPortal(<dialog ref={dialog} className="browser-extensions-dialog" aria-labelledby="browser-extensions-title" onCancel={onClose} onClose={onClose}>
      <header><div><h2 id="browser-extensions-title">Extensions</h2><p>Session: <strong>{state.context}</strong></p></div><button type="button" aria-label="Close extensions" onClick={onClose}>×</button></header>
      <section className="browser-extension-install">
        <form onSubmit={event => { event.preventDefault(); void command('install-store', { url }) }}>
          <label>Chrome Web Store URL or extension ID<input aria-label="Chrome Web Store URL or extension ID" value={url} onChange={event => setUrl(event.target.value)} placeholder="Paste an extension's store link or ID" /></label>
          <button disabled={busy || !tabId || !url.trim()}>Install</button>
        </form>
        <div className="browser-extension-install-actions">
          <button type="button" disabled={busy || !tabId} onClick={() => void command('install-unpacked')}>Load unpacked</button>
          <button type="button" disabled={busy || !tabId} onClick={() => void command('install-archive')}>Install ZIP / CRX</button>
          <button type="button" disabled={busy || !tabId} onClick={() => void command('browse').then(success => { if (success) onClose() })}>Browse Web Store</button>
        </div>
        <p className="muted">Extensions and their enable, pin, and removal settings apply to all projects. Extension data stays separate for each project and browser session. Reload an open site after installing or enabling an extension.</p>
        <p className="muted">Some Chrome APIs are unavailable in the embedded browser. Check the extension on your site after installing.</p>
      </section>
      {(error || state.error) && <p className="error" role="alert">{error || state.error}</p>}
      {busy && <p className="browser-extension-progress" role="status">Working…</p>}
      <section className="browser-extension-list" aria-label="Installed extensions">
        {!state.extensions.length && <p className="empty">No extensions installed.</p>}
        {state.extensions.map(extension => <article key={extension.id} className="browser-extension-card">
          <header>{extension.icon && <img src={extension.icon} alt="" />}<div><h3>{extension.name}</h3><span>{extension.version} · {extension.source === 'store' ? 'Chrome Web Store' : extension.source === 'archive' ? 'ZIP / CRX' : 'Unpacked'}</span><code>{extension.id}</code></div><label><input type="checkbox" aria-label={`Enable ${extension.name}`} checked={extension.enabled} disabled={busy} onChange={event => setEnabled(extension, event.target.checked)} />Enabled</label></header>
          {extension.error && <p className="error">{extension.error}</p>}
          {extension.enabled && !extension.loaded && !extension.error && <p className="error">The extension is not loaded. Try reloading it.</p>}
          <div className="browser-extension-card-actions">
            {extension.hasAction && <button type="button" disabled={busy || !extension.loaded} onClick={event => activate(extension, event)}>Open</button>}
            {extension.hasOptions && <button type="button" disabled={busy || !extension.loaded} onClick={() => void command('options', { extensionId: extension.id }).then(success => { if (success) onClose() })}>Options</button>}
            <button type="button" aria-pressed={extension.pinned} disabled={busy} onClick={() => void command('pin', { extensionId: extension.id, pinned: !extension.pinned })}>{extension.pinned ? 'Unpin' : 'Pin to toolbar'}</button>
            <button type="button" disabled={busy || !extension.enabled} onClick={() => void command('reload', { extensionId: extension.id })}>Reload extension</button>
            <button type="button" className="browser-extension-remove" disabled={busy} onClick={() => void command('remove', { extensionId: extension.id })}>Remove</button>
          </div>
          <details><summary>Permissions</summary>{extension.permissions.length ? <ul>{extension.permissions.map(permission => <li key={permission}>{permission}</li>)}</ul> : <p className="muted">No additional permissions requested.</p>}</details>
        </article>)}
      </section>
    </dialog>, document.body)}
  </>
}
