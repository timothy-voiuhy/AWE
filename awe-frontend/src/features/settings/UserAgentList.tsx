import { useMemo, useRef, useState } from 'react'
import { addUserAgents, importUserAgents } from './user-agents'

interface Props {
 values: string[]
 userAgent: string
 disabled: boolean
 onChange: (values: string[], userAgent: string) => void
 selectionOnly?: boolean
}
const pageSize = 50

export function UserAgentList({ values, userAgent, disabled, onChange, selectionOnly = false }: Props) {
 const [paste, setPaste] = useState(''), [query, setQuery] = useState(''), [page, setPage] = useState(0)
 const [error, setError] = useState(''), [notice, setNotice] = useState('')
 const [reading, setReading] = useState(false), upload = useRef<HTMLInputElement>(null)
 const controlsDisabled = disabled || reading
 const indexed = useMemo(() => values.map(value => ({ value, search: value.toLowerCase() })), [values])
 const matches = useMemo(() => {
  const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean)
  return indexed.filter(entry => terms.every(term => entry.search.includes(term)))
 }, [indexed, query])
 const lastPage = Math.max(0, Math.ceil(matches.length / pageSize) - 1), activePage = Math.min(page, lastPage)
 const start = activePage * pageSize, shown = matches.slice(start, start + pageSize)
 function added(result: ReturnType<typeof addUserAgents>, clearPaste = false) {
  onChange(result.values, userAgent); setError(''); if (clearPaste) setPaste('')
  setNotice(`${result.added} added${result.duplicates ? `, ${result.duplicates} duplicates skipped` : ''}. Save changes to keep this collection.`)
 }
 function add(text: string, clearPaste = false) {
  try {
   added(addUserAgents(values, text), clearPaste)
  } catch (cause) { setError((cause as Error).message); setNotice('') }
 }
 async function importFile(file?: File) {
  if (!file) return
  setReading(true)
  try { added(await importUserAgents(values, file)) } catch (cause) { setError((cause as Error).message); setNotice('') } finally { setReading(false) }
 }
 function select(value: string) { onChange(values, value); setError(''); setNotice('Save changes to apply the selected user agent. Reload existing pages after saving.') }
 function remove(value: string) {
  onChange(values.filter(entry => entry !== value), userAgent === value ? '' : userAgent)
  setError(''); setNotice(userAgent === value ? 'Entry removed. Chromium default selected. Save changes to apply.' : 'Entry removed. Save changes to keep this collection.')
 }
 return <section className="app-settings-user-agents" aria-labelledby="user-agent-library-heading">
  <header><div><h3 id="user-agent-library-heading">Saved user agents</h3><p>{selectionOnly ? 'Choose from your app collection, then save the project user agent.' : 'Paste one user agent per line or upload a text or JSON file. Blank lines and duplicates are ignored. Choose an entry below, then save changes.'}</p></div><span>{values.length.toLocaleString()} saved</span></header>
  {!selectionOnly && <>
  <label htmlFor="user-agent-paste">Paste user agents</label>
  <textarea id="user-agent-paste" value={paste} onChange={event => setPaste(event.target.value)} disabled={controlsDisabled} rows={4} maxLength={5140000} spellCheck={false} placeholder={'Mozilla/5.0 (…) Chrome/… Safari/…\nMozilla/5.0 (…) Firefox/…'} aria-describedby="user-agent-paste-help" />
  <input ref={upload} type="file" hidden aria-label="User-agent file" accept=".txt,.list,.json,text/plain,application/json" onChange={event => { void importFile(event.target.files?.[0]); event.target.value = '' }} />
  <div className="user-agent-actions"><button type="button" disabled={controlsDisabled || !paste.trim()} onClick={() => add(paste, true)}>Add to list</button><button type="button" className="subtle" disabled={controlsDisabled} onClick={() => upload.current?.click()}>{reading ? 'Reading file…' : 'Upload user-agent file'}</button><button type="button" className="subtle" disabled={controlsDisabled || !userAgent.trim() || values.includes(userAgent)} onClick={() => add(userAgent)}>Add current user agent</button><small id="user-agent-paste-help">Up to 10,000 entries · 512 characters per entry. Text: one per line. JSON: an array of strings.</small></div>
  </>}
  {error && <p className="error" role="alert">{error}</p>}{notice && <p className="user-agent-notice" role="status">{notice}</p>}
  <label htmlFor="user-agent-search">Search user agents</label>
  <input id="user-agent-search" type="search" value={query} onChange={event => { setQuery(event.target.value); setPage(0) }} placeholder="Search browser, platform, or any text…" disabled={controlsDisabled} />
  <fieldset className="user-agent-choices" disabled={controlsDisabled}><legend>Choose a user agent</legend>
   <label className="user-agent-default"><input type="radio" name="saved-user-agent" checked={!userAgent} onChange={() => select('')} /><span>Chromium default</span></label>
   <ul aria-label="Saved user agents">{shown.map(({ value }) => <li key={value}><label><input type="radio" name="saved-user-agent" checked={userAgent === value} onChange={() => select(value)} /><code>{value}</code></label>{!selectionOnly && <button type="button" className="subtle" aria-label={`Remove ${value}`} title="Remove from saved user agents" onClick={() => remove(value)}>×</button>}</li>)}</ul>
   {!shown.length && <p className="user-agent-empty">{values.length ? 'No user agents match your search.' : selectionOnly ? 'Add saved user agents in app settings, or enter a custom value above.' : 'Your collection is empty. Paste user agents above to get started.'}</p>}
  </fieldset>
  <footer><span>{matches.length ? `${start + 1}–${Math.min(start + pageSize, matches.length)} of ${matches.length.toLocaleString()}` : '0'} matching entries</span>{lastPage > 0 && <div><button type="button" className="subtle" disabled={controlsDisabled || activePage === 0} onClick={() => setPage(activePage - 1)}>Previous user agents</button><button type="button" className="subtle" disabled={controlsDisabled || activePage === lastPage} onClick={() => setPage(activePage + 1)}>Next user agents</button></div>}</footer>
 </section>
}
