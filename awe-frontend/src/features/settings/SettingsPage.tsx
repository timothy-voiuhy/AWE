import { useEffect, useMemo, useRef, useState } from 'react'
import { Link, useLocation, useNavigate, useParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { api } from '../../api/client'
import { OptionsMenu } from '../../components/OptionsMenu'
import { UserAgentList } from './UserAgentList'
import { defaultSettings, saveSettings, settingsSchema, useAppSettings, validateSettings, type AppSettings, type SettingsField, type SettingsSection } from './preferences'
import './settings.css'

const sections = [
 { id: 'appearance', title: 'Appearance', glyph: '◐', description: 'Colors, fonts, scaling, and accessibility.' },
 { id: 'editor', title: 'Editors', glyph: '≡', description: 'Message views, code text, and formatting defaults.' },
 { id: 'terminal', title: 'Terminal', glyph: '>_', description: 'Console typography, cursor, and scrollback.' },
 { id: 'browser', title: 'Embedded browser', glyph: '◉', description: 'Tabs, website behavior, downloads, and permissions.' },
 { id: 'workspace', title: 'Workspace', glyph: '⌂', description: 'Navigation and desktop behavior.' },
 { id: 'data', title: 'Import & export', glyph: '⇄', description: 'Transfer or restore your app preferences.' },
] as const
function exportFile(settings: AppSettings) {
 const url = URL.createObjectURL(new Blob([JSON.stringify(settings, null, 2) + '\n'], { type: 'application/json' }))
 const link = document.createElement('a'); link.href = url; link.download = 'awe-preferences.json'; link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export function SettingsPage() {
 const preferences = useAppSettings(), { '*': route = 'appearance' } = useParams(), location = useLocation(), navigate = useNavigate()
 const section = sections.find(item => item.id === route) || sections[0]
 const [draft, setDraft] = useState<AppSettings>(preferences), [search, setSearch] = useState(''), [busy, setBusy] = useState(false), [notice, setNotice] = useState(''), [error, setError] = useState('')
 const upload = useRef<HTMLInputElement>(null), changed = JSON.stringify(draft) !== JSON.stringify(preferences)
 const baseline = useRef(preferences)
 useEffect(() => {
  const previous = baseline.current
  if (previous === preferences) return
  baseline.current = preferences
  setDraft(current => {
   const next = structuredClone(current)
   for (const section of Object.keys(settingsSchema) as SettingsSection[]) {
    for (const key of Object.keys(settingsSchema[section])) {
     const oldValues = previous[section] as unknown as Record<string, unknown>, incoming = preferences[section] as unknown as Record<string, unknown>, values = next[section] as unknown as Record<string, unknown>
     if (JSON.stringify(values[key]) === JSON.stringify(oldValues[key])) values[key] = incoming[key]
    }
   }
   return next
  })
 }, [preferences])
 const native = Boolean(window.aweDesktop?.saveAppSettings), desktop = Boolean(window.aweDesktop)
 const projects = useQuery({ queryKey: ['projects'], queryFn: api.listProjects, enabled: section.id === 'workspace' })
 const pendingRef = useRef(false); pendingRef.current = changed
 useEffect(() => { if (!route) navigate('/settings/appearance', { replace: true }) }, [route, navigate])
 useEffect(() => { if (window.aweDesktop) return; const warn = (event: BeforeUnloadEvent) => { if (pendingRef.current) event.preventDefault() }; window.addEventListener('beforeunload', warn); return () => window.removeEventListener('beforeunload', warn) }, [])
 // Section links share this mounted page so drafts survive navigation between categories.
 const query = search.trim().toLocaleLowerCase()
 const visible = useMemo(() => Object.entries(settingsSchema).map(([key, fields]) => ({ section: key as SettingsSection, info: sections.find(item => item.id === key)!, fields: Object.entries(fields).filter(([, field]) => !query || `${field.label} ${field.description} ${key}`.toLocaleLowerCase().includes(query)) })).filter(item => query ? item.fields.length : item.section === section.id), [query, section.id])
 function change(group: SettingsSection, key: string, value: unknown) { setDraft(current => ({ ...current, [group]: { ...current[group], [key]: value } })); setNotice(''); setError('') }
 async function save() {
  setError(''); setBusy(true)
  try { const clean = validateSettings(draft); await saveSettings(clean); setDraft(clean); setNotice('') } catch (cause) { setError((cause as Error).message) } finally { setBusy(false) }
 }
 async function importSettings(file?: File) {
  if (!file) return
  try { if (file.size > 5 * 1024 * 1024) throw Error('Choose a preferences JSON file no larger than 5 MB.'); const imported = validateSettings(JSON.parse(await file.text())); setDraft(imported); setError(''); setNotice('Preferences imported into the form. Save changes to apply them.') } catch (cause) { setError(`Import failed: ${(cause as Error).message}`) }
 }
 function restore(group?: SettingsSection) { const defaults = defaultSettings(); setDraft(current => group ? { ...current, [group]: defaults[group] } : defaults); setError(''); setNotice(group ? 'Section defaults restored in the form. Save changes to apply them.' : 'Defaults restored in the form. Save changes to apply them.') }
 async function chooseDirectory() { try { const folder = await window.aweDesktop?.chooseDownloadDirectory?.(); if (folder) change('browser', 'downloadDirectory', folder) } catch (cause) { setError((cause as Error).message) } }
 async function clearPermissions() { try { await window.aweDesktop?.clearBrowserPermissions?.(); setNotice('Temporary website permission grants cleared. Sites will ask again when access is requested.'); setError('') } catch (cause) { setError((cause as Error).message) } }
 function field(group: SettingsSection, key: string, spec: SettingsField) {
  const value = (draft[group] as unknown as Record<string, unknown>)[key], id = `setting-${group}-${key}`, descriptionId = `${id}-description`
  const disabled = group === 'browser' && !native || group === 'workspace' && key === 'confirmQuit' && !native
  if (group === 'browser' && key === 'userAgents') return <UserAgentList key={key} values={draft.browser.userAgents} userAgent={draft.browser.userAgent} disabled={disabled || busy} onChange={(userAgents, userAgent) => { setDraft(current => ({ ...current, browser: { ...current.browser, userAgents, userAgent } })); setNotice(''); setError('') }} />
  const control = spec.type === 'boolean' ? <input id={id} type="checkbox" role="switch" checked={Boolean(value)} disabled={disabled || busy} aria-describedby={descriptionId} onChange={event => change(group, key, event.target.checked)} /> : spec.choices ? <select id={id} disabled={disabled || busy} value={String(value)} aria-describedby={descriptionId} onChange={event => change(group, key, spec.type === 'choice-number' ? Number(event.target.value) : event.target.value)}>{spec.choices.map(([choice, label]) => <option value={choice} key={choice}>{label}</option>)}</select> : <div className="app-setting-input"><input id={id} type={spec.type === 'number' ? 'number' : 'text'} value={String(value)} min={spec.min} max={spec.max} step={spec.step} maxLength={spec.maxLength} disabled={disabled || busy} spellCheck={false} aria-describedby={descriptionId} onChange={event => change(group, key, spec.type === 'number' ? (event.target.value === '' ? '' : Number(event.target.value)) : event.target.value)} />{spec.unit && <span>{spec.unit}</span>}{spec.type === 'path' && <button type="button" className="subtle" disabled={!native || busy} onClick={() => void chooseDirectory()}>Browse…</button>}</div>
  return <div className={`app-setting-row ${spec.type === 'boolean' ? 'app-setting-toggle' : ''}`} key={`${group}-${key}`}><div><label htmlFor={id}>{spec.label}</label><p id={descriptionId}>{spec.description}</p></div><div className="app-setting-control">{control}</div></div>
 }
 return <main className="page feature-page app-settings-page">
  <header className="app-settings-header" aria-busy={busy}>
   <h1>Settings</h1>
   {changed && <span className="app-settings-unsaved" role="status" aria-label="Unsaved changes" title="Unsaved changes">●</span>}
   <div className="app-settings-save">
    <button type="button" className="subtle" disabled={!changed || busy} onClick={() => { setDraft(preferences); setNotice(''); setError('') }}>Discard</button>
    <button type="button" aria-label="Save changes" disabled={!changed || busy} onClick={() => void save()}>Save</button>
    <OptionsMenu label="Settings options"><button onClick={() => exportFile(draft)}>Export preferences</button><button onClick={() => upload.current?.click()}>Import preferences</button><button onClick={() => restore()}>Restore all defaults</button></OptionsMenu>
   </div>
  </header>
  <input ref={upload} type="file" accept="application/json,.json" aria-label="Import preferences file" hidden onChange={event => { void importSettings(event.target.files?.[0]); event.target.value = '' }} />
  {error && <p className="error app-settings-alert" role="alert">{error}</p>}{notice && <p className="success app-settings-alert" role="status">{notice}</p>}
  <div className="app-settings-workbench"><aside className="app-settings-nav"><label className="app-settings-search">Search settings<input type="search" placeholder="Find a preference…" value={search} onChange={event => setSearch(event.target.value)} /></label><nav aria-label="Settings sections">{sections.map(item => <Link to={`/settings/${item.id}`} key={item.id} aria-current={!query && item.id === section.id ? 'page' : undefined} onClick={() => setSearch('')}><span aria-hidden="true">{item.glyph}</span>{item.title}</Link>)}</nav><small>{native ? 'Preferences stay with this AWE desktop workspace.' : desktop ? 'Restart AWE Desktop to enable native browser preferences and durable desktop storage.' : 'App preferences are stored in this browser. Native browser controls are available in AWE Desktop.'}</small></aside>
   <section className="app-settings-content" key={query ? 'search' : location.pathname} aria-label={query ? 'Settings search results' : `${section.title} settings`}>
    {query && <header className="app-settings-section-header"><div><h2>Search results</h2><p>{visible.reduce((count, item) => count + item.fields.length, 0)} preferences match “{search}”.</p></div><button className="subtle" onClick={() => setSearch('')}>Clear search</button></header>}
    {visible.map(item => <section className="app-settings-section" key={item.section}><header className="app-settings-section-header"><div><h2>{item.info.title}</h2><p>{item.info.description}</p></div><button className="subtle" disabled={busy} onClick={() => restore(item.section)}>Restore section defaults</button></header>{item.section === 'browser' && !native && <p className="app-settings-hint">{desktop ? 'Restart AWE Desktop once to enable these browser controls.' : 'These settings control the native embedded browser in AWE Desktop.'}</p>}{item.fields.map(([key, spec]) => field(item.section, key, spec))}{item.section === 'appearance' && <div className="app-settings-preview"><span>Typography preview · saved settings apply across AWE</span><p>The details make the difference.</p><code>GET /api/example HTTP/1.1<br/>Content-Type: application/json<br/><br/>{'{ "ready": true, "status": 200 }'}</code></div>}{item.section === 'browser' && <div className="app-settings-section-footer"><button className="subtle" disabled={!native || busy} onClick={() => void clearPermissions()}>Clear temporary permission grants</button><p>This keeps website cookies, local storage, session storage, and extensions.</p></div>}{item.section === 'workspace' && <div className="app-settings-section-footer"><h3>Project configuration</h3><p>Execution limits, project proxy configuration, and AI providers belong to each project.</p>{projects.data?.map(project => <Link className="app-settings-project" key={project.id} to={`/projects/${project.id}/settings`}>{project.name}<span>Project settings →</span></Link>)}</div>}</section>)}
    {!query && section.id === 'data' && <section className="app-settings-section"><header className="app-settings-section-header"><div><h2>Import & export</h2><p>Take your preferences to another installation.</p></div></header><div className="app-settings-data-card"><h3>Export preferences</h3><p>Download the preferences currently shown in this form. The file includes appearance, editors, terminal, browser, and workspace choices.</p><button onClick={() => exportFile(draft)}>Export preferences</button></div><div className="app-settings-data-card"><h3>Import preferences</h3><p>Open an AWE preferences JSON file, review the imported values, then save to apply them. Project data, credentials, browser cookies, and tool workspaces are kept separately.</p><button className="subtle" onClick={() => upload.current?.click()}>Import preferences</button></div><div className="app-settings-data-card"><h3>Start from defaults</h3><p>Restore the application's preferences in this form. Your projects, captures, browser profiles, and saved work remain available.</p><button className="subtle" onClick={() => restore()}>Restore all defaults</button></div></section>}
   </section>
  </div>
 </main>
}
