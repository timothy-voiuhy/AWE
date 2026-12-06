import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { readProjectNavigation } from '../../hooks/projectNavigation'
import { OptionsMenu } from '../../components/OptionsMenu'
import { bytesHex, bytesText, makeId, parseInput, type InputFormat } from './decoder/engine'
import { MAX_INPUT, type CompareInput, type CompareOptions, type CompareResult, type DiffRow, type InlinePart } from './comparer/engine'
import { comparerKey, newComparison, useComparerWorkspace, validateComparerWorkspace, type Comparison } from './comparer/workspace'
import './comparer/comparer.css'

const PAGE_SIZE = 160
const size = (bytes: number) => bytes < 1024 ? `${bytes} B` : bytes < 1048576 ? `${(bytes / 1024).toFixed(1)} KiB` : `${(bytes / 1048576).toFixed(2)} MiB`
function download(data: BlobPart, name: string, type = 'application/octet-stream') { const url = URL.createObjectURL(new Blob([data], { type })); const link = document.createElement('a'); link.href = url; link.download = name; link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000) }
function visual(value: string, whitespace: boolean) { return value.replace(/\r/g, '␍').replace(/\n/g, '↵').replace(/\t/g, whitespace ? '→   ' : '\t').replace(/ /g, whitespace ? '·' : ' ') }
function Parts({ parts, fallback, whitespace }: { parts?: InlinePart[]; fallback?: string; whitespace: boolean }) { return <code>{parts ? parts.map((part, index) => <span key={index} className={part.changed ? 'inline-change' : undefined}>{visual(part.text, whitespace)}</span>) : visual(fallback || '', whitespace)}</code> }
type VisibleRow = { row: DiffRow; index: number } | { fold: string; start: number; end: number }
function visibleRows(rows: DiffRow[], changesOnly: boolean, context: number, expanded: Set<string>): VisibleRow[] {
  const output: VisibleRow[] = []
  if (!changesOnly) return rows.map((row, index) => ({ row, index }))
  const kept = new Set<number>()
  rows.forEach((row, index) => { if (row.kind !== 'same') for (let cursor = Math.max(0, index - context); cursor <= Math.min(rows.length - 1, index + context); cursor++) kept.add(cursor) })
  for (let index = 0; index < rows.length;) {
    if (kept.has(index)) { output.push({ row: rows[index], index }); index++; continue }
    const start = index; while (index < rows.length && !kept.has(index)) index++
    const fold = `${start}:${index}`
    if (expanded.has(fold)) for (let cursor = start; cursor < index; cursor++) output.push({ row: rows[cursor], index: cursor })
    else output.push({ fold, start, end: index })
  }
  return output
}
export function ComparerPage() {
  const { workspace, current, commit, hydrating, status, storageError } = useComparerWorkspace(comparerKey())
  const pair = workspace.comparisons.find(item => item.id === workspace.activeId) || workspace.comparisons[0]
  const location = useLocation(), navigate = useNavigate(), [notice, setNotice] = useState('')
  const [result, setResult] = useState<CompareResult>(), [error, setError] = useState(''), [busy, setBusy] = useState(false), [stale, setStale] = useState(true)
  const [showInputs, setShowInputs] = useState(true), [whitespace, setWhitespace] = useState(false), [page, setPage] = useState(0), [selectedGroup, setSelectedGroup] = useState(0), [expanded, setExpanded] = useState(new Set<string>())
  const [query, setQuery] = useState(''), [optionsOpen, setOptionsOpen] = useState(false)
  const [past, setPast] = useState<Comparison[]>([]), [future, setFuture] = useState<Comparison[]>([]), lastEdit = useRef(0), lastSide = useRef('')
  const previousRef = useRef<Comparison[]>([]), redoRef = useRef<Comparison[]>([]), closed = useRef<Comparison>()
  const leftFile = useRef<HTMLInputElement>(null), rightFile = useRef<HTMLInputElement>(null), importFileRef = useRef<HTMLInputElement>(null), outputRef = useRef<HTMLDivElement>(null)
  const worker = useRef<Worker>(), sequence = useRef(0), deadline = useRef<ReturnType<typeof setTimeout>>(), pending = useRef<ReturnType<typeof setTimeout>>()
  function update(patch: Partial<Comparison>, record = true) {
    const state = current.current, active = state.comparisons.find(item => item.id === state.activeId)!
    if (record) { const target = Object.keys(patch).length === 1 && ('left' in patch || 'right' in patch) ? 'left' in patch ? 'left' : 'right' : ''; if (!target || target !== lastSide.current || Date.now() - lastEdit.current > 700) previousRef.current = [...previousRef.current.slice(-19), active]; redoRef.current = []; lastEdit.current = target ? Date.now() : 0; lastSide.current = target; setPast(previousRef.current); setFuture([]) }
    if ('left' in patch || 'right' in patch || 'options' in patch) setStale(true)
    commit({ ...state, comparisons: state.comparisons.map(item => item.id === active.id ? { ...item, ...patch } : item) })
  }
  function side(side: 'left' | 'right', patch: Partial<CompareInput>) { update({ [side]: { ...pair[side], ...patch } }) }
  function option(patch: Partial<CompareOptions>) { update({ options: { ...pair.options, ...patch } }) }
  function resetView() { setPage(0); setSelectedGroup(0); setExpanded(new Set()); setQuery('') }
  function clearHistory() { previousRef.current = []; redoRef.current = []; setPast([]); setFuture([]); lastSide.current = ''; lastEdit.current = 0 }
  function choose(id: string) { commit({ ...current.current, activeId: id }); previousRef.current = []; redoRef.current = []; setPast([]); setFuture([]); setResult(undefined); setStale(true); resetView() }
  function add(duplicate = false) {
    if (workspace.comparisons.length >= 8) return
    let ordinal = 1; while (workspace.comparisons.some(item => item.name === `Comparison ${ordinal}`)) ordinal++
    const next = duplicate ? { ...pair, id: makeId(), name: `${pair.name} copy`.slice(0, 120) } : newComparison(`Comparison ${ordinal}`)
    commit({ ...workspace, activeId: next.id, comparisons: [...workspace.comparisons, next] }); previousRef.current = []; redoRef.current = []; setPast([]); setFuture([]); setResult(undefined); setStale(true); resetView()
  }
  function undo(redo = false) { const source = redo ? redoRef : previousRef, destination = redo ? previousRef : redoRef, snapshot = source.current.pop(); if (!snapshot) return; destination.current.push(pair); update(snapshot, false); setPast([...previousRef.current]); setFuture([...redoRef.current]); resetView() }
  const stop = useCallback(() => { worker.current?.terminate(); clearTimeout(deadline.current); sequence.current++ }, [])
  const run = useCallback(() => {
    clearTimeout(pending.current); stop()
    const state = current.current, active = state.comparisons.find(item => item.id === state.activeId)!, id = ++sequence.current
    setBusy(true); setStale(true); setError('')
    try {
      const instance = new Worker(new URL('./comparer/comparer.worker.ts', import.meta.url), { type: 'module' }); worker.current = instance
      const fail = (message: string) => { if (sequence.current !== id) return; instance.terminate(); clearTimeout(deadline.current); setBusy(false); setStale(false); setError(message) }
      instance.onerror = () => fail('Comparison worker failed. Reload the page and retry.')
      instance.onmessage = (event: MessageEvent<{ id: number; result?: CompareResult; error?: string }>) => {
        if (event.data.id !== sequence.current) return
        const latest = current.current.comparisons.find(item => item.id === current.current.activeId)!
        if (latest.id !== active.id || latest.left !== active.left || latest.right !== active.right || latest.options !== active.options) return
        clearTimeout(deadline.current); instance.terminate(); setBusy(false); setStale(false)
        if (event.data.error) setError(event.data.error); else { setResult(event.data.result); setError(''); setPage(0); setSelectedGroup(0); setExpanded(new Set()) }
      }
      deadline.current = setTimeout(() => fail('Comparison stopped after 10 seconds. Use smaller inputs or Bytes mode.'), 10000)
      instance.postMessage({ id, left: active.left, right: active.right, options: active.options })
    } catch { setBusy(false); setStale(false); setError('Background processing is unavailable. Reload the app and retry.') }
  }, [current, stop])
  useEffect(() => { if (hydrating) return; setStale(true); stop(); const timer = setTimeout(run, 250); pending.current = timer; return () => { clearTimeout(timer); stop() } }, [pair.id, pair.left, pair.right, pair.options, hydrating, run, stop])
  const incoming = location.state as { compareSide?: unknown; input?: unknown; source?: unknown } | null
  useEffect(() => {
    if (hydrating || !incoming || typeof incoming.input !== 'string' || !['left', 'right'].includes(String(incoming.compareSide))) return
    const state = current.current, active = state.comparisons.find(item => item.id === state.activeId)!, target = incoming.compareSide as 'left' | 'right'
    previousRef.current = [...previousRef.current.slice(-19), active]; redoRef.current = []; setPast(previousRef.current); setFuture([])
    commit({ ...state, comparisons: state.comparisons.map(item => item.id === active.id ? { ...item, [target]: { value: incoming.input as string, format: 'text', name: typeof incoming.source === 'string' ? `${incoming.source}.txt`.slice(0, 512) : target === 'left' ? 'original.txt' : 'modified.txt' } } : item) })
    setNotice(`Selected message loaded as ${target === 'left' ? 'original' : 'modified'}. The other input was retained.`)
    navigate(location.pathname + location.search + location.hash, { replace: true, state: readProjectNavigation(incoming) })
  }, [incoming, location.key, location.pathname, location.search, location.hash, hydrating, current, commit, navigate])
  const shown = useMemo(() => {
    const list = visibleRows(result?.rows || [], pair.changesOnly, pair.options.context, expanded)
    return query ? list.filter(item => 'row' in item && `${item.row.left || ''}${item.row.right || ''}`.toLowerCase().includes(query.toLowerCase())) : list
  }, [result, pair.changesOnly, pair.options.context, expanded, query])
  const totalItems = result?.mode === 'bytes' ? pair.changesOnly ? result.byteRowOffsets!.length : Math.ceil(Math.max(result.stats.leftBytes, result.stats.rightBytes) / 16) : pair.view === 'fields' && result?.mode === 'json' ? result.fields.filter(field => `${field.path} ${field.left || ''} ${field.right || ''}`.toLowerCase().includes(query.toLowerCase())).length : shown.length
  const displayView = pair.view === 'fields' && result?.mode !== 'json' ? 'split' : pair.view
  const pages = Math.max(1, Math.ceil(totalItems / PAGE_SIZE)), actualPage = Math.min(page, pages - 1)
  const jump = useCallback((direction: number) => {
    if (!result || stale || error) return
    const fieldsView = pair.view === 'fields' && result.mode === 'json'
    const count = result.mode === 'bytes' ? result.byteRanges.length : fieldsView ? result.fields.length : result.stats.groups
    if (!count) return
    const group = !selectedGroup && direction < 0 ? count : (selectedGroup + direction - 1 + count) % count + 1; setSelectedGroup(group); setQuery('')
    if (result.mode === 'bytes') { const offset = result.byteRanges[group - 1].offset; const row = pair.changesOnly ? result.byteRowOffsets!.findIndex(value => value >= Math.floor(offset / 16) * 16) : Math.floor(offset / 16); setPage(Math.floor(row / PAGE_SIZE)) }
    else if (fieldsView) setPage(Math.floor((group - 1) / PAGE_SIZE))
    else {
      const rowIndex = visibleRows(result.rows, pair.changesOnly, pair.options.context, expanded).findIndex(item => 'row' in item && item.row.group === group)
      setPage(Math.max(0, Math.floor(rowIndex / PAGE_SIZE)))
    }
    setTimeout(() => outputRef.current?.querySelector(`[data-group="${group}"]`)?.scrollIntoView({ block: 'nearest' }), 0)
  }, [result, stale, error, selectedGroup, pair.view, pair.changesOnly, pair.options.context, expanded])
  useEffect(() => { const handler = (event: KeyboardEvent) => { if (event.target instanceof HTMLSelectElement) return; if (event.altKey && ['ArrowDown', 'ArrowUp'].includes(event.key)) { event.preventDefault(); jump(event.key === 'ArrowDown' ? 1 : -1) } }; window.addEventListener('keydown', handler); return () => window.removeEventListener('keydown', handler) }, [jump])
  async function file(file: File | undefined, target: 'left' | 'right' | 'workspace') {
    if (!file) return
    try {
      if (file.size > (target === 'workspace' ? 32 * 1048576 : MAX_INPUT)) throw Error('Input file limit is 2 MiB; workspace limit is 32 MiB.')
      if (target === 'workspace') { commit(validateComparerWorkspace(JSON.parse(await file.text()))); previousRef.current = []; redoRef.current = []; setPast([]); setFuture([]); closed.current = undefined; setResult(undefined); resetView(); setNotice('Workspace imported.'); return }
      const bytes = new Uint8Array(await file.arrayBuffer()); let value: string, format: InputFormat = 'text'
      try { value = bytesText(bytes) } catch { value = bytesHex(bytes); format = 'hex' }
      side(target, { value, format, name: file.name }); setNotice(`Loaded ${file.name} (${size(bytes.length)}).`)
    } catch (caught) { setNotice((caught as Error).message) }
  }
  function rawDownload(target: 'left' | 'right') { try { download(parseInput(pair[target].value, pair[target].format), pair[target].name || `${target}.bin`) } catch (caught) { setNotice((caught as Error).message) } }
  async function copy(value: string) { try { await navigator.clipboard.writeText(value); setNotice('Copied to clipboard.') } catch { setNotice('Clipboard unavailable. Download the content instead.') } }
  if (hydrating) return <main className="page comparer-page"><p role="status">Restoring saved comparisons…</p></main>
  return <main className="page feature-page comparer-page">
    <header className="comparer-header"><div><p className="eyebrow">Local analysis workbench</p><h1>Comparer</h1><p className="muted">Aligned text, structured messages, and exact byte differences. Shared across projects.</p></div><span className={status.startsWith('Session') ? 'error' : 'comparer-saved'} role="status">{status}</span></header>
    {(storageError || status.startsWith('Session')) && <p className="error" role="alert">{storageError || 'Browser storage is unavailable. Work survives navigation in this session; export to retain it across restarts.'}</p>}
    <div className="comparer-tabs"><div role="tablist" aria-label="Comparisons">{workspace.comparisons.map(item => <button role="tab" key={item.id} aria-selected={pair.id === item.id} onClick={() => choose(item.id)}>{item.name}</button>)}</div><button aria-label="New comparison" title="New comparison" disabled={workspace.comparisons.length >= 8} onClick={() => add()}>＋</button><button onClick={() => add(true)} disabled={workspace.comparisons.length >= 8}>Duplicate</button><OptionsMenu floating label="Comparer workspace options"><label>Comparison name<input maxLength={120} value={pair.name} onChange={event => update({ name: event.target.value }, false)} /></label><button onClick={() => { closed.current = pair; clearHistory(); const remaining = workspace.comparisons.filter(item => item.id !== pair.id); if (!remaining.length) remaining.push(newComparison()); commit({ ...workspace, comparisons: remaining, activeId: remaining[0].id }); setResult(undefined); resetView() }}>Close comparison</button><button disabled={!closed.current || workspace.comparisons.length >= 8} onClick={() => { if (closed.current) { const saved = { ...closed.current, name: workspace.comparisons.some(item => item.name === closed.current!.name) ? `${closed.current.name} restored`.slice(0,120) : closed.current.name }; closed.current = undefined; clearHistory(); commit({ ...workspace, activeId: saved.id, comparisons: [...workspace.comparisons, saved] }); resetView() } }}>Restore closed comparison</button><button onClick={() => download(JSON.stringify(workspace, null, 2), 'awe-comparer-workspace.json', 'application/json')}>Export workspace with inputs</button><button onClick={() => importFileRef.current?.click()}>Import workspace</button></OptionsMenu></div>
    <div className="comparer-toolbar"><label>Compare as<select aria-label="Comparison mode" value={pair.options.mode} onChange={event => option({ mode: event.target.value as CompareOptions['mode'] })}>{['auto', 'text', 'json', 'http', 'bytes'].map(mode => <option value={mode} key={mode}>{mode === 'auto' ? 'Auto detect' : mode.toUpperCase()}</option>)}</select></label><button onClick={run} disabled={busy}>Compare now</button>{busy && <button onClick={() => { clearTimeout(pending.current); stop(); setBusy(false); setStale(true); setNotice('Comparison cancelled. Edit an input or click Compare now to continue.') }}>Cancel</button>}<button onClick={() => { update({ left: pair.right, right: pair.left }); resetView() }}>Swap inputs</button><button disabled={!past.length} onClick={() => undo()}>Undo</button><button disabled={!future.length} onClick={() => undo(true)}>Redo</button><button aria-expanded={optionsOpen} onClick={() => setOptionsOpen(value => !value)}>Comparison options</button><button onClick={() => setShowInputs(value => !value)}>{showInputs ? 'Hide inputs' : 'Show inputs'}</button><small>{busy ? 'Comparing…' : stale ? 'Comparison needs a run' : result ? `${result.mode.toUpperCase()} · ${result.milliseconds.toFixed(1)} ms` : 'Paste inputs to compare'} · 2 MiB per input</small></div>
    {optionsOpen && <section className="comparer-options" aria-label="Comparison settings"><label>Whitespace<select disabled={result?.mode === 'json'} value={pair.options.whitespace} onChange={event => option({ whitespace: event.target.value as CompareOptions['whitespace'] })}><option value="exact">Compare exactly</option><option value="trim">Ignore leading / trailing whitespace</option><option value="all">Ignore all whitespace</option></select></label><label className="comparer-check"><input type="checkbox" disabled={result?.mode === 'json'} checked={pair.options.ignoreCase} onChange={event => option({ ignoreCase: event.target.checked })} />Ignore case</label><label className="comparer-check"><input type="checkbox" checked={pair.options.normalizeEol} onChange={event => option({ normalizeEol: event.target.checked })} />Normalize line endings</label><label className="comparer-check"><input type="checkbox" checked={pair.options.sortJson} onChange={event => option({ sortJson: event.target.checked })} />Ignore JSON object key order</label><label className="comparer-check"><input type="checkbox" checked={pair.options.httpJson} onChange={event => option({ httpJson: event.target.checked })} />Compare HTTP JSON bodies structurally</label><label>Inline highlights<select value={pair.options.highlight} onChange={event => option({ highlight: event.target.value as CompareOptions['highlight'] })}><option value="words">Words</option><option value="characters">Characters / code points</option></select></label><label>Ignored JSON paths<textarea aria-label="Ignored JSON paths" rows={2} placeholder="/meta/timestamp&#10;/items/*/nonce" value={pair.options.ignoredPaths} onChange={event => option({ ignoredPaths: event.target.value })} /><small>JSON Pointer paths; * matches one path segment.</small></label><label>Ignored HTTP headers<textarea aria-label="Ignored HTTP headers" rows={2} placeholder="date, x-request-id" value={pair.options.ignoredHeaders} onChange={event => option({ ignoredHeaders: event.target.value })} /></label></section>}
    {notice && <p className="comparer-notice" role="status">{notice}</p>}
    <div className={`comparer-body ${showInputs ? '' : 'inputs-hidden'}`}>
      {showInputs && <section className="comparer-inputs">{(['left', 'right'] as const).map(target => <section className="comparer-input" key={target}><header><strong>{target === 'left' ? 'Original' : 'Modified'}</strong><input aria-label={target === 'left' ? 'Original filename' : 'Modified filename'} value={pair[target].name} maxLength={512} onChange={event => side(target, { name: event.target.value })} /><select aria-label={target === 'left' ? 'Original format' : 'Modified format'} value={pair[target].format} onChange={event => side(target, { format: event.target.value as InputFormat })}><option value="text">UTF-8 text</option><option value="hex">Hex bytes</option><option value="base64">Base64 bytes</option></select><OptionsMenu floating label={`${target === 'left' ? 'Original' : 'Modified'} input options`}><button onClick={() => (target === 'left' ? leftFile : rightFile).current?.click()}>Load file</button><button onClick={() => void copy(pair[target].value)}>Copy input</button><button onClick={() => rawDownload(target)}>Download original bytes</button><button onClick={() => navigate('/decoder', { state: { input: pair[target].value, source: 'Comparer' } })}>Send to Decoder</button><button onClick={() => side(target, { value: '' })}>Clear input</button></OptionsMenu></header><textarea aria-label={target === 'left' ? 'Original input' : 'Modified input'} value={pair[target].value} maxLength={6 * 1048576} onChange={event => side(target, { value: event.target.value })} spellCheck={false} wrap={pair.wrap ? 'soft' : 'off'} placeholder={target === 'left' ? 'Paste the original message or load a file…' : 'Paste the modified message or load a file…'} /><footer>{pair[target].value.length.toLocaleString()} characters · {result ? size(target === 'left' ? result.stats.leftBytes : result.stats.rightBytes) : 'UTF-8 / hex / Base64'}</footer></section>)}</section>}
      <section className="comparer-results" aria-label="Comparison results"><header className="comparer-result-header"><strong className={result && !stale && !error && result.stats.equivalent ? 'match' : ''}>{error ? 'Comparison unavailable' : stale ? 'Updating comparison…' : result?.stats.rawEqual ? 'Inputs are identical' : result?.stats.equivalent ? 'Equivalent under selected rules' : 'Differences found'}</strong><span>{result && (pair.view === 'fields' && result.mode === 'json' ? `${result.fields.length} changed JSON paths` : `${result.stats.added} added · ${result.stats.removed} removed · ${result.stats.modified} modified${result.mode === 'bytes' ? ' bytes' : ' lines'} · ${result.stats.groups} change groups`)}</span><button disabled={!result?.stats.groups || stale || Boolean(error)} title="Previous change (Alt+↑)" onClick={() => jump(-1)}>↑ Previous</button><button disabled={!result?.stats.groups || stale || Boolean(error)} title="Next change (Alt+↓)" onClick={() => jump(1)}>Next ↓</button><small>{selectedGroup ? `${selectedGroup} / ${pair.view === 'fields' && result?.mode === 'json' ? result.fields.length : result?.stats.groups}` : 'Alt+↑ / Alt+↓'}</small><OptionsMenu floating label="Comparison export options"><button disabled={!result || stale || Boolean(error) || !result.patch} onClick={() => download(result!.patch, 'comparison-raw.patch', 'text/x-diff')}>Download raw unified patch</button><button disabled={!result || stale || Boolean(error) || !result.patch} onClick={() => void copy(result!.patch)}>Copy raw unified patch</button><button disabled={!result || stale || Boolean(error)} onClick={() => download(JSON.stringify({ compared_at: new Date().toISOString(), mode: result!.mode, options: pair.options, stats: result!.stats, fields: result!.fields, notices: result!.notices }, null, 2), 'comparison-report.json', 'application/json')}>Download report</button></OptionsMenu></header>
        <div className="comparer-viewbar"><div role="group" aria-label="Comparison views">{(['split', 'unified', 'fields'] as const).map(view => <button key={view} aria-pressed={displayView === view} disabled={result?.mode === 'bytes' || view === 'fields' && result?.mode !== 'json'} onClick={() => { update({ view }, false); setPage(0) }}>{view === 'split' ? 'Side by side' : view === 'unified' ? 'Unified' : 'JSON paths'}</button>)}</div><label className="comparer-check"><input type="checkbox" checked={pair.changesOnly} onChange={event => { update({ changesOnly: event.target.checked }, false); setPage(0) }} />Changes only</label><label>Context<input aria-label="Context lines" type="number" min={0} max={20} value={pair.options.context} onChange={event => option({ context: Math.max(0, Math.min(20, Number(event.target.value) || 0)) })} /></label><label className="comparer-check"><input type="checkbox" checked={pair.wrap} onChange={event => update({ wrap: event.target.checked }, false)} />Wrap</label><label className="comparer-check"><input type="checkbox" checked={whitespace} onChange={event => setWhitespace(event.target.checked)} />Show whitespace</label><input aria-label="Filter differences" placeholder="Filter displayed differences…" value={query} onChange={event => { setQuery(event.target.value); setPage(0) }} disabled={result?.mode === 'bytes'} /></div>
        {error && <p className="error" role="alert">{error}</p>}
        {result && !error && <div ref={outputRef} className={`comparer-output ${pair.wrap ? 'wrapped' : ''}`} tabIndex={0} aria-label="Difference viewer">
          {result.mode === 'bytes' ? <ByteRows result={result} page={actualPage} selected={selectedGroup} changesOnly={pair.changesOnly} /> : pair.view === 'fields' && result.mode === 'json' ? <table className="comparer-fields"><thead><tr><th>JSON Pointer</th><th>Change</th><th>Original</th><th>Modified</th></tr></thead><tbody>{result.fields.filter(field => `${field.path} ${field.left || ''} ${field.right || ''}`.toLowerCase().includes(query.toLowerCase())).slice(actualPage * PAGE_SIZE, (actualPage + 1) * PAGE_SIZE).map((field, index) => <tr data-group={actualPage * PAGE_SIZE + index + 1} className={`diff-${field.kind}${selectedGroup === actualPage * PAGE_SIZE + index + 1 ? ' selected' : ''}`} key={field.path}><th>{field.path || '(root)'}</th><td>{field.kind}</td><td><code>{field.left ?? '—'}</code></td><td><code>{field.right ?? '—'}</code></td></tr>)}</tbody></table> : <table className={`comparer-diff ${displayView}`}><thead><tr>{displayView === 'split' ? <><th>Line</th><th>Original</th><th>Line</th><th>Modified</th></> : <><th>Old</th><th>New</th><th>Difference</th></>}</tr></thead><tbody>{shown.slice(actualPage * PAGE_SIZE, (actualPage + 1) * PAGE_SIZE).map(item => 'fold' in item ? <tr key={item.fold} className="comparer-fold"><td colSpan={displayView === 'split' ? 4 : 3}><button onClick={() => setExpanded(value => new Set([...value, item.fold]))}>Show {item.end - item.start} unchanged lines</button></td></tr> : <DiffLine key={item.index} row={item.row} unified={displayView === 'unified'} selected={item.row.group === selectedGroup} whitespace={whitespace} />)}</tbody></table>}
          {result.stats.equivalent && <p className="comparer-empty">No differences under the selected comparison rules.{!result.stats.rawEqual ? ' Raw byte contents still differ.' : ''}</p>}
        </div>}
        <footer className="comparer-result-footer"><span>{result?.notices.join(' ')}{result?.patch && ' Raw patch exports compare original content independently of display rules.'}</span><div><button disabled={!actualPage} onClick={() => setPage(value => Math.max(0, value - 1))}>Previous page</button><small>Page {actualPage + 1} / {pages}</small><button disabled={actualPage >= pages - 1} onClick={() => setPage(value => value + 1)}>Next page</button></div></footer>
      </section>
    </div>
    <input hidden type="file" ref={leftFile} aria-label="Load original file" onChange={event => { void file(event.target.files?.[0], 'left'); event.target.value = '' }} /><input hidden type="file" ref={rightFile} aria-label="Load modified file" onChange={event => { void file(event.target.files?.[0], 'right'); event.target.value = '' }} /><input hidden type="file" ref={importFileRef} accept=".json,application/json" aria-label="Import Comparer workspace" onChange={event => { void file(event.target.files?.[0], 'workspace'); event.target.value = '' }} />
  </main>
}
function DiffLine({ row, unified, selected, whitespace }: { row: DiffRow; unified: boolean; selected: boolean; whitespace: boolean }) {
  const props = { className: `comparer-line diff-${row.kind}${selected ? ' selected' : ''}`, 'data-group': row.group }
  if (unified) return <>{row.left !== undefined && <tr {...props}><td>{row.leftLine}</td><td>{row.kind === 'same' ? row.rightLine : ''}</td><td className={row.kind === 'same' ? '' : 'comparer-old'}><span className="comparer-prefix">{row.kind === 'same' ? ' ' : '−'}</span><Parts parts={row.leftParts} fallback={row.left} whitespace={whitespace} /></td></tr>}{row.kind !== 'same' && row.right !== undefined && <tr {...props}><td></td><td>{row.rightLine}</td><td className="comparer-new"><span className="comparer-prefix">+</span><Parts parts={row.rightParts} fallback={row.right} whitespace={whitespace} /></td></tr>}</>
  return <tr {...props}><td>{row.leftLine}</td><td className={row.kind === 'changed' || row.kind === 'removed' ? 'comparer-old' : ''}><Parts parts={row.leftParts} fallback={row.left} whitespace={whitespace} /></td><td>{row.rightLine}</td><td className={row.kind === 'changed' || row.kind === 'added' ? 'comparer-new' : ''}><Parts parts={row.rightParts} fallback={row.right} whitespace={whitespace} /></td></tr>
}
function ByteRows({ result, page, selected, changesOnly }: { result: CompareResult; page: number; selected: number; changesOnly: boolean }) {
  const left = result.bytesLeft!, right = result.bytesRight!, start = page * PAGE_SIZE, count = Math.min(PAGE_SIZE, (changesOnly ? result.byteRowOffsets!.length : Math.ceil(Math.max(left.length, right.length) / 16)) - start), range = result.byteRanges[selected - 1]
  return <table className="comparer-bytes"><thead><tr><th>Offset (hex)</th><th>Original bytes / ASCII</th><th>Modified bytes / ASCII</th></tr></thead><tbody>{Array.from({ length: Math.max(0, count) }, (_, index) => {
    const offset = changesOnly ? result.byteRowOffsets![start + index] : (start + index) * 16, active = range && offset <= range.offset + range.length - 1 && offset + 15 >= range.offset
    return <tr key={offset} data-group={active ? selected : undefined} className={active ? 'selected' : ''}><th>{offset.toString(16).padStart(8, '0')}</th>{[left, right].map((bytes, side) => <td key={side}><code className="comparer-hex">{Array.from({ length: 16 }, (_, column) => { const position = offset + column, changed = left[position] !== right[position]; return <span key={column} className={changed ? side ? 'byte-added' : 'byte-removed' : ''} title={`Offset 0x${position.toString(16)}`}>{position >= bytes.length ? '··' : bytes[position].toString(16).padStart(2, '0')}</span> })}</code><code className="comparer-ascii">{Array.from(bytes.subarray(offset, offset + 16), value => value >= 32 && value < 127 ? String.fromCharCode(value) : '.').join('')}</code></td>)}</tr>
  })}</tbody></table>
}
