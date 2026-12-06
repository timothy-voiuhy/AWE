import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useLocation, useNavigate, useParams } from 'react-router-dom'
import { readProjectNavigation } from '../../hooks/projectNavigation'
import { bytesBase64, bytesHex, bytesText, makeId, makeStep, MAX_BYTES, MAX_STEPS, operationLabel, operations, validateRecipe, type InputFormat, type Operation, type RunResult, type Step, type Suggestion } from './decoder/engine'
import { loadWorkspace, markWorkspacePersisted, newBuffer, presets, saveWorkspace, storageKey, validateWorkspace, workspaceIsPersisted, type BufferState, type Workspace } from './decoder/workspace'
import type { SearchMode, SearchProgress, SearchReport } from './decoder/autoDecode'
import './decoder/decoder.css'

const size = (bytes: number) => bytes < 1024 ? `${bytes} B` : bytes < 1048576 ? `${(bytes / 1024).toFixed(1)} KiB` : `${(bytes / 1048576).toFixed(2)} MiB`
const cloneSteps = (steps: Step[]) => steps.map(step => ({ ...step, id: makeId() }))
const emptyResult: RunResult = { bytes: new Uint8Array(), trace: [], error: '', milliseconds: 0 }
function download(data: BlobPart, filename: string, type = 'application/octet-stream') { const url = URL.createObjectURL(new Blob([data], { type })); const link = document.createElement('a'); link.href = url; link.download = filename; link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000) }
export function DecoderPage() { const { projectId = '' } = useParams(); return <DecoderWorkbench key={projectId || 'global'} projectId={projectId} /> }

function DecoderWorkbench({ projectId }: { projectId: string }) {
  const key = storageKey(projectId), location = useLocation(), navigate = useNavigate()
  const [workspace, setWorkspace] = useState(() => loadWorkspace(key)), current = useRef(workspace)
  const [persisted, setPersisted] = useState(() => workspaceIsPersisted(key)), [saving, setSaving] = useState(false), [notice, setNotice] = useState('')
  const saveSequence = useRef(0)
  const [hydrating, setHydrating] = useState(() => Boolean(window.aweDesktop?.loadDecoderWorkspace))
  const buffer = workspace.buffers.find(item => item.id === workspace.activeId) || workspace.buffers[0]
  const [result, setResult] = useState<RunResult>(emptyResult), [busy, setBusy] = useState(false), [stale, setStale] = useState(true)
  const [suggestions, setSuggestions] = useState<Suggestion[]>([]), [stage, setStage] = useState(''), [recipeName, setRecipeName] = useState('')
  const [searchMode, setSearchMode] = useState<SearchMode>('fast'), searchModeRef = useRef<SearchMode>('fast')
  const [searchReport, setSearchReport] = useState<SearchReport | null>(null), [searchProgress, setSearchProgress] = useState<SearchProgress | null>(null)
  const [inspectionView, setInspectionView] = useState<'trace' | 'candidates'>('trace')
  useEffect(() => { setSearchReport(null); setSearchProgress(null); setInspectionView('trace') }, [buffer.id, buffer.input, buffer.format])
  const [filter, setFilter] = useState(''), [addOperation, setAddOperation] = useState<Operation>('url-decode')
  const inputRef = useRef<HTMLTextAreaElement>(null), fileRef = useRef<HTMLInputElement>(null), recipeFileRef = useRef<HTMLInputElement>(null), workspaceFileRef = useRef<HTMLInputElement>(null)
  const completedSmartRun = useRef<{ id: string; input: string; format: InputFormat; steps: Step[] }>()
  const smartNextRun = useRef(false), debounceTimer = useRef<ReturnType<typeof setTimeout>>()
  const worker = useRef<Worker>(), requestId = useRef(0), deadline = useRef<ReturnType<typeof setTimeout>>()
  const previous = useRef<BufferState[]>([]), future = useRef<BufferState[]>([]), lastEdit = useRef(0), [, setHistoryVersion] = useState(0)
  const closed = useRef<BufferState>()
  const stopWorker = useCallback(() => { worker.current?.terminate(); clearTimeout(deadline.current); requestId.current++ }, [])
  const commit = useCallback((next: Workspace) => {
    current.current = next; setWorkspace(next)
    const browserSaved = saveWorkspace(key, next), sequence = ++saveSequence.current
    const nativeSave = window.aweDesktop?.saveDecoderWorkspace
    setPersisted(browserSaved)
    if (!nativeSave) return
    setSaving(true)
    void nativeSave(key, next).then(reply => {
      if (!reply.saved) throw Error('Desktop save failed')
      if (sequence === saveSequence.current) { markWorkspacePersisted(key, true); setPersisted(true); setSaving(false) }
    }).catch(() => {
      if (sequence === saveSequence.current) { markWorkspacePersisted(key, browserSaved); setPersisted(browserSaved); setSaving(false); setNotice(browserSaved ? 'Desktop file save failed. A browser copy is retained; export a workspace backup before restarting.' : 'Desktop and browser storage are unavailable. Export this workspace to keep it.') }
    })
  }, [key])
  useEffect(() => {
    const nativeLoad = window.aweDesktop?.loadDecoderWorkspace
    if (!nativeLoad) return
    const initial = current.current, sequence = saveSequence.current
    let disposed = false
    setSaving(true)
    void nativeLoad(key).then(value => {
      if (disposed || current.current !== initial || value == null) return
      const restored = validateWorkspace(value)
      current.current = restored; setWorkspace(restored); saveWorkspace(key, restored); markWorkspacePersisted(key, true); setPersisted(true)
    }).catch(() => { if (!disposed && sequence === saveSequence.current) setNotice('Desktop workspace could not be read. The browser copy is available; import a workspace backup if needed.') })
      .finally(() => { if (!disposed && sequence === saveSequence.current) { setSaving(false); setHydrating(false) } })
    return () => { disposed = true }
  }, [key])
  function updateBuffer(patch: Partial<BufferState>, history = true) {
    const value = current.current, active = value.buffers.find(item => item.id === value.activeId)!
    if (history) {
      if (!('input' in patch) || Date.now() - lastEdit.current > 700) previous.current = [...previous.current.slice(-19), active]
      lastEdit.current = 'input' in patch ? Date.now() : 0; future.current = []; setHistoryVersion(version => version + 1)
    }
    if ('input' in patch || 'format' in patch || 'steps' in patch) setStale(true)
    commit({ ...value, buffers: value.buffers.map(item => item.id === active.id ? { ...item, ...patch } : item) })
  }
  function changeStep(id: string, patch: Partial<Step>) { updateBuffer({ steps: buffer.steps.map(step => step.id === id ? { ...step, ...patch } : step) }); setStage('') }
  function append(operation: Operation) { if (buffer.steps.length >= MAX_STEPS) { setNotice('Recipes support up to 32 steps.'); return } updateBuffer({ steps: [...buffer.steps, makeStep(operation)] }); setStage('') }
  function switchBuffer(id: string) { commit({ ...current.current, activeId: id }); previous.current = []; future.current = []; setResult(emptyResult); setSuggestions([]); setStage(''); setNotice('') }
  function addBuffer(duplicate = false) {
    if (workspace.buffers.length >= 8) { setNotice('A workspace supports up to eight buffers.'); return }
    let ordinal = 1; while (workspace.buffers.some(item => item.name === `Buffer ${ordinal}`)) ordinal++
    const next = duplicate ? { ...buffer, id: makeId(), name: `${buffer.name} copy`.slice(0, 120), steps: cloneSteps(buffer.steps) } : newBuffer(`Buffer ${ordinal}`)
    commit({ ...workspace, activeId: next.id, buffers: [...workspace.buffers, next] }); previous.current = []; future.current = []; setStage(''); setResult(emptyResult)
  }
  function closeBuffer() {
    closed.current = buffer
    const remaining = workspace.buffers.filter(item => item.id !== buffer.id)
    if (!remaining.length) remaining.push(newBuffer())
    commit({ ...workspace, buffers: remaining, activeId: remaining[0].id }); previous.current = []; future.current = []; setStage(''); setResult(emptyResult); setNotice('Buffer closed. Use Restore closed buffer to bring it back.')
  }
  function undo(redo = false) {
    const source = redo ? future : previous, destination = redo ? previous : future, snapshot = source.current.pop()
    if (!snapshot) return
    destination.current.push(buffer); updateBuffer(snapshot, false); setHistoryVersion(version => version + 1); setStage('')
  }
  const run = useCallback((smart = false, until = '') => {
    clearTimeout(debounceTimer.current); worker.current?.terminate(); clearTimeout(deadline.current)
    const active = current.current.buffers.find(item => item.id === current.current.activeId)!, id = ++requestId.current
    setBusy(true); setStale(true); setSearchProgress(smart ? { visited: 0, attempts: 0, elapsedMs: 0 } : null)
    try {
      const instance = new Worker(new URL('./decoder/decoder.worker.ts', import.meta.url), { type: 'module' }); worker.current = instance
      const fail = (message: string) => { if (id !== requestId.current) return; instance.terminate(); clearTimeout(deadline.current); setBusy(false); setStale(false); setSearchProgress(null); setResult({ ...emptyResult, error: message }) }
      instance.onerror = () => fail('The transformation worker could not run. Retry the recipe or reduce the input size.')
      instance.onmessage = (event: MessageEvent<{ id: number; result?: RunResult; progress?: SearchProgress; report?: SearchReport; suggestions: Suggestion[]; steps?: Step[] }>) => {
        if (event.data.id !== requestId.current) return
        if (event.data.progress) { setSearchProgress(event.data.progress); return }
        if (!event.data.result) return
        const latest = current.current.buffers.find(item => item.id === current.current.activeId)!
        if (latest.id !== active.id || latest.input !== active.input || latest.format !== active.format || latest.steps !== active.steps) return
        clearTimeout(deadline.current); instance.terminate(); setResult(event.data.result); setSuggestions(event.data.suggestions); setBusy(false); setStale(false); setSearchProgress(null)
        if (event.data.report) { setSearchReport(event.data.report); setInspectionView('candidates') }
        if (event.data.steps) {
          completedSmartRun.current = { id: active.id, input: active.input, format: active.format, steps: event.data.steps }
          const state = current.current, activeBuffer = state.buffers.find(item => item.id === state.activeId)!
          previous.current = [...previous.current.slice(-19), activeBuffer]; future.current = []; setHistoryVersion(version => version + 1)
          commit({ ...state, buffers: state.buffers.map(item => item.id === active.id ? { ...item, steps: event.data.steps! } : item) })
          setNotice(event.data.steps.length ? `Smart decode found ${event.data.steps.length} layers. Review the recipe and ranked alternatives.` : event.data.report?.candidates.length ? 'Several interpretations were explored. No clear improvement was found; input is unchanged. Review the ranked alternatives.' : 'No plausible decoding chain was found. Input is unchanged.')
        }
      }
      deadline.current = setTimeout(() => fail('Recipe stopped after 15 seconds. Reduce its size or number of operations.'), 15000)
      instance.postMessage({ id, input: active.input, format: active.format, steps: active.steps, smart, mode: searchModeRef.current, until })
    } catch { setBusy(false); setStale(false); setResult({ ...emptyResult, error: 'Background processing is unavailable. Reload the app and try again.' }) }
  }, [commit])
  useEffect(() => {
    if (hydrating) return
    const completed = completedSmartRun.current
    completedSmartRun.current = undefined
    if (completed && completed.id === buffer.id && completed.input === buffer.input && completed.format === buffer.format && completed.steps === buffer.steps && !stage) { completedSmartRun.current = undefined; setStale(false); return }
    setStale(true)
    // Stop obsolete work immediately, then debounce the next recipe evaluation.
    stopWorker()
    const timer = setTimeout(() => { const smart = smartNextRun.current; smartNextRun.current = false; run(smart, stage) }, 250)
    debounceTimer.current = timer
    return () => { clearTimeout(timer); stopWorker() }
  }, [buffer.id, buffer.input, buffer.format, buffer.steps, stage, run, stopWorker, hydrating])
  const incoming = (location.state as { input?: unknown; source?: unknown } | null)?.input
  useEffect(() => {
    if (hydrating || typeof incoming !== 'string') return
    const state = current.current, active = state.buffers.find(item => item.id === state.activeId)!
    // Incoming selections receive a clean default recipe; old custom recipes
    // should not silently transform a newly selected token in unexpected ways.
    const received = { ...active, input: incoming, format: 'text' as const, steps: [makeStep()], outputFormat: 'text' as const }
    previous.current = [...previous.current.slice(-19), active]; future.current = []
    commit({ ...state, buffers: state.buffers.map(item => item.id === active.id ? received : item) }); setStage(''); inputRef.current?.focus()
    navigate(location.pathname + location.search + location.hash, { replace: true, state: readProjectNavigation(location.state) })
  }, [incoming, location.state, location.key, location.pathname, location.search, location.hash, navigate, commit, hydrating])
  const output = useMemo(() => {
    if (buffer.outputFormat === 'hex') return { value: bytesHex(result.bytes), binary: false }
    if (buffer.outputFormat === 'base64') return { value: bytesBase64(result.bytes), binary: false }
    try { return { value: bytesText(result.bytes), binary: false } }
    catch { return { value: bytesHex(result.bytes), binary: true } }
  }, [buffer.outputFormat, result.bytes])
  function useOutput() { if (stale || result.error) return; updateBuffer({ input: output.value, format: output.binary ? 'hex' : buffer.outputFormat, steps: [] }); setStage('') }
  async function importFile(file: File | undefined, kind: 'input' | 'recipe' | 'workspace') {
    if (!file) return
    try {
      if (file.size > (kind === 'workspace' ? 24 * 1048576 : MAX_BYTES)) throw Error('File exceeds the workspace size limit.')
      if (kind === 'input') {
        const bytes = new Uint8Array(await file.arrayBuffer()); let input: string, format: InputFormat = 'text'
        try { input = bytesText(bytes) } catch { input = bytesHex(bytes); format = 'hex' }
        updateBuffer({ input, format, fileName: file.name + '.out' }); setStage(''); setNotice(`Loaded ${file.name} · ${size(bytes.length)}.`)
      } else if (kind === 'recipe') {
        const parsed = JSON.parse(await file.text()) as { version?: unknown; steps?: unknown }
        if (parsed.version !== 1) throw Error('Unsupported recipe file version.')
        updateBuffer({ steps: cloneSteps(validateRecipe(parsed.steps)) }); setStage(''); setNotice('Recipe imported. Input was retained.')
      } else { const restored = validateWorkspace(JSON.parse(await file.text())); commit(restored); previous.current = []; future.current = []; closed.current = undefined; setStage(''); setResult(emptyResult); setNotice('Workspace imported.') }
    } catch (error) { setNotice(error instanceof Error ? error.message : 'Could not import this file.') }
  }
  async function copyOutput() { try { await navigator.clipboard.writeText(output.value); setNotice(`Copied output as ${output.binary ? 'hex' : buffer.outputFormat === 'text' ? 'UTF-8 text' : buffer.outputFormat}.`) } catch { setNotice('Clipboard unavailable. Use Download output instead.') } }
  const filteredOperations = operations.filter(([, name, group]) => `${name} ${group}`.toLowerCase().includes(filter.toLowerCase()))
  if (hydrating) return <main className="page feature-page decoder-page"><header className="decoder-header"><div><p className="eyebrow">Local data workbench</p><h1>Encoder / Decoder</h1></div></header><p className="muted" role="status">Restoring saved buffers…</p></main>
  return <main className="page feature-page decoder-page">
    <header className="decoder-header"><div><p className="eyebrow">Local data workbench</p><h1>Encoder / Decoder</h1><p className="muted">Compose, repeat and inspect transformations. {projectId ? 'Saved separately for this project.' : 'Saved in your global workspace.'}</p></div><span className={`decoder-save-state ${persisted || saving ? '' : 'error'}`} role="status">{saving ? 'Saving locally…' : persisted ? 'Saved locally' : 'Session only · storage full or unavailable'}</span></header>
    {!persisted && !saving && <p className="error" role="alert">Your work is retained during navigation in this app session. Export the workspace to keep it across restarts.</p>}
    <div className="decoder-bufferbar"><div role="tablist" aria-label="Decoder buffers">{workspace.buffers.map(item => <button key={item.id} role="tab" aria-selected={buffer.id === item.id} onClick={() => switchBuffer(item.id)}>{item.name}</button>)}</div><button title="New buffer" aria-label="New buffer" disabled={workspace.buffers.length >= 8} onClick={() => addBuffer()}>＋</button><button title="Duplicate buffer" onClick={() => addBuffer(true)} disabled={workspace.buffers.length >= 8}>Duplicate</button><button title="Close active buffer" aria-label="Close active buffer" onClick={closeBuffer}>×</button><details className="decoder-workspace-options"><summary>Workspace options</summary><div><label>Buffer name<input value={buffer.name} maxLength={120} onChange={event => updateBuffer({ name: event.target.value }, false)} /></label><button disabled={!closed.current || workspace.buffers.length >= 8} onClick={() => { if (!closed.current) return; const restored = { ...closed.current, name: workspace.buffers.some(item => item.name === closed.current!.name) ? `${closed.current.name} restored`.slice(0, 120) : closed.current.name }; closed.current = undefined; commit({ ...workspace, activeId: restored.id, buffers: [...workspace.buffers, restored] }); setNotice('Closed buffer restored.') }}>Restore closed buffer</button><button onClick={() => download(JSON.stringify(workspace, null, 2), 'awe-decoder-workspace.json', 'application/json')}>Export workspace with inputs</button><button onClick={() => workspaceFileRef.current?.click()}>Import workspace</button></div></details></div>
    <section className="decoder-actionbar"><label>Preset / saved recipe<select aria-label="Preset or saved recipe" value="" onChange={event => { const selected = [...presets, ...workspace.recipes].find(item => item.id === event.target.value); if (selected) { updateBuffer({ steps: cloneSteps(selected.steps) }); setStage('') } }}><option value="">Choose a recipe…</option><optgroup label="Presets">{presets.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}</optgroup>{workspace.recipes.length > 0 && <optgroup label="Saved recipes">{workspace.recipes.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}</optgroup>}</select></label><label>Search depth<select aria-label="Auto decode search" value={searchMode} onChange={event => { const mode = event.target.value as SearchMode; searchModeRef.current = mode; setSearchMode(mode) }}><option value="fast">Fast · 250 ms budget</option><option value="deep">Deep · 1.5 s budget</option></select></label><button onClick={() => { if (stage) { smartNextRun.current = true; setStage('') } else run(true) }}>Smart decode</button><button onClick={() => run(false, stage)} disabled={busy}>Run recipe</button>{busy && <button onClick={() => { worker.current?.terminate(); clearTimeout(deadline.current); requestId.current++; setBusy(false); setStale(true); setSearchProgress(null); setNotice('Run cancelled. Edit the recipe or click Run recipe to continue.') }}>Cancel run</button>}<button disabled={!previous.current.length} onClick={() => undo()}>Undo</button><button disabled={!future.current.length} onClick={() => undo(true)}>Redo</button><label className="decoder-check"><input type="checkbox" checked={buffer.wrap} onChange={event => updateBuffer({ wrap: event.target.checked }, false)} />Wrap</label><small className="muted">{busy ? searchProgress ? `Searching · ${searchProgress.visited} states · ${searchProgress.attempts} attempts` : 'Processing…' : stale ? 'Output needs a run' : `${result.milliseconds.toFixed(1)} ms`} · 8 MiB per stage</small></section>
    {notice && <p className="decoder-notice" role="status">{notice}</p>}
    <div className="decoder-workbench">
      <aside className="decoder-recipe" aria-label="Transformation recipe"><header><h2>Recipe <small>{buffer.steps.length}/{MAX_STEPS}</small></h2><button onClick={() => { updateBuffer({ steps: [] }); setStage('') }} disabled={!buffer.steps.length}>Clear recipe</button></header>
        <div className="decoder-recipe-list">{buffer.steps.map((step, index) => <article key={step.id} className={`decoder-step ${!step.enabled ? 'disabled' : ''} ${!stale && result.failedStep === step.id ? 'failed' : ''}`} aria-label={`Recipe step ${index + 1}`}><header><label className="decoder-check"><input type="checkbox" aria-label={`Enable step ${index + 1}`} checked={step.enabled} onChange={event => changeStep(step.id, { enabled: event.target.checked })} />{index + 1}</label><button aria-label={`Move step ${index + 1} up`} disabled={!index} onClick={() => { const next = [...buffer.steps]; [next[index - 1], next[index]] = [next[index], next[index - 1]]; updateBuffer({ steps: next }); setStage('') }}>↑</button><button aria-label={`Move step ${index + 1} down`} disabled={index === buffer.steps.length - 1} onClick={() => { const next = [...buffer.steps]; [next[index + 1], next[index]] = [next[index], next[index + 1]]; updateBuffer({ steps: next }); setStage('') }}>↓</button><button aria-label={`Duplicate step ${index + 1}`} disabled={buffer.steps.length >= MAX_STEPS} onClick={() => { const next = [...buffer.steps]; next.splice(index + 1, 0, { ...step, id: makeId() }); updateBuffer({ steps: next }); setStage('') }}>⧉</button><button aria-label={`Remove step ${index + 1}`} onClick={() => { updateBuffer({ steps: buffer.steps.filter(item => item.id !== step.id) }); setStage('') }}>×</button></header>
          <label>Operation<select aria-label={index ? `Operation ${index + 1}` : 'Operation'} value={step.operation} onChange={event => changeStep(step.id, { operation: event.target.value as Operation })}>{['Decode', 'Encode', 'Compression', 'Hash', 'Text', 'Bytes'].map(group => <optgroup key={group} label={group}>{operations.filter(item => item[2] === group).map(([id, label]) => <option value={id} key={id}>{label}</option>)}</optgroup>)}</select></label><label className="decoder-repeat">Repeat<input aria-label={`Repeat step ${index + 1}`} type="number" min={1} max={10} value={step.repeat} onChange={event => changeStep(step.id, { repeat: Math.max(1, Math.min(10, Number(event.target.value) || 1)) })} /><small>times</small></label>
          {(step.operation === 'xor' || step.operation === 'replace') && <label>{step.operation === 'xor' ? 'Key (hex)' : 'Find literal text'}<input aria-label={`Step ${index + 1} ${step.operation === 'xor' ? 'hex key' : 'find text'}`} value={step.argument} onChange={event => changeStep(step.id, { argument: event.target.value })} /></label>}{step.operation === 'replace' && <label>Replacement<input aria-label={`Step ${index + 1} replacement`} value={step.replacement} onChange={event => changeStep(step.id, { replacement: event.target.value })} /></label>}
          {result.trace.find(item => item.id === step.id) && <small className="muted">{size(result.trace.find(item => item.id === step.id)!.before)} → {size(result.trace.find(item => item.id === step.id)!.after)}</small>}
        </article>)}{!buffer.steps.length && <p className="empty">No operations. Output equals the original bytes.</p>}</div>
        <div className="decoder-add-step"><label>Search transformations<input placeholder="Base64, URL, hash, gzip…" value={filter} onChange={event => setFilter(event.target.value)} /></label><select aria-label="Transformation to add" value={filteredOperations.some(([id]) => id === addOperation) ? addOperation : ''} onChange={event => setAddOperation(event.target.value as Operation)}><option value="" disabled>Choose operation</option>{filteredOperations.map(([id, name]) => <option value={id} key={id}>{name}</option>)}</select><button disabled={buffer.steps.length >= MAX_STEPS || !filteredOperations.some(([id]) => id === addOperation)} onClick={() => append(addOperation)}>Add step</button></div>
        <details className="decoder-recipe-tools"><summary>Save / import / export recipe</summary><label>Recipe name<input maxLength={120} value={recipeName} onChange={event => setRecipeName(event.target.value)} /></label><button disabled={!recipeName.trim() || workspace.recipes.length >= 50} onClick={() => { commit({ ...workspace, recipes: [...workspace.recipes, { id: makeId(), name: recipeName.trim(), steps: cloneSteps(buffer.steps) }] }); setRecipeName(''); setNotice('Recipe saved locally. It contains operations only.') }}>Save recipe</button><button onClick={() => download(JSON.stringify({ version: 1, steps: buffer.steps }, null, 2), 'awe-decoder-recipe.json', 'application/json')}>Export recipe (no input)</button><button onClick={() => recipeFileRef.current?.click()}>Import recipe</button>{workspace.recipes.map(item => <div key={item.id}><span>{item.name}</span><button aria-label={`Delete saved recipe ${item.name}`} onClick={() => commit({ ...workspace, recipes: workspace.recipes.filter(recipe => recipe.id !== item.id) })}>×</button></div>)}</details>
      </aside>
      <section className="decoder-data"><div className="decoder-editors"><section className="decoder-editor"><header><h2>Input</h2><label>Interpret as<select aria-label="Input format" value={buffer.format} onChange={event => updateBuffer({ format: event.target.value as InputFormat })}><option value="text">UTF-8 text</option><option value="hex">Hex bytes</option><option value="base64">Base64 bytes</option></select></label><button onClick={() => fileRef.current?.click()}>Load file</button><button onClick={() => updateBuffer({ input: '' })} disabled={!buffer.input}>Clear input</button></header><textarea ref={inputRef} aria-label="Decoder input" maxLength={MAX_BYTES * 3} value={buffer.input} onChange={event => updateBuffer({ input: event.target.value })} placeholder="Paste text, encoded content, or load a file…" spellCheck={false} wrap={buffer.wrap ? 'soft' : 'off'} /><footer><span>{buffer.input.length.toLocaleString()} characters</span><span>Exact whitespace retained</span></footer></section>
        <section className="decoder-editor"><header><h2>Output</h2><label>View as<select aria-label="Output format" value={buffer.outputFormat} onChange={event => updateBuffer({ outputFormat: event.target.value as InputFormat }, false)}><option value="text">UTF-8 text</option><option value="hex">Hex bytes</option><option value="base64">Base64 bytes</option></select></label><button disabled={stale || Boolean(result.error)} onClick={() => void copyOutput()}>Copy output</button><button disabled={stale || Boolean(result.error)} onClick={() => download(result.bytes, buffer.fileName)}>Download output</button></header><textarea aria-label="Decoder output" value={output.value} readOnly placeholder={stale ? 'Processing the current recipe…' : 'Transformation output'} spellCheck={false} wrap={buffer.wrap ? 'soft' : 'off'} /><footer><span>{size(result.bytes.length)}{stale ? ' · previous result' : ''}{stage ? ' · intermediate result' : ''}</span><button disabled={stale || Boolean(result.error)} onClick={useOutput}>Use output as input</button></footer>{output.binary && <p className="decoder-binary-note">Output is binary, so hex is shown instead of replacing invalid UTF-8 bytes. Download preserves the original bytes.</p>}{!stale && result.error && <p className="error" role="alert">{result.failedStep ? `Step ${buffer.steps.findIndex(step => step.id === result.failedStep) + 1}: ` : ''}{result.error} Output shows the last completed transformation.</p>}</section></div>
        <section className="decoder-analysis"><header><h2>Inspection</h2><label>Inspect stage<select aria-label="Inspect stage" value={stage} onChange={event => { setStage(event.target.value); setInspectionView('trace') }}><option value="">Final output</option>{buffer.steps.filter(step => step.enabled).map((step, index) => <option key={step.id} value={step.id}>{index + 1}. {operationLabel(step.operation)}{step.repeat > 1 ? ` ×${step.repeat}` : ''}</option>)}</select></label></header>
          <div className="decoder-detections"><span>Detected in input:</span>{suggestions.length ? suggestions.map(item => <button key={item.operation} title={item.reason} onClick={() => { updateBuffer({ steps: [makeStep(item.operation)] }); setStage('') }}>{operationLabel(item.operation)}</button>) : <small>No confident encoding match.</small>}<small>Smart decode is heuristic; review every layer.</small></div>
          <nav className="decoder-inspection-tabs" aria-label="Decoder inspection"><button aria-pressed={inspectionView === 'trace'} onClick={() => setInspectionView('trace')}>Recipe trace</button><button aria-pressed={inspectionView === 'candidates'} disabled={!searchReport} onClick={() => setInspectionView('candidates')}>Auto decode candidates{searchReport ? ` (${searchReport.candidates.length})` : ''}</button>{searchReport && <small>{searchReport.visited} states · {searchReport.attempts} attempts · {searchReport.elapsedMs.toFixed(1)} ms · {searchReport.duplicates} duplicates skipped</small>}</nav>
          {inspectionView === 'candidates' && searchReport ? <section className="decoder-auto-results" aria-label="Auto decode results"><p className="muted">{searchReport.mode === 'fast' ? 'Fast search' : 'Deep search'} · {searchReport.limits.length ? `Search bounded by ${searchReport.limits.join(', ')}. ${searchReport.mode === 'fast' ? 'Try Deep for a wider search.' : 'Results are the best paths found within the budget.'}` : 'Plausible paths explored.'} Rankings are heuristic; inspect the recipe before using a result.</p><div className="decoder-candidates-scroll"><table><thead><tr><th>Rank</th><th>Transformation chain</th><th>Result</th><th>Preview</th></tr></thead><tbody>{searchReport.candidates.map((candidate, index) => <tr key={candidate.id}><td>#{index + 1}<small>Score {candidate.score}</small></td><td title={candidate.evidence.join(' → ')}><span>{candidate.steps.map(step => operationLabel(step.operation)).join(' → ')}</span><button aria-label={`Use candidate ${index + 1}`} onClick={() => { updateBuffer({ steps: cloneSteps(candidate.steps) }); setStage(''); setNotice(`Candidate ${index + 1} recipe applied. Input is retained.`) }}>Use recipe</button></td><td>{size(candidate.bytes)}{candidate.binary ? ' · binary' : ' · UTF-8'}</td><td title={candidate.preview}><code>{candidate.preview || '(empty)'}</code></td></tr>)}</tbody></table>{!searchReport.candidates.length && <p className="empty">No validated alternatives found. Input was retained.</p>}</div></section> : <div className="decoder-trace"><table><thead><tr><th>Stage</th><th>Bytes</th><th>Time</th><th>Preview</th></tr></thead><tbody>{result.trace.map(item => <tr key={item.id}><td><button onClick={() => setStage(item.id)}>{item.label}</button></td><td>{size(item.before)} → {size(item.after)}</td><td>{item.milliseconds.toFixed(1)} ms</td><td title={item.preview}><code>{item.binary ? '[hex] ' : ''}{item.preview || '(empty)'}</code></td></tr>)}</tbody></table>{!result.trace.length && <p className="muted">Completed steps appear here. Add a step or choose a preset to build a recipe.</p>}</div>}
        </section>
      </section>
    </div>
    <input hidden type="file" ref={fileRef} aria-label="Import input file" onChange={event => { void importFile(event.target.files?.[0], 'input'); event.target.value = '' }} /><input hidden type="file" accept=".json,application/json" ref={recipeFileRef} aria-label="Import recipe file" onChange={event => { void importFile(event.target.files?.[0], 'recipe'); event.target.value = '' }} /><input hidden type="file" accept=".json,application/json" ref={workspaceFileRef} aria-label="Import workspace file" onChange={event => { void importFile(event.target.files?.[0], 'workspace'); event.target.value = '' }} />
  </main>
}
