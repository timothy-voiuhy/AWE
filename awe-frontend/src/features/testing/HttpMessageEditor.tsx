import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { useLocation, useNavigate, useParams } from 'react-router-dom'
import { Compartment, EditorState, Transaction } from '@codemirror/state'
import { Decoration, EditorView, ViewPlugin, drawSelection, hoverTooltip, keymap, lineNumbers, type DecorationSet, type ViewUpdate } from '@codemirror/view'
import { bracketMatching, indentUnit } from '@codemirror/language'
import { defaultKeymap, history, historyKeymap, indentWithTab } from '@codemirror/commands'
import { highlightSelectionMatches, openSearchPanel, search, searchKeymap } from '@codemirror/search'
import { bodyFormats, contentTypeOf, detectBodyFormat, findJwts, formatMessage, replaceFormattedBody, splitMessage, type BodyFormat, type DetectedJwt } from './httpMessage'
import { messageHighlighting, messageLanguage } from './httpLanguage'
import { getSettings, interfaceScale, saveSettings, useAppSettings } from '../settings/preferences'
import { lineEndingMarkers, messageLineSeparator } from './httpLineEndings'
import { OptionsMenu } from '../../components/OptionsMenu'
import type { HttpMessageProps } from './HttpMessageView'
import { readProjectNavigation } from '../../hooks/projectNavigation'
import { CookieBreakdown } from './CookieBreakdown'
import { parseMessageCookies } from './httpCookies'

const editorTheme = EditorView.theme({
  '&': { height: '100%', color: '#cdd6f4', backgroundColor: '#0d121a' },
  '.cm-scroller': { overflow: 'auto', fontFamily: 'var(--font-mono, ui-monospace, monospace)', fontSize: '12px', lineHeight: '1.65' },
  '.cm-content': { padding: '10px 0', minHeight: '100%' },
  '.cm-line': { padding: '0 12px' },
  '.cm-gutters': { backgroundColor: '#101720', color: '#68768c', borderRight: '1px solid #253142' },
  '.cm-cursor': { borderLeftColor: '#cdd6f4' },
  '&.cm-focused .cm-selectionBackground, .cm-selectionBackground, ::selection': { backgroundColor: '#31425c !important' },
  '.cm-selectionMatch': { backgroundColor: '#304151' },
  '.cm-searchMatch': { backgroundColor: '#584827', outline: '1px solid #90773f' },
  '.cm-searchMatch-selected': { backgroundColor: '#81622c' },
  '.cm-panels': { backgroundColor: '#17212e', color: '#cdd6f4' },
  '.cm-tooltip': { backgroundColor: '#17212e', border: '1px solid #40536b', color: '#cdd6f4' },
}, { dark: true })

function jwtAt(view: EditorView, position: number) {
  const line = view.state.doc.lineAt(position)
  return findJwts(line.text).find(jwt => position >= line.from + jwt.from && position <= line.from + jwt.to)
}

function jwtSummary(jwt: DetectedJwt) {
  const claims = [`Algorithm: ${String(jwt.header.alg).slice(0, 80)}`]
  for (const [key, label] of [['sub', 'Subject'], ['iss', 'Issuer']] as const) if (jwt.payload[key] != null) claims.push(`${label}: ${String(jwt.payload[key]).slice(0, 120)}`)
  if (typeof jwt.payload.exp === 'number') {
    const date = new Date(jwt.payload.exp * 1000)
    if (!Number.isNaN(date.valueOf())) claims.push(`${date.valueOf() < Date.now() ? 'Expired' : 'Expires'}: ${date.toLocaleString()}`)
  }
  claims.push('Decoded claims · signature not verified')
  return claims.join('\n')
}

function jwtMarks(view: EditorView): DecorationSet {
  return Decoration.set(view.visibleRanges.flatMap(({ from, to }) => findJwts(view.state.sliceDoc(from, to)).map(jwt => Decoration.mark({ class: 'http-jwt-token', attributes: { title: 'JWT detected — hover or right-click to analyze' } }).range(from + jwt.from, from + jwt.to))), true)
}

export default function HttpMessageEditor({ value, onChange, bodyOnly = false, headersOnly = false, contentType = '', language, label = 'HTTP message', className = '' }: HttpMessageProps) {
  const { projectId: routeProjectId = '' } = useParams(), navigate = useNavigate(), location = useLocation()
  const projectId = routeProjectId || readProjectNavigation(location.state)?.projectId || ''
  const preferences = useAppSettings()
  const [format, setFormat] = useState<BodyFormat | 'auto'>(language || 'auto')
  const [wrap, setWrap] = useState(preferences.editor.wrap), [numbers, setNumbers] = useState(preferences.editor.lineNumbers)
  const [preview, setPreview] = useState<{ source: string; format: BodyFormat; text: string }>()
  const [pretty, setPretty] = useState(false), [busy, setBusy] = useState(false), [notice, setNotice] = useState(''), [error, setError] = useState('')
  const [autoPretty, setAutoPretty] = useState(preferences.editor.pretty)
  const [showCookies, setShowCookies] = useState(false)
  const cookieInput = headersOnly ? 'headers' : 'message'
  const cookieCount = useMemo(() => bodyOnly && !headersOnly ? 0 : parseMessageCookies(value, cookieInput).cookies.length, [value, cookieInput, bodyOnly, headersOnly])
  const [menu, setMenu] = useState<{ jwt?: DetectedJwt; selection: string; x: number; y: number }>()
  useEffect(() => setWrap(preferences.editor.wrap), [preferences.editor.wrap])
  useEffect(() => setNumbers(preferences.editor.lineNumbers), [preferences.editor.lineNumbers])
  useEffect(() => { setAutoPretty(preferences.editor.pretty); if (!preferences.editor.pretty) setPretty(false) }, [preferences.editor.pretty])
  const host = useRef<HTMLDivElement>(null), editor = useRef<EditorView>(), menuRef = useRef<HTMLDivElement>(null)
  const config = useRef(new Compartment()), replacing = useRef(false)
  const callbacks = useRef({ onChange, analyze: (jwt: DetectedJwt) => { navigate(`${projectId ? `/projects/${projectId}` : ""}/jwt`, { state: { token: jwt.token, source: label } }) }, decode: (input: string) => { navigate('/decoder', { state: { input, source: label, projectId } }) }, compare: (input: string, compareSide: 'left' | 'right') => navigate('/comparer', { state: { input, compareSide, source: label, projectId } }) })
  callbacks.current = { onChange, analyze: jwt => navigate(`${projectId ? `/projects/${projectId}` : ""}/jwt`, { state: { token: jwt.token, source: label } }), decode: input => navigate('/decoder', { state: { input, source: label, projectId } }), compare: (input, compareSide) => navigate('/comparer', { state: { input, compareSide, source: label, projectId } }) }
  const body = splitMessage(value, bodyOnly).body
  const detected = detectBodyFormat(body, contentType || (bodyOnly ? '' : contentTypeOf(value)))
  const resolved = format === 'auto' ? detected : format
  const isPretty = pretty && preview?.source === value && preview.format === resolved
  const displayed = isPretty ? preview.text : value
  const previewChangesBody = isPretty && displayed !== value
  const readOnly = !onChange || previewChangesBody || (autoPretty && busy)
  const lineSeparator = messageLineSeparator(displayed)
  const tokens = useMemo(() => findJwts(value.slice(0, 2_000_000)), [value])
  const bytes = useMemo(() => new TextEncoder().encode(value).length, [value])
  const initial = useRef(displayed)

  useEffect(() => {
    const view = new EditorView({ parent: host.current!, state: EditorState.create({ doc: initial.current, extensions: [
      config.current.of([EditorState.lineSeparator.of(messageLineSeparator(initial.current))]), editorTheme, messageHighlighting, history(), drawSelection(), bracketMatching(),
      search({ top: true }), highlightSelectionMatches(), keymap.of([...defaultKeymap, ...historyKeymap, ...searchKeymap, indentWithTab]),
      ViewPlugin.fromClass(class {
        decorations: DecorationSet
        constructor(view: EditorView) { this.decorations = jwtMarks(view) }
        update(update: ViewUpdate) { if (update.docChanged || update.viewportChanged) this.decorations = jwtMarks(update.view) }
      }, { decorations: plugin => plugin.decorations }),
      hoverTooltip((view, pos) => {
        const jwt = jwtAt(view, pos)
        if (!jwt) return null
        const line = view.state.doc.lineAt(pos)
        return { pos: line.from + jwt.from, end: line.from + jwt.to, above: true, create: () => {
          const dom = document.createElement('div'); dom.className = 'http-jwt-tooltip'
          const title = document.createElement('strong'); title.textContent = 'JSON Web Token'
          const summary = document.createElement('p'); summary.textContent = jwtSummary(jwt)
          const button = document.createElement('button'); button.type = 'button'; button.textContent = 'Analyze JWT'; button.onclick = () => callbacks.current.analyze(jwt)
          dom.append(title, summary, button); return { dom }
        } }
      }, { hoverTime: 350 }),
      EditorView.domEventHandlers({ beforeinput: (event, view) => {
        const range = view.state.selection.main
        // Chromium can synthesize a trailing empty block when replacing all of
        // a multiline contenteditable. Preserve the input as an exact editor
        // transaction instead; leave composition and partial edits to CodeMirror.
        if (event.inputType !== 'insertText' || event.data == null || event.isComposing || view.state.readOnly || range.from !== 0 || range.to !== view.state.doc.length) return false
        event.preventDefault()
        view.dispatch({ ...view.state.replaceSelection(event.data), scrollIntoView: true, userEvent: 'input.type' })
        return true
      }, contextmenu: (event, view) => {
        const range = view.state.selection.main
        const selection = range.empty ? '' : view.state.sliceDoc(range.from, range.to)
        const pos = event.button === 0 ? range.head : view.posAtCoords({ x: event.clientX, y: event.clientY })
        const selectedTokens = selection ? findJwts(selection) : []
        const jwt = (pos == null ? undefined : jwtAt(view, pos)) || (selectedTokens.length === 1 ? selectedTokens[0] : undefined)
        if (!selection && !jwt) return false
        event.preventDefault()
        const coords = view.coordsAtPos(pos ?? range.head)
        setMenu({ jwt, selection, x: event.clientX || coords?.left || 8, y: event.clientY || coords?.bottom || 8 }); return true
      } }),
      EditorView.updateListener.of(update => { if (update.docChanged && !replacing.current) { setAutoPretty(false); setPretty(false); callbacks.current.onChange?.(update.state.sliceDoc()) } }),
    ] }) })
    editor.current = view
    return () => { view.destroy(); editor.current = undefined }
  }, [])

  useEffect(() => {
    editor.current?.dispatch({ effects: config.current.reconfigure([
      messageLanguage(resolved, bodyOnly), EditorState.tabSize.of(preferences.editor.tabSize), indentUnit.of(' '.repeat(preferences.editor.tabSize)), ...(wrap ? [EditorView.lineWrapping] : []), ...(numbers ? [lineNumbers()] : []),
      EditorState.readOnly.of(readOnly), EditorView.editable.of(!readOnly),
      EditorView.contentAttributes.of({ 'aria-label': label, role: 'textbox', 'aria-multiline': 'true', 'aria-readonly': String(readOnly), spellcheck: 'false', tabindex: '0' }),
      EditorState.lineSeparator.of(lineSeparator), lineEndingMarkers(preferences.editor.lineEndings),
    ]) })
  }, [resolved, bodyOnly, wrap, numbers, readOnly, label, lineSeparator, preferences.editor.tabSize, preferences.editor.lineEndings])

  useEffect(() => {
    const view = editor.current
    if (view && view.state.sliceDoc() !== displayed) {
      replacing.current = true
      try {
        // Updating a calculated header must not move the cursor out of the
        // body. Map the selection through just the changed text.
        const next = view.state.toText(displayed), before = view.state.doc.toString(), after = next.toString()
        let from = 0, tail = 0
        while (from < before.length && from < after.length && before[from] === after[from]) from++
        while (tail < before.length - from && tail < after.length - from && before[before.length - tail - 1] === after[after.length - tail - 1]) tail++
        view.dispatch({ changes: { from, to: before.length - tail, insert: next.slice(from, next.length - tail) }, annotations: Transaction.addToHistory.of(false) })
      }
      finally { replacing.current = false }
    }
  }, [displayed])
  useEffect(() => { setError(''); setNotice(''); setMenu(undefined) }, [value])
  useEffect(() => {
    if (!autoPretty || resolved === 'text' || !splitMessage(value, bodyOnly).body.trim()) return
    let cancelled = false
    setBusy(true); setError('')
    void formatMessage(value, resolved, bodyOnly).then(text => {
      if (!cancelled) { setPreview({ source: value, format: resolved, text }); setPretty(true) }
    }, caught => { if (!cancelled) { setPretty(false); setError(`Showing raw content. Pretty formatting failed: ${(caught as Error).message}`) } }).finally(() => { if (!cancelled) setBusy(false) })
    return () => { cancelled = true; setBusy(false) }
  }, [value, resolved, bodyOnly, autoPretty])
  useLayoutEffect(() => {
    if (!menu || !menuRef.current) return
    const rect = menuRef.current.getBoundingClientRect()
    const x = Math.max(8, Math.min(menu.x, window.innerWidth - rect.width - 8))
    const y = Math.max(8, Math.min(menu.y, window.innerHeight - rect.height - 8))
    if (x !== menu.x || y !== menu.y) setMenu({ ...menu, x, y })
  }, [menu])
  useEffect(() => {
    if (!menu) return
    menuRef.current?.querySelector<HTMLButtonElement>('button')?.focus()
    const close = (event: Event) => { if (!(event.target instanceof Node) || !menuRef.current?.contains(event.target)) setMenu(undefined) }
    const escape = (event: KeyboardEvent) => { if (event.key === 'Escape') { setMenu(undefined); editor.current?.focus() } }
    document.addEventListener('pointerdown', close); window.addEventListener('scroll', close, true); window.addEventListener('resize', close); document.addEventListener('keydown', escape)
    return () => { document.removeEventListener('pointerdown', close); window.removeEventListener('scroll', close, true); window.removeEventListener('resize', close); document.removeEventListener('keydown', escape) }
  }, [menu])

  async function showPretty() {
    setError(''); setBusy(true)
    try { const text = await formatMessage(value, resolved, bodyOnly); setPreview({ source: value, format: resolved, text }); setPretty(true) }
    catch (caught) { setError(`Could not format ${resolved.toUpperCase()}: ${(caught as Error).message}`) }
    finally { setBusy(false) }
  }
  async function copy(text: string) {
    try { await navigator.clipboard.writeText(text); setNotice('Copied') }
    catch { setError('Clipboard access was denied. Select the text and copy it with your keyboard.') }
  }
  function download() {
    const url = URL.createObjectURL(new Blob([value], { type: 'text/plain;charset=utf-8' }))
    const anchor = document.createElement('a'); anchor.href = url; anchor.download = bodyOnly ? `body.${resolved === 'javascript' ? 'js' : resolved === 'text' ? 'txt' : resolved}` : 'http-message.txt'; anchor.click()
    window.setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
  return <section className={`http-message ${className}`} aria-label={`${label} viewer`}>
    <div className="http-message-toolbar" role="toolbar" aria-label={`${label} tools`}>
      <div className="http-message-modes"><button type="button" aria-pressed={!showCookies && !isPretty} onClick={() => { setShowCookies(false); setAutoPretty(false); setPretty(false) }}>Raw</button><button type="button" aria-pressed={!showCookies && isPretty} disabled={busy || !body.trim() || resolved === 'text'} onClick={() => { setShowCookies(false); if (!autoPretty) setAutoPretty(true); else void showPretty() }}>{busy ? 'Formatting…' : 'Pretty'}</button>{(!bodyOnly || headersOnly) && <button type="button" aria-pressed={showCookies} onClick={() => setShowCookies(true)}>Cookies {cookieCount}</button>}</div>
      <select aria-label={`${label} body format`} value={format} onChange={event => { setFormat(event.target.value as BodyFormat | 'auto'); setPretty(false); setError('') }}><option value="auto">Auto · {detected.toUpperCase()}</option>{bodyFormats.map(item => <option value={item} key={item}>{item === 'javascript' ? 'JavaScript' : item.toUpperCase()}</option>)}</select>
      <button type="button" aria-pressed={wrap} title="Wrap long lines" onClick={() => setWrap(value => !value)}>Wrap</button>
      <button type="button" aria-label={`${label} line endings`} aria-pressed={preferences.editor.lineEndings} title={'Show CRLF (\\r\\n) and LF (\\n) markers'} onClick={() => { const settings = getSettings(); void saveSettings({ ...settings, editor: { ...settings.editor, lineEndings: !settings.editor.lineEndings } }).catch(cause => setError((cause as Error).message)) }}>¶</button>
      <button type="button" title="Find in message (Ctrl/Cmd+F)" onClick={() => { setShowCookies(false); requestAnimationFrame(() => { if (editor.current) { editor.current.focus(); openSearchPanel(editor.current) } }) }}>Find</button>
      <button type="button" title="Copy the displayed message" onClick={() => void copy(displayed)}>Copy</button>
      {tokens.length > 0 && <span className="http-message-jwt-actions"><OptionsMenu floating label={`${label} JWT actions`} trigger={<span>JWTs {tokens.length} ▾</span>}>{tokens.filter((jwt, index) => tokens.findIndex(other => other.token === jwt.token) === index).map((jwt, index) => <button type="button" key={index} onClick={() => callbacks.current.analyze(jwt)}>Analyze JWT{tokens.length > 1 ? ` ${index + 1}` : ''} · {String(jwt.header.alg)}</button>)}</OptionsMenu></span>}
      <OptionsMenu floating label={`${label} options`}><button type="button" onClick={() => setNumbers(value => !value)}>{numbers ? 'Hide' : 'Show'} line numbers</button><button type="button" onClick={() => callbacks.current.compare(value, 'left')}>Compare as original</button><button type="button" onClick={() => callbacks.current.compare(value, 'right')}>Compare as modified</button><button type="button" onClick={() => void copy(value)}>Copy raw message</button><button type="button" onClick={download}>Download raw {bodyOnly ? 'body' : 'message'}</button></OptionsMenu>
      <span className="http-message-size">{bytes.toLocaleString()} B</span>
      {previewChangesBody && onChange && <button type="button" className="http-message-apply" onClick={() => { setAutoPretty(false); onChange(replaceFormattedBody(value, displayed, bodyOnly)); setPretty(false) }}>Apply formatted body</button>}
    </div>
    {previewChangesBody && onChange && <p className="http-message-note">Pretty preview · Apply formatted body to change the request.</p>}
    {error && <p className="http-message-error" role="alert">{error}</p>}
    {notice && <p className="http-message-note" role="status">{notice}</p>}
    <div className="http-message-editor http-code" ref={host} hidden={showCookies} />
    {(!bodyOnly || headersOnly) && <CookieBreakdown hidden={!showCookies} value={value} input={cookieInput} label={label} onChange={onChange} copy={text => void copy(text)} />}
    {menu && createPortal(<div className="http-message-context-menu" ref={menuRef} role="menu" aria-label="Message actions" style={{ left: menu.x / interfaceScale(), top: menu.y / interfaceScale() }} onKeyDown={event => {
      if (['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key)) {
        event.preventDefault(); const items = [...menuRef.current!.querySelectorAll<HTMLButtonElement>('button')], current = items.indexOf(document.activeElement as HTMLButtonElement)
        items[event.key === 'Home' ? 0 : event.key === 'End' ? items.length - 1 : (current + (event.key === 'ArrowUp' ? -1 : 1) + items.length) % items.length]?.focus()
      }
    }}><strong>{menu.selection ? 'Text selection' : `JSON Web Token · ${String(menu.jwt?.header.alg).slice(0, 30)}`}</strong>
      {menu.selection && <><button type="button" role="menuitem" onClick={() => { callbacks.current.decode(menu.selection); setMenu(undefined) }}>Decode</button><button type="button" role="menuitem" onClick={() => { callbacks.current.compare(menu.selection, 'left'); setMenu(undefined) }}>Compare as original</button><button type="button" role="menuitem" onClick={() => { callbacks.current.compare(menu.selection, 'right'); setMenu(undefined) }}>Compare as modified</button><button type="button" role="menuitem" onClick={() => { void copy(menu.selection); setMenu(undefined) }}>Copy selection</button></>}
      {menu.jwt && <><button type="button" role="menuitem" onClick={() => { callbacks.current.analyze(menu.jwt!); setMenu(undefined) }}>Analyze JWT</button><button type="button" role="menuitem" onClick={() => { void copy(menu.jwt!.token); setMenu(undefined) }}>Copy token</button></>}
      <button type="button" role="menuitem" onClick={() => { const view = editor.current; if (view) { view.dispatch({ selection: { anchor: 0, head: view.state.doc.length } }); view.focus() } setMenu(undefined) }}>Select all</button>
    </div>, host.current?.closest('dialog') || document.body)}
  </section>
}
