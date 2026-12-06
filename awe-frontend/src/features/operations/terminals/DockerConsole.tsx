import { useEffect, useRef, useState } from 'react'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import '@xterm/xterm/css/xterm.css'
import { OptionsMenu } from '../../../components/OptionsMenu'
import { terminalOptions, useAppSettings } from '../../settings/preferences'
import { dockerTerminals, terminalLive, type DockerTerminal } from './client'

export function DockerConsole({ session, active, onStop, onRename, onNew, onClose }: {
  session: DockerTerminal; active: boolean; onStop: () => void; onRename: () => void; onNew: () => void; onClose: () => void
}) {
  const host = useRef<HTMLDivElement>(null), term = useRef<Terminal>(), fit = useRef<FitAddon>(), socket = useRef<WebSocket>()
  const callbacks = useRef({ active, session }); callbacks.current = { active, session }
  const fitTerminal = useRef<() => void>(() => {})
  const preferences = useAppSettings()
  const [connected, setConnected] = useState(false), [writable, setWritable] = useState(false), [replaying, setReplaying] = useState(true)
  const [error, setError] = useState(''), [hasSelection, setHasSelection] = useState(false)
  useEffect(() => {
    const terminal = new Terminal({ ...terminalOptions(), disableStdin: true, allowProposedApi: false })
    const addon = new FitAddon(); terminal.loadAddon(addon); terminal.open(host.current!); term.current = terminal; fit.current = addon
    let disposed = false, cursor = 0, retries = 0, inputAllowed = false, hadControl = false
    let reconnect: ReturnType<typeof setTimeout> | undefined
    const send = (value: object) => { const ws = socket.current; if (ws?.readyState === WebSocket.OPEN) ws.send(JSON.stringify(value)) }
    function resize() {
      if (!host.current?.clientWidth || !host.current.clientHeight) return
      addon.fit()
      if (hadControl && callbacks.current.session.status === 'active') send({ type: 'resize', cols: terminal.cols, rows: terminal.rows })
    }
    fitTerminal.current = resize
    function input(bytes: Uint8Array) {
      if (!inputAllowed) return
      for (let offset = 0; offset < bytes.length; offset += 4096) send({ type: 'input', encoding: 'base64', data: btoa(String.fromCharCode(...bytes.subarray(offset, offset + 4096))) })
    }
    const data = terminal.onData(value => input(new TextEncoder().encode(value)))
    const binary = terminal.onBinary(value => input(Uint8Array.from(value, char => char.charCodeAt(0))))
    const selection = terminal.onSelectionChange(() => setHasSelection(terminal.hasSelection()))
    function connect() {
      if (disposed) return
      setError(''); setConnected(false); terminal.options.disableStdin = true; inputAllowed = false
      const ws = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/api/v1/docker/terminals/${session.id}/stream?after=${cursor}`)
      socket.current = ws
      ws.onopen = () => { if (!disposed) { retries = 0; setConnected(true) } }
      ws.onmessage = event => {
        if (disposed) return
        const message = JSON.parse(event.data)
        if (message.type === 'error') { setError(message.message); return }
        const wasController = hadControl
        hadControl = Boolean(message.writable); setWritable(hadControl)
        const live = message.session?.status === 'active'
        if (message.has_more) setReplaying(true)
        // Byte writes preserve UTF-8 sequences split between PTY reads, ANSI
        // colors, cursor movement, full-screen programs, and alternate screens.
        const frames: string[] = message.frames || []
        for (const frame of frames) terminal.write(Uint8Array.from(atob(frame), char => char.charCodeAt(0)))
        cursor = message.cursor ?? cursor
        terminal.write('', () => {
          if (disposed) return
          if (!message.has_more) setReplaying(false)
          inputAllowed = hadControl && live && !message.has_more
          terminal.options.disableStdin = !inputAllowed
          if (inputAllowed && !wasController) { resize(); if (callbacks.current.active) terminal.focus() }
        })
      }
      ws.onclose = event => {
        if (disposed) return
        setConnected(false); inputAllowed = false; hadControl = false; terminal.options.disableStdin = true
        if (event.code === 4401 || event.code === 4403 || event.code === 4404) {
          setError(event.code === 4401 ? 'Sign in again to reconnect this terminal.' : event.code === 4404 ? 'This terminal was closed.' : 'This connection was not accepted. Reload AWE to reconnect.')
          return
        }
        setError('Connection lost. Reconnecting…')
        reconnect = setTimeout(connect, Math.min(10000, 500 * 2 ** retries++))
      }
      ws.onerror = () => { /* The close event owns reconnection and feedback. */ }
    }
    connect()
    const observer = new ResizeObserver(() => resize()); observer.observe(host.current!)
    resize()
    return () => { disposed = true; clearTimeout(reconnect); observer.disconnect(); socket.current?.close(); data.dispose(); binary.dispose(); selection.dispose(); terminal.dispose(); term.current = undefined; fit.current = undefined }
  }, [session.id])
  useEffect(() => {
    if (active) { const frame = requestAnimationFrame(() => { fitTerminal.current(); term.current?.focus() }); return () => cancelAnimationFrame(frame) }
  }, [active])
  useEffect(() => { if (term.current) { Object.assign(term.current.options, terminalOptions(preferences)); fitTerminal.current() } }, [preferences])
  async function copy() {
    try { await navigator.clipboard.writeText(term.current?.getSelection() || '') } catch { setError('Could not copy. Select terminal text and press Ctrl+Shift+C.') }
  }
  async function paste() {
    try { term.current?.paste(await navigator.clipboard.readText()) } catch { setError('Use Ctrl+Shift+V or your browser paste action inside the terminal.') }
  }
  return <section className="docker-console-panel" hidden={!active} aria-label={`Container terminal ${session.label}`}>
    <header className="docker-console-toolbar"><div><b>{session.label}</b><small>{session.image} · {session.status}{session.exit_code !== undefined ? ` (${session.exit_code})` : ''}</small></div><span className={connected && writable ? 'docker-console-online' : ''}>{!connected ? 'Connecting…' : replaying ? 'Replaying transcript…' : session.status !== 'active' ? 'Transcript' : writable ? 'Connected' : 'Read-only'}</span><nav>{connected && !writable && session.status === 'active' && <button onClick={() => socket.current?.send(JSON.stringify({ type:'take_control' }))}>Take control</button>}<button onClick={() => fitTerminal.current()}>Fit</button><OptionsMenu floating label={`Terminal options for ${session.label}`}><button onClick={onRename}>Rename terminal</button><button onClick={onNew}>New terminal from this image</button><hr /><button disabled={!hasSelection} onClick={() => void copy()}>Copy selection</button><button disabled={!connected || !writable || session.status !== 'active'} onClick={() => void paste()}>Paste</button><button onClick={() => term.current?.clear()}>Clear screen</button><a href={dockerTerminals.transcript(session.id)} download>Download transcript</a><hr />{terminalLive(session) ? <button className="danger" disabled={session.status === 'starting'} onClick={onStop}>Stop container</button> : <button className="danger" onClick={onClose}>Close terminal and discard transcript</button>}</OptionsMenu></nav></header>
    {(error || session.message) && <div className="docker-console-message" role={error ? 'alert' : 'status'}>{error || session.message}{error && <button aria-label="Dismiss terminal message" onClick={() => setError('')}>×</button>}</div>}
    {session.shell_fallback && <p className="docker-console-hint">BusyBox shell · the original image has no shell. Your tool binaries are available in this container.</p>}
    {session.transcript_truncated && <p className="docker-console-hint">Transcript storage reached its configured limit. Download what was recorded and start a new terminal for further output.</p>}
    <div ref={host} className="docker-console-screen" onClick={() => term.current?.focus()} />
  </section>
}
