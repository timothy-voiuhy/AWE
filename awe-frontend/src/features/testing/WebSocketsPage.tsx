import { useEffect, useRef, useState, type FormEvent } from 'react'
import { useParams } from 'react-router-dom'
import { useMutation, useQuery } from '@tanstack/react-query'
import { api, type WebSocketConnection } from '../../api/client'
import { createClientId } from './httpCodeView'
import { HttpMessageView } from './HttpMessageView'
import { capturedWebSocketUrl, isSentFrame } from './websocketState'
import './websockets.css'
import { TorToggle } from '../settings/TorToggle'

type Frame = { id: string; direction: string; opcode_name: string; payload_text: string; payload_len: number; timestamp?: string }
const errorText = (error: unknown) => error instanceof Error ? error.message : 'Request failed'

export function WebSocketsPage() {
  const { projectId = '' } = useParams()
  const [selected, setSelected] = useState(''), [url, setUrl] = useState(''), [message, setMessage] = useState('')
  const [binary, setBinary] = useState(false), [live, setLive] = useState(false), [connecting, setConnecting] = useState(false)
  const [mode, setMode] = useState<'captured' | 'live'>('captured')
  const [liveFrames, setLiveFrames] = useState<Frame[]>([]), [expanded, setExpanded] = useState<Set<string>>(new Set())
  const [status, setStatus] = useState('Disconnected')
  const socketRef = useRef<WebSocket | null>(null)
  const project = useQuery({ queryKey: ['projects', projectId], queryFn: () => api.getProject(projectId) })
  const connections = useQuery({ queryKey: ['ws', projectId], queryFn: () => api.listWebSockets(projectId), refetchInterval: 3000 })
  const frames = useQuery({ queryKey: ['ws', projectId, selected, 'frames'], queryFn: () => api.listWebSocketFrames(projectId, selected), enabled: !!selected, refetchInterval: 2000 })
  const send = useMutation({ mutationFn: () => api.sendWebSocket(projectId, url, message) })
  const visibleFrames: Frame[] = mode === 'live' ? liveFrames : frames.data || []
  const selectedConnection = connections.data?.find(connection => connection.id === selected)

  useEffect(() => {
    setSelected(''); setUrl(''); setMessage(''); setBinary(false); setLive(false); setConnecting(false); setMode('captured'); setLiveFrames([]); setExpanded(new Set()); setStatus('Disconnected')
    return () => { const socket = socketRef.current; socketRef.current = null; socket?.close() }
  }, [projectId])

  function disconnect() {
    const socket = socketRef.current; socketRef.current = null; socket?.close()
    setLive(false); setConnecting(false); setStatus('Disconnected')
  }
  function choose(connection: WebSocketConnection) {
    disconnect(); setSelected(connection.id); setUrl(capturedWebSocketUrl(connection, project.data?.target))
    setMode('captured'); setLiveFrames([]); setExpanded(new Set()); setMessage(''); setBinary(false); send.reset()
  }
  function connect() {
    if (!url.trim()) return
    let target: URL
    try { target = new URL(url.trim()); if (!['ws:', 'wss:'].includes(target.protocol)) throw Error('Use a ws:// or wss:// address.') }
    catch (error) { setStatus(errorText(error)); return }
    disconnect(); setMode('live'); setLiveFrames([]); setExpanded(new Set())
    try {
      const endpoint = `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/api/v1/projects/${projectId}/websockets/live`
      const socket = new WebSocket(endpoint); socket.binaryType = 'arraybuffer'; socketRef.current = socket
      let ready = false, failure = ''
      setConnecting(true); setStatus('Connecting…')
      socket.onopen = () => { if (socketRef.current === socket) socket.send(JSON.stringify({ url: target.href })) }
      socket.onmessage = event => {
        if (socketRef.current !== socket) return
        if (!ready) {
          try {
            const result = JSON.parse(String(event.data)) as { type: string; message?: string }
            if (result.type === 'ready') { ready = true; setConnecting(false); setLive(true); setStatus('Connected') }
            else { failure = result.message || 'Connection failed'; setStatus(failure); socket.close() }
          } catch { failure = 'Invalid connection response'; setStatus(failure); socket.close() }
          return
        }
        const text = typeof event.data === 'string', bytes = text ? undefined : new Uint8Array(event.data as ArrayBuffer)
        const payload = text ? event.data as string : Array.from(bytes!, byte => byte.toString(16).padStart(2, '0')).join('')
        setLiveFrames(old => [...old, { id: createClientId(), direction: 'server_to_client', opcode_name: text ? 'text' : 'binary', payload_text: payload, payload_len: text ? new TextEncoder().encode(payload).length : bytes!.length, timestamp: new Date().toISOString() }])
      }
      socket.onerror = () => { if (socketRef.current === socket) setStatus('Connection error') }
      socket.onclose = event => { if (socketRef.current !== socket) return; socketRef.current = null; setConnecting(false); setLive(false); setStatus(failure || (event.code === 1000 ? 'Disconnected' : event.reason || `Disconnected (${event.code})`)) }
    } catch (error) { setConnecting(false); setStatus(errorText(error)) }
  }
  function sendFrame(event: FormEvent) {
    event.preventDefault()
    const socket = socketRef.current
    if (!socket || socket.readyState !== WebSocket.OPEN) { setStatus('Connect before sending'); return }
    try {
      let payload = message, length = new TextEncoder().encode(message).length
      if (binary) {
        const hex = message.replace(/\s/g, '')
        if (!/^[0-9a-f]*$/i.test(hex) || hex.length % 2) throw Error('Binary payload must be even-length hexadecimal')
        const bytes = Uint8Array.from(hex.match(/.{2}/g) || [], value => parseInt(value, 16))
        socket.send(bytes); payload = hex; length = bytes.length
      } else socket.send(message)
      setStatus('Connected')
      setLiveFrames(old => [...old, { id: createClientId(), direction: 'client_to_server', opcode_name: binary ? 'binary' : 'text', payload_text: payload, payload_len: length, timestamp: new Date().toISOString() }])
    } catch (error) { setStatus(errorText(error)) }
  }
  function toggleFrame(id: string, open: boolean) {
    setExpanded(current => { if (current.has(id) === open) return current; const next = new Set(current); if (open) next.add(id); else next.delete(id); return next })
  }
  return <main className="page feature-page websockets-page">
    <header className="page-header"><div><p className="eyebrow">Manual testing</p><h1>WebSocket Inspector</h1><p className="muted">Review captured frames, maintain live connections, and send text or binary payloads.</p></div></header>
    <section className="ws-grid">
      <div className="panel ws-connections"><header><b>Connections</b><span>{connections.data?.length || 0}</span></header>
        <div className="ws-connection-actions"><button type="button" onClick={() => void connections.refetch()}>Refresh</button><button type="button" onClick={() => { setExpanded(new Set()); if (mode === 'live') setLiveFrames([]); else setSelected('') }}>Clear view</button></div>
        {connections.isError && <p className="error" role="alert">{errorText(connections.error)}</p>}
        {connections.data?.map(connection => <button type="button" className={selected === connection.id ? 'selected' : ''} aria-pressed={selected === connection.id} onClick={() => choose(connection)} key={connection.id}><div className="ws-connection-heading"><b title={connection.host}>{connection.host}</b>{connection.opened_at && <time dateTime={connection.opened_at} title={`Established: ${new Date(connection.opened_at).toLocaleString()}`}>{new Date(connection.opened_at).toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'medium' })}</time>}</div><span>{connection.path}</span><small>{connection.frame_count} frames · {connection.closed_at ? 'closed' : 'open'}</small></button>)}
      </div>
      <div className="panel ws-frames"><header className="ws-frame-header"><div><b>{mode === 'live' ? 'Manual session frames' : selected ? 'Captured frames' : 'Frames'}</b><span>{visibleFrames.length} frames</span></div><div><button type="button" disabled={!expanded.size} onClick={() => setExpanded(new Set())}>Collapse all</button><span className={live ? 'live-dot active' : 'live-dot'}>{mode === 'live' ? status : 'Stored'}</span></div></header>
        {mode === 'captured' && frames.isError && <p className="error" role="alert">{errorText(frames.error)}</p>}
        {visibleFrames.map((frame, index) => {
          const outbound = isSentFrame(frame.direction), open = expanded.has(frame.id)
          const replayable = open && (frame.opcode_name === 'binary' ? /^[0-9a-f]*$/i.test(frame.payload_text) && frame.payload_text.length / 2 === frame.payload_len : frame.opcode_name === 'text' && new TextEncoder().encode(frame.payload_text).length === frame.payload_len)
          return <details className={`ws-frame ${outbound ? 'outbound' : 'inbound'}`} key={frame.id} open={open} onToggle={event => toggleFrame(frame.id, event.currentTarget.open)}>
            <summary role="button" aria-label={`${outbound ? 'Sent' : 'Received'} ${frame.opcode_name} frame ${index + 1}`} aria-expanded={open}><b>{outbound ? '→ Sent' : '← Received'}</b><span className="ws-frame-preview">{frame.payload_text.slice(0, 120).replace(/\s+/g, ' ') || '(Empty payload)'}</span><small>{frame.opcode_name} · {frame.payload_len.toLocaleString()} B{frame.timestamp && <> · <time dateTime={frame.timestamp} title={new Date(frame.timestamp).toLocaleString()}>{new Date(frame.timestamp).toLocaleTimeString()}</time></>}</small></summary>
            {open && <><div className="ws-frame-actions"><button type="button" disabled={!replayable} title={replayable ? 'Copy this frame into the live message composer' : 'Only complete text and binary payloads can be reused'} onClick={() => { setMessage(frame.payload_text); setBinary(frame.opcode_name === 'binary'); document.querySelector<HTMLTextAreaElement>('[aria-label="WebSocket message payload"]')?.focus() }}>Use payload</button></div><HttpMessageView value={frame.payload_text} bodyOnly label="WebSocket payload" /></>}
          </details>
        })}
        {!visibleFrames.length && <div className="empty">{mode === 'live' ? 'Connect and send a message to see session frames.' : selected ? frames.isPending ? 'Loading captured frames…' : 'No frames captured yet.' : 'Select a captured connection or connect below.'}</div>}
      </div>
    </section>
    <form className="panel ws-send" onSubmit={sendFrame}><header><b>Live connection</b><div><TorToggle projectId={projectId} scope="websockets" label="WebSocket testing" disabled={live||connecting||send.isPending}/><button type="button" onClick={connect} disabled={!url.trim() || live || connecting}>Connect</button><button type="button" className="danger" onClick={disconnect} disabled={!live && !connecting}>Disconnect</button></div></header>
      <input aria-label="WebSocket URL" value={url} disabled={live || connecting} onChange={event => setUrl(event.target.value)} placeholder="wss://target.example/socket" />
      <label className="ws-binary-toggle"><input type="checkbox" checked={binary} onChange={event => setBinary(event.target.checked)} /> Send binary (hex)</label>
      {selectedConnection && !selectedConnection.url && <p className="muted ws-legacy-url">This older capture has no saved scheme or port. Check the populated URL before connecting.</p>}
      <textarea aria-label="WebSocket message payload" value={message} onChange={event => setMessage(event.target.value)} placeholder={binary ? '48 65 6c 6c 6f' : 'Message payload'} />
      <button disabled={!live}>{binary ? '▶ Send Binary' : '▶ Send Text'}</button><small className="muted" role="status">{status}</small>
    </form>
    <form className="panel ws-one-shot" onSubmit={event => { event.preventDefault(); if (!binary) send.mutate() }}><b>One-shot backend text send</b><button disabled={!url.trim() || send.isPending || binary} title={binary ? 'Use the live connection to send binary payloads' : undefined}>{send.isPending ? 'Connecting…' : 'Connect & send once'}</button>{send.data && <HttpMessageView value={send.data.reply || '(No reply within 30 seconds)'} bodyOnly label="WebSocket reply" />}{send.isError && <p className="error">{errorText(send.error)}</p>}</form>
  </main>
}
