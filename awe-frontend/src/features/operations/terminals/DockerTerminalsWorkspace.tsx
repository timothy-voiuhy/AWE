import { useEffect, useRef, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { OptionsMenu } from '../../../components/OptionsMenu'
import { Spinner } from '../../../components/Spinner'
import { useStoredState } from '../../../hooks/useStoredState'
import { DockerConsole } from './DockerConsole'
import { dockerTerminals, terminalsKey, terminalLive, type DockerTerminal } from './client'
import './terminals.css'

export function DockerTerminalsWorkspace({ sessions, pending, error, selected, onSelect, onNew, onImages, onRefresh }: {
  sessions: DockerTerminal[]; pending: boolean; error: string; selected: string; onSelect: (id: string) => void
  onNew: (source: { tool_key: string } | { image: string }, label: string) => void; onImages: () => void; onRefresh: () => void
}) {
  const qc = useQueryClient(), renameDialog = useRef<HTMLDialogElement>(null)
  const [renaming, setRenaming] = useState<DockerTerminal>(), [name, setName] = useState('')
  const [remembered, setRemembered] = useStoredState('awe-docker-selected-terminal', '')
  const activeId = sessions.find(item => item.id === (selected || remembered))?.id || sessions[0]?.id || ''
  const [visited, setVisited] = useState<Set<string>>(() => new Set())
  useEffect(() => { if (activeId) setVisited(old => old.has(activeId) ? old : new Set([...old, activeId])) }, [activeId])
  const [showEnded, setShowEnded] = useState(true)
  const visible = sessions.filter(item => showEnded || terminalLive(item) || item.id === activeId)
  const update = (session: DockerTerminal) => qc.setQueryData<DockerTerminal[]>(terminalsKey, old => (old || []).map(item => item.id === session.id ? session : item))
  const stop = useMutation({ mutationFn: dockerTerminals.stop, onSuccess: update })
  const close = useMutation({ mutationFn: dockerTerminals.close, onSuccess: (_, id) => { qc.setQueryData<DockerTerminal[]>(terminalsKey, old => (old || []).filter(item => item.id !== id)); if (id === activeId) { onSelect(''); setRemembered('') } } })
  const rename = useMutation({ mutationFn: () => dockerTerminals.rename(renaming!.id, name), onSuccess: session => { update(session); renameDialog.current?.close() } })
  const failure = stop.error || close.error || rename.error
  function select(id: string) { setRemembered(id); onSelect(id) }
  function askStop(session: DockerTerminal) { if (confirm(`Stop “${session.label}” and remove its container? The transcript and /output files will be retained; changes elsewhere in the container will be discarded.`)) stop.mutate(session.id) }
  function askClose(session: DockerTerminal) { if (confirm(`Close “${session.label}” and discard its transcript and saved /output files?`)) close.mutate(session.id) }
  return <section id="docker-panel-terminals" role="tabpanel" aria-labelledby="docker-tab-terminals" className="docker-terminals-workspace">
    <header className="docker-terminals-heading"><div><b>Container terminals</b><span>{sessions.filter(terminalLive).length} running · {sessions.length} open</span></div><nav><button onClick={onImages}>Open another tool</button><OptionsMenu floating label="Container terminal workspace options"><button onClick={onRefresh}>Refresh terminals</button><button onClick={() => setShowEnded(value => !value)}>{showEnded ? 'Hide stopped terminals' : 'Show stopped terminals'}</button></OptionsMenu></nav></header>
    {pending && <div className="docker-terminal-starting" role="status"><Spinner label="Starting container terminal…" /> Preparing the shell. Minimal images may need a small shell helper on first use.</div>}
    {(error || failure) && <p className="error" role="alert">{error || failure?.message}</p>}
    {sessions.length ? <><div className="docker-terminal-tabs" role="tablist" aria-label="Open container terminals">{visible.map(session => <div key={session.id} className={activeId === session.id ? 'selected' : ''}><button role="tab" tabIndex={activeId === session.id ? 0 : -1} onKeyDown={event => {
        const position = visible.findIndex(item => item.id === session.id)
        const next = event.key === 'ArrowRight' ? (position + 1) % visible.length : event.key === 'ArrowLeft' ? (position + visible.length - 1) % visible.length : event.key === 'Home' ? 0 : event.key === 'End' ? visible.length - 1 : -1
        if (next >= 0) { event.preventDefault(); select(visible[next].id); document.getElementById(`docker-terminal-tab-${visible[next].id}`)?.focus() }
      }} aria-selected={activeId === session.id} aria-controls={`docker-terminal-${session.id}`} id={`docker-terminal-tab-${session.id}`} onClick={() => select(session.id)}><i className={terminalLive(session) ? 'active' : ''} /><b>{session.label}</b><small>{session.id.slice(0, 6)} · {session.status} · {session.routing_mode === 'tor' ? 'Tor' : 'Direct'}</small></button></div>)}</div><div className="docker-terminal-panels">{sessions.map(session => <div key={session.id} id={`docker-terminal-${session.id}`} role="tabpanel" aria-labelledby={`docker-terminal-tab-${session.id}`} hidden={activeId !== session.id} className="docker-terminal-slot">{(activeId === session.id || visited.has(session.id)) && <DockerConsole session={session} active={activeId === session.id} onStop={() => askStop(session)} onClose={() => askClose(session)} onRename={() => { setRenaming(session); setName(session.label); renameDialog.current?.showModal() }} onNew={() => onNew(session.tool_key ? { tool_key: session.tool_key } : { image: session.image }, session.label)} />}</div>)}</div><footer className="docker-terminal-footer"><span>Each terminal runs in its own container. Switching tabs or leaving this page keeps it running.</span><span>Ctrl+C interrupts · Ctrl+D exits · /output keeps files</span></footer></> : !pending && <div className="docker-terminals-empty"><span aria-hidden="true">❯_</span><h2>Open a tool terminal</h2><p>Use the terminal icon on an installed image to start a real shell in its container. Open several tools and switch between them here.</p><button onClick={onImages}>Choose an image</button></div>}
    <dialog ref={renameDialog} className="docker-terminal-rename" aria-label="Rename container terminal"><form onSubmit={event => { event.preventDefault(); rename.mutate() }}><h2>Rename terminal</h2><label>Terminal name<input aria-label="Terminal name" autoFocus required maxLength={160} value={name} onChange={event => setName(event.target.value)} /></label>{rename.error && <p className="error">{rename.error.message}</p>}<footer><button type="button" onClick={() => renameDialog.current?.close()}>Cancel</button><button disabled={rename.isPending || !name.trim()}>Save name</button></footer></form></dialog>
  </section>
}
