import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import type { TransformJob } from '../../api/client'
import './tool-run-progress.css'

const terminal = new Set(['completed', 'failed', 'cancelled'])
const phases = {
  queued: { title: 'Waiting to start', symbol: '◷', tone: 'active' },
  running: { title: 'Run in progress', symbol: '↻', tone: 'active' },
  completed: { title: 'Run completed', symbol: '✓', tone: 'success' },
  failed: { title: 'Run failed', symbol: '!', tone: 'failure' },
  cancelled: { title: 'Run cancelled', symbol: '■', tone: 'neutral' },
  approval_required: { title: 'Waiting for approval', symbol: '◷', tone: 'neutral' },
}

function elapsed(start: string, end: string | null | undefined, now: number, active: boolean) {
  const from = Date.parse(start), to = active ? now : Date.parse(end || '')
  if (!Number.isFinite(from) || !Number.isFinite(to)) return '—'
  const seconds = Math.max(0, Math.floor((to - from) / 1000))
  return seconds >= 3600 ? `${Math.floor(seconds / 3600)}h ${Math.floor(seconds % 3600 / 60)}m`
    : seconds >= 60 ? `${Math.floor(seconds / 60)}m ${seconds % 60}s` : `${seconds}s`
}

interface Props {
  projectId: string
  job: TransformJob
  targetCount: number
  destination: string
  refreshing: boolean
  cancelling: boolean
  statusError: Error | null
  cancelError: Error | null
  onRefresh: () => void
  onCancel: () => void
  onClose: () => void
}

export function ToolRunProgress({ projectId, job, targetCount, destination, refreshing, cancelling, statusError, cancelError, onRefresh, onCancel, onClose }: Props) {
  const active = !terminal.has(job.status)
  const phase = phases[job.status] || { title: 'Run status', symbol: '·', tone: 'neutral' }
  const [now, setNow] = useState(Date.now)
  const [follow, setFollow] = useState(true)
  const consoleRef = useRef<HTMLPreElement>(null)
  useEffect(() => {
    if (!active) return
    const timer = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [active])

  const total = typeof job.progress_total === 'number' && Number.isFinite(job.progress_total) && job.progress_total > 0 ? job.progress_total : undefined
  const completed = typeof job.progress_completed === 'number' && Number.isFinite(job.progress_completed) ? Math.max(0, job.progress_completed) : undefined
  const percent = total === undefined || completed === undefined ? undefined : Math.min(100, Math.max(0, Math.round(completed / total * 100)))
  // This is a bounded preview; the full transcript remains in the run record.
  const logs = job.logs || [], recent = logs.slice(-200).join('\n'), output = recent.slice(-128_000)
  const limited = logs.length > 200 || recent.length > output.length
  useLayoutEffect(() => {
    if (follow && consoleRef.current) consoleRef.current.scrollTop = consoleRef.current.scrollHeight
  }, [output, follow])

  return <section className={`selection-run selection-run-${phase.tone}`} aria-label="Run progress">
    <div className="selection-run-summary" aria-live="polite">
      <span className="selection-run-symbol" aria-hidden="true">{phase.symbol}</span>
      <div><h3>{phase.title}</h3><p>{job.message || (job.status === 'queued' ? 'The run is queued. Status and output will update here.' : job.status === 'running' ? 'Status and output update automatically.' : 'The run is recorded for later review.')}</p></div>
      <span className="selection-run-status">{job.status.replaceAll('_', ' ')}</span>
    </div>
    <dl className="selection-run-facts">
      <div><dt>Targets</dt><dd>{targetCount.toLocaleString()}</dd></div>
      <div><dt>Progress</dt><dd>{total === undefined ? '—' : `${completed?.toLocaleString() ?? '—'} / ${total.toLocaleString()}`}</dd></div>
      <div><dt>Elapsed</dt><dd>{elapsed(job.created_at, job.completed_at, now, active)}</dd></div>
    </dl>
    {(percent !== undefined || active) && <div className="selection-run-progress">
      <div><span>{percent === undefined ? 'Waiting for progress' : 'Overall progress'} </span><strong>{percent === undefined ? '—' : `${percent}%`}</strong></div>
      <div className={`selection-run-meter${percent === undefined ? ' indeterminate' : ''}${active ? ' active' : ''}`} role="progressbar" aria-label="Run progress" aria-valuemin={0} aria-valuemax={100} aria-valuenow={percent} aria-valuetext={percent === undefined ? 'Progress has not been reported' : `${completed} of ${total}`}><span style={percent === undefined ? undefined : { width: `${percent}%` }} /></div>
    </div>}
    <div className="selection-run-destination"><span>Destination</span><b>{destination}</b>{job.outputs_ingested && <span className="selection-run-saved">Outputs saved</span>}</div>
    {statusError && <div className="selection-run-error" role="alert"><b>Status could not be refreshed</b><p>{statusError.message}</p><span>The last received run details are retained.</span></div>}
    {cancelError && <div className="selection-run-error" role="alert"><b>Cancellation could not be confirmed</b><p>{cancelError.message}</p></div>}
    <section className="selection-run-console" aria-label="Recent output">
      <header><div><b>Recent output</b><span>{limited ? 'Preview · full output in run record' : `${logs.length.toLocaleString()} log ${logs.length === 1 ? 'entry' : 'entries'}`}</span></div><button type="button" className="subtle" aria-pressed={follow} onClick={() => setFollow(value => !value)}>Follow output</button></header>
      <pre ref={consoleRef} tabIndex={0} aria-label="Run output" onScroll={event => {
        const node = event.currentTarget
        if (follow && node.scrollHeight - node.clientHeight - node.scrollTop > 24) setFollow(false)
      }}>{output || <span className="selection-run-output-empty">{active ? 'Waiting for output…' : 'No recent output is available. Open the run record for the full transcript.'}</span>}</pre>
    </section>
    <footer>
      <span className="selection-run-note">{active ? 'You can close this dialog while the run continues.' : 'The full run record remains available after closing.'}</span>
      <div><button type="button" className="subtle" aria-busy={refreshing} disabled={refreshing} onClick={onRefresh}>Refresh status</button>{active && <button type="button" className="selection-run-cancel" disabled={cancelling} onClick={onCancel}>{cancelling ? 'Cancelling…' : 'Cancel run'}</button>}{job.operation_id && <Link className="button-link" to={`/projects/${projectId}/runs/${job.operation_id}`} onClick={onClose}>View run</Link>}</div>
    </footer>
  </section>
}
