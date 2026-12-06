import { useId, useState } from 'react'
import type { RepeaterRequestMessage, RepeaterResponse } from '../../api/client'
import { HttpMessageView } from './HttpMessageView'
import { canFollowRedirect, isRedirect, responseExchange, serializeRepeaterRequest } from './repeaterRedirects'
import './repeater-redirects.css'

interface Props {
 response?: RepeaterResponse
 sourceUrl: string
 maxRedirects: number
 selectedIndex?: number
 busy: boolean
 onSelect: (index?: number) => void
 onFollow: () => void
 onDrop: () => void
 onLoadRequest: (request: RepeaterRequestMessage) => void
}

export function RepeaterRedirects({ response, sourceUrl, maxRedirects, selectedIndex, busy, onSelect, onFollow, onDrop, onLoadRequest }: Props) {
 const id = useId(), [showRequest, setShowRequest] = useState(false)
 if (!response) return null
 const redirect = isRedirect(response), history = response.history || [], current = responseExchange(response)
 if (!redirect && !history.length && !response.redirect_message) return null
 const selected = selectedIndex === undefined ? current : history[selectedIndex] || current
 const status = response.redirect_status || (redirect ? 'pending' : 'none')
 const dropped = status === 'dropped', follow = canFollowRedirect(response, maxRedirects)
 const destination = response.redirect_url || Object.entries(response.headers).find(([key]) => key.toLowerCase() === 'location')?.[1] || ''
 const message = response.redirect_message || (redirect ? response.redirect_request ? 'Redirect paused.' : 'Resend this request to prepare its redirect.' : '')
 return <section className="repeater-redirects" aria-label="Redirect controls">
  {redirect && selectedIndex === undefined && <div className={`repeater-redirect-action redirect-${status}`}>
   <div><strong>{dropped ? 'Dropped' : status === 'pending' ? 'Redirect' : status === 'limit' ? 'Redirect limit' : status === 'loop' ? 'Redirect loop' : status === 'blocked' ? 'Blocked redirect' : status === 'invalid' ? 'Invalid redirect' : 'Redirect error'}</strong><code title={destination}>{destination || 'No Location header'}</code></div>
   <div className="repeater-redirect-buttons"><button type="button" disabled={busy || !follow} onClick={onFollow}>Follow redirect</button><button type="button" className="subtle" disabled={busy || dropped} onClick={onDrop}>Drop redirect</button></div>
  </div>}
  {message && selectedIndex === undefined && <p role="status">{message}{status === 'limit' && response.redirect_request && !follow ? ' Increase the limit in Tab options to continue.' : ''}</p>}
  {(history.length > 0 || redirect) && <div className="repeater-chain-picker"><label htmlFor={id}>Redirect chain</label><select id={id} aria-label="Redirect chain" value={selectedIndex ?? history.length} onChange={event => { const index = Number(event.target.value); onSelect(index === history.length ? undefined : index) }}>
   {history.map((exchange, index) => <option key={index} value={index}>{index + 1}. {exchange.status_code} · {exchange.request.method} {exchange.request.url}</option>)}
   <option value={history.length}>{history.length + 1}. {response.status_code} · {response.request?.method || ''} {response.url || response.request?.url || sourceUrl} · current</option>
  </select></div>}
  {selected?.request && <details className="repeater-hop-request" onToggle={event => setShowRequest(event.currentTarget.open)}><summary>Sent request</summary>{showRequest && <><button type="button" className="subtle" disabled={busy} onClick={() => onLoadRequest(selected.request)}>Load request</button><HttpMessageView value={serializeRepeaterRequest(selected.request)} label="Sent redirect request" /></>}</details>}
 </section>
}
