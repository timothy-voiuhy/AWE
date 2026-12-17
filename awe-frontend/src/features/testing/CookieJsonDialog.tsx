import { useEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'

export function CookieJsonDialog({ initial, editable, onApply, onClose, copy }: { initial: string; editable: boolean; onApply: (value: string) => void; onClose: () => void; copy: (value: string) => Promise<void> }) {
  const dialog = useRef<HTMLDialogElement>(null)
  const [value, setValue] = useState(initial), [editing, setEditing] = useState(false), [error, setError] = useState(''), [notice, setNotice] = useState('')
  useEffect(() => { dialog.current?.showModal() }, [])
  return createPortal(<dialog className="http-cookie-json-dialog" ref={dialog} aria-label="Cookies JSON" onCancel={onClose} onClose={onClose}>
    <header><strong>Cookies JSON</strong><button type="button" aria-label="Close cookies JSON" onClick={onClose}>Close</button></header>
    <p>Each entry contains a cookie name, value, and individual attributes. Flag attributes use <code>null</code>.{editable && ' Keep each id and source unchanged. Apply updates the message headers.'}</p>
    <div className="http-cookie-json-tools"><button type="button" onClick={() => { void copy(value).then(() => setNotice('JSON copied'), () => setError('Clipboard access was denied. Select the JSON and copy it with your keyboard.')) }}>Copy JSON</button>{editable && <button type="button" aria-pressed={editing} onClick={() => setEditing(previous => !previous)}>{editing ? 'View JSON' : 'Edit JSON'}</button>}</div>
    {error && <p className="http-message-error" role="alert">{error}</p>}
    {notice && <p className="http-message-note" role="status">{notice}</p>}
    <textarea aria-label="Cookies JSON content" readOnly={!editing} spellCheck={false} value={value} onChange={event => { setValue(event.target.value); setError(''); setNotice('') }} />
    <footer>{editable && <button type="button" onClick={() => { try { onApply(value) } catch (caught) { setError((caught as Error).message) } }}>Apply JSON</button>}<button type="button" onClick={onClose}>{editable ? 'Cancel' : 'Close'}</button></footer>
  </dialog>, document.body)
}
