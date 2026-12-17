import { useEffect, useMemo, useState } from 'react'
import { applyCookieEdits, cookieJson, decodedCookieValue, parseCookieJsonEdits, parseMessageCookies, type CookieFields, type CookieInput } from './httpCookies'
import { CookieJsonDialog } from './CookieJsonDialog'

export function CookieBreakdown({ value, input, label, onChange, copy, hidden }: { value: string; input: CookieInput; label: string; onChange?: (value: string) => void; copy: (value: string) => void; hidden: boolean }) {
  const { cookies, error: parseError } = useMemo(() => parseMessageCookies(value, input), [value, input])
  const [draft, setDraft] = useState<{ source: string; edits: Record<number, CookieFields> }>()
  const [filter, setFilter] = useState(''), [error, setError] = useState('')
  const [jsonSource, setJsonSource] = useState<string>()
  useEffect(() => { setDraft(undefined); setJsonSource(undefined); setError('') }, [value])
  const edits = draft?.source === value ? draft.edits : {}
  const dirty = Object.keys(edits).length > 0
  const visible = cookies.filter(cookie => {
    const fields = edits[cookie.id] || cookie
    return [fields.name, fields.value, ...fields.attributes.flatMap(attribute => [attribute.name, attribute.value || ''])].join(' ').toLowerCase().includes(filter.toLowerCase())
  })
  function change(id: number, fields: CookieFields) {
    const next = { ...edits }, original = cookies[id]
    if (fields.name === original.name && fields.value === original.value && JSON.stringify(fields.attributes) === JSON.stringify(original.attributes)) delete next[id]
    else next[id] = fields
    setDraft({ source: value, edits: next }); setError('')
  }
  function apply() {
    try { onChange?.(applyCookieEdits(value, edits, input)); setDraft(undefined); setError('') }
    catch (caught) { setError((caught as Error).message) }
  }
  return <section className="http-cookies" hidden={hidden} aria-label={`${label} cookie breakdown`}>
    <div className="http-cookies-controls">
      <input type="search" aria-label={`${label} filter cookies`} placeholder="Filter cookies or attributes…" value={filter} onChange={event => setFilter(event.target.value)} />
      <span>{visible.length} / {cookies.length} cookies</span>
      <button type="button" disabled={!!parseError} onClick={() => setJsonSource(value)}>JSON</button>
      {onChange && <><button type="button" disabled={!dirty} onClick={apply}>Apply cookie edits</button><button type="button" disabled={!dirty} onClick={() => { setDraft(undefined); setError('') }}>Discard edits</button></>}
    </div>
    {onChange && <p className="http-message-note">{dirty ? 'Cookie edits pending. Apply to update the message headers.' : 'Edit cookie fields, then apply to update the message headers.'}</p>}
    {!onChange && <p className="http-message-note">Captured cookies · read only</p>}
    {cookies.some(cookie => cookie.source === 'Cookie') && <p className="http-message-note">Request cookies contain names and values only. Domain, Path, expiry, and security attributes are available only when captured in Set-Cookie response headers.</p>}
    {(parseError || error) && <p className="http-message-error" role="alert">{parseError || error}</p>}
    {!cookies.length && !parseError && <p className="http-message-note">No Cookie or Set-Cookie headers in this message.</p>}
    {cookies.length > 0 && !visible.length && <p className="http-message-note">No cookies match your filter.</p>}
    {jsonSource === value && <CookieJsonDialog initial={cookieJson(cookies, edits)} editable={!!onChange} copy={async text => { await navigator.clipboard.writeText(text) }} onClose={() => setJsonSource(undefined)} onApply={json => {
      const next = applyCookieEdits(value, parseCookieJsonEdits(json, cookies), input)
      onChange?.(next); setDraft(undefined); setError(''); setJsonSource(undefined)
    }} />}
    {visible.map(cookie => {
      const fields = edits[cookie.id] || cookie, decoded = decodedCookieValue(fields.value)
      const name = `${cookie.source} cookie ${cookie.id + 1}`
      return <article className="http-cookie" aria-label={name} key={cookie.id}>
        <header><strong>{fields.name || '(Unnamed cookie)'}</strong><span>{cookie.source}{edits[cookie.id] ? ' · edited' : ''}</span><button type="button" onClick={() => copy(fields.value)}>Copy value</button></header>
        {cookie.malformed && <p className="http-message-note">Malformed cookie segment. Original text: <code>{cookie.raw}</code></p>}
        <dl>
          <dt>Name</dt><dd>{onChange ? <input aria-label={`${name} name`} value={fields.name} onChange={event => change(cookie.id, { ...fields, name: event.target.value })} /> : <code>{fields.name}</code>}</dd>
          <dt>Value</dt><dd>{onChange ? <textarea aria-label={`${name} value`} rows={2} value={fields.value} onChange={event => change(cookie.id, { ...fields, value: event.target.value })} /> : <code>{fields.value || '(empty)'}</code>}</dd>
          {decoded !== undefined && <><dt>URL-decoded value</dt><dd><code>{decoded}</code></dd></>}
          {fields.attributes.map((attribute, index) => <div className="http-cookie-attribute" key={index}>
            <dt>{onChange ? <input aria-label={`${name} attribute ${index + 1} name`} value={attribute.name} onChange={event => change(cookie.id, { ...fields, attributes: fields.attributes.map((item, i) => i === index ? { ...item, name: event.target.value } : item) })} /> : attribute.name}</dt>
            <dd>{onChange ? <div className="http-cookie-attribute-edit">
              <label><input type="checkbox" aria-label={`${name} attribute ${index + 1} flag`} checked={attribute.value === null} onChange={event => change(cookie.id, { ...fields, attributes: fields.attributes.map((item, i) => i === index ? { ...item, value: event.target.checked ? null : '' } : item) })} />Flag</label>
              {attribute.value !== null && <input aria-label={`${name} attribute ${index + 1} value`} value={attribute.value} onChange={event => change(cookie.id, { ...fields, attributes: fields.attributes.map((item, i) => i === index ? { ...item, value: event.target.value } : item) })} />}
              <button type="button" aria-label={`${name} remove attribute ${index + 1}`} onClick={() => change(cookie.id, { ...fields, attributes: fields.attributes.filter((_, i) => i !== index) })}>Remove</button>
            </div> : <code>{attribute.value === null ? 'Present (flag)' : attribute.value || '(empty)'}</code>}</dd>
          </div>)}
        </dl>
        {cookie.source === 'Set-Cookie' && onChange && <button type="button" onClick={() => change(cookie.id, { ...fields, attributes: [...fields.attributes, { name: '', value: '' }] })}>Add attribute</button>}
      </article>
    })}
  </section>
}
