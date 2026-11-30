import { useState } from 'react'
import type { NoteInput, PropertyValue } from './client'

function ListField({ label, values, onChange }: { label: string; values: string[]; onChange: (values: string[]) => void }) {
  const [text, setText] = useState(values.join(', '))
  return <label>{label}<input aria-label={label} value={text} placeholder={label === 'Tags' ? 'research, finding/auth' : 'Alternative note names'} onChange={event => setText(event.target.value)} onBlur={() => onChange(text.split(',').map(value => value.trim()).filter(Boolean))} onKeyDown={event => { if (event.key === 'Enter') event.currentTarget.blur() }} /></label>
}
function PropertyField({ name, value, onChange }: { name: string; value: PropertyValue; onChange: (value: PropertyValue) => void }) {
  const text = Array.isArray(value) ? value.join(', ') : String(value ?? '')
  const [draft, setDraft] = useState(text)
  if (typeof value === 'boolean') return <input aria-label={`Property ${name}`} type="checkbox" checked={value} onChange={event => onChange(event.target.checked)} />
  return <input aria-label={`Property ${name}`} value={draft} type={typeof value === 'number' ? 'number' : /^\d{4}-\d{2}-\d{2}$/.test(text) ? 'date' : 'text'} onChange={event => setDraft(event.target.value)} onBlur={() => onChange(typeof value === 'number' ? Number(draft) : Array.isArray(value) ? draft.split(',').map(value => value.trim()).filter(Boolean) : draft)} />
}
export function NoteProperties({ value, onChange }: { value: NoteInput; onChange: (next: NoteInput) => void }) {
  const [name, setName] = useState('')
  const [kind, setKind] = useState('text')
  const [error, setError] = useState('')
  function add() {
    const key = name.trim()
    if (!key || key in value.properties || ['tags', 'aliases'].includes(key)) { setError('Choose a unique property name.'); return }
    const initial = kind === 'number' ? 0 : kind === 'checkbox' ? false : kind === 'list' ? [] : kind === 'date' ? new Date().toLocaleDateString('en-CA') : ''
    onChange({ ...value, properties: { ...value.properties, [key]: initial } }); setName(''); setError('')
  }
  return <div className="note-properties">
    <ListField key={`tags:${value.tags.join(',')}`} label="Tags" values={value.tags} onChange={tags => onChange({ ...value, tags })} />
    <ListField key={`aliases:${value.aliases.join(',')}`} label="Aliases" values={value.aliases} onChange={aliases => onChange({ ...value, aliases })} />
    {Object.entries(value.properties).map(([key, item]) => <div className="note-property-row" key={key}><label>{key}<PropertyField key={JSON.stringify(item)} name={key} value={item} onChange={item => onChange({ ...value, properties: { ...value.properties, [key]: item } })} /></label><button type="button" aria-label={`Remove property ${key}`} onClick={() => { const properties = { ...value.properties }; delete properties[key]; onChange({ ...value, properties }) }}>×</button></div>)}
    <details><summary>Add property</summary><label>Name<input value={name} onChange={event => setName(event.target.value)} aria-label="Property name" /></label><label>Type<select value={kind} onChange={event => setKind(event.target.value)} aria-label="Property type"><option value="text">Text</option><option value="number">Number</option><option value="checkbox">Checkbox</option><option value="date">Date</option><option value="list">List</option></select></label><button type="button" onClick={add}>Add property</button>{error && <p className="error">{error}</p>}</details>
  </div>
}
