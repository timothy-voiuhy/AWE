import { useId, useState, type InputHTMLAttributes } from 'react'

type PasswordFieldProps = Omit<InputHTMLAttributes<HTMLInputElement>, 'type'> & {
  label: string
  hint?: string
}

export function PasswordField({ label, hint, id: suppliedId, ...inputProps }: PasswordFieldProps) {
  const generatedId = useId()
  const id = suppliedId || generatedId
  const [visible, setVisible] = useState(false)
  const action = `${visible ? 'Hide' : 'Show'} ${label.toLowerCase()}`
  const description = [inputProps['aria-describedby'], hint ? `${id}-hint` : ''].filter(Boolean).join(' ') || undefined

  return <div className="password-control">
    <label htmlFor={id}>{label}</label>
    <span className="password-field">
      <input {...inputProps} id={id} type={visible ? 'text' : 'password'} aria-describedby={description} />
      <button type="button" aria-label={action} title={action} aria-controls={id} aria-pressed={visible}
        onMouseDown={event => event.preventDefault()} onClick={() => setVisible(value => !value)}>
        {visible ? <svg viewBox="0 0 24 24" aria-hidden="true"><path d="m3 3 18 18" /><path d="M10.6 10.6a2 2 0 0 0 2.8 2.8" /><path d="M9.9 5.1A10.4 10.4 0 0 1 12 5c5.5 0 9 5 9 7a8.7 8.7 0 0 1-2.1 3.2" /><path d="M6.6 6.7C4.3 8.1 3 10.5 3 12c0 2 3.5 7 9 7a10 10 0 0 0 4.1-.9" /></svg>
          : <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2.5 12S6 5 12 5s9.5 7 9.5 7S18 19 12 19s-9.5-7-9.5-7Z" /><circle cx="12" cy="12" r="3" /></svg>}
      </button>
    </span>
    {hint && <small id={`${id}-hint`}>{hint}</small>}
  </div>
}
