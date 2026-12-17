import { useEffect, useRef } from 'react'

export function BrowserAddressInput({ value, onChange, onRestore, disabled }: {
  value: string; onChange: (value: string) => void; onRestore: () => void; disabled: boolean
}) {
  const input = useRef<HTMLInputElement>(null), selectOnMouseUp = useRef(false)
  useEffect(() => {
    const focus = (event: KeyboardEvent) => {
      if (((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'l') || (event.altKey && event.key.toLowerCase() === 'd')) {
        if (input.current?.disabled) return
        event.preventDefault(); input.current?.focus(); input.current?.select()
      }
    }
    window.addEventListener('keydown', focus)
    return () => window.removeEventListener('keydown', focus)
  }, [])
  return <input ref={input} aria-label="Browser address" placeholder="Search Google or type a URL" autoCapitalize="none" autoCorrect="off" autoComplete="off" spellCheck={false} value={value} disabled={disabled}
    onChange={event => onChange(event.target.value)} onFocus={event => event.currentTarget.select()}
    onMouseDown={event => { selectOnMouseUp.current = document.activeElement !== event.currentTarget }}
    onMouseUp={event => { if (selectOnMouseUp.current) { event.preventDefault(); selectOnMouseUp.current = false } }}
    onKeyDown={event => {
      if (event.nativeEvent.isComposing) { if (event.key === 'Enter') event.preventDefault(); return }
      if (event.key === 'Escape') { event.preventDefault(); onRestore(); event.currentTarget.blur() }
    }} />
}
