import { interfaceScale } from '../features/settings/preferences'
import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from 'react'
import { createPortal } from 'react-dom'

export function OptionsMenu({ children, label = 'Page options', floating = false, trigger }: { children: ReactNode; label?: string; floating?: boolean; trigger?: ReactNode }) {
  const ref = useRef<HTMLDetailsElement>(null)
  const panelRef = useRef<HTMLDivElement>(null)
  const [open, setOpen] = useState(false)
  const [position, setPosition] = useState({ top: 0, left: 0 })

  useEffect(() => {
    const closeOutside = (event: PointerEvent) => {
      if (!ref.current?.contains(event.target as Node) && !panelRef.current?.contains(event.target as Node)) ref.current?.removeAttribute('open')
    }
    document.addEventListener('pointerdown', closeOutside)
    return () => document.removeEventListener('pointerdown', closeOutside)
  }, [])

  useLayoutEffect(() => {
    if (!floating || !open) return
    const place = () => {
      const anchor = ref.current?.querySelector('summary')?.getBoundingClientRect()
      const panel = panelRef.current?.getBoundingClientRect()
      if (!anchor || !panel) return
      const below = anchor.bottom + 6
      setPosition({
        left: Math.max(8, Math.min(anchor.right - panel.width, window.innerWidth - panel.width - 8)) / interfaceScale(),
        top: Math.max(8, below + panel.height <= window.innerHeight - 8 ? below : anchor.top - panel.height - 6) / interfaceScale(),
      })
    }
    place()
    window.addEventListener('resize', place)
    window.addEventListener('scroll', place, true)
    return () => { window.removeEventListener('resize', place); window.removeEventListener('scroll', place, true) }
  }, [floating, open])

  const panel = <div ref={panelRef} className={`page-options-panel${floating ? ' page-options-floating' : ''}`} style={floating ? { position: 'fixed', ...position, right: 'auto', zIndex: 1000, maxHeight: 'calc(var(--awe-vh, 100dvh) - 16px)', overflowY: 'auto' } : undefined} onClick={event => {
    const action = (event.target as HTMLElement).closest('button, a')
    if (action && !action.hasAttribute('disabled')) ref.current?.removeAttribute('open')
  }}>{children}</div>

  return <details className="page-options" ref={ref} onToggle={event => setOpen(event.currentTarget.open)} onKeyDown={event => {
    if (event.key === 'Escape') {
      ref.current?.removeAttribute('open')
      ref.current?.querySelector('summary')?.focus()
    }
  }}>
    <summary aria-label={label} title={label}>{trigger || <span aria-hidden="true">⋮</span>}</summary>
    {floating ? open && createPortal(panel, ref.current?.closest('dialog') || document.body) : panel}
  </details>
}
