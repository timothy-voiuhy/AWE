import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { interfaceScale } from '../features/settings/preferences'

export function ContextMenu({ x, y, anchor, label, children, onClose }: {
  x: number; y: number; anchor: HTMLElement; label: string; children: ReactNode; onClose: (restoreFocus?: boolean) => void
}) {
  const ref = useRef<HTMLDivElement>(null)
  const close = useRef(onClose)
  close.current = onClose
  const [position, setPosition] = useState({ left: 0, top: 0 })
  const items = () => [...(ref.current?.querySelectorAll<HTMLElement>('[role="menuitem"]:not(:disabled):not([aria-disabled="true"])') ?? [])]

  useLayoutEffect(() => {
    const reposition = () => {
      if (!ref.current) return
      const bounds = ref.current.getBoundingClientRect(), scale = interfaceScale()
      setPosition({ left: Math.max(8, Math.min(x, window.innerWidth - bounds.width - 8)) / scale, top: Math.max(8, Math.min(y, window.innerHeight - bounds.height - 8)) / scale })
    }
    reposition()
    const observer = new ResizeObserver(reposition)
    observer.observe(ref.current!)
    items()[0]?.focus({ preventScroll: true })
    return () => observer.disconnect()
  }, [x, y])

  useLayoutEffect(() => {
    if (!ref.current?.contains(document.activeElement)) {
      (ref.current?.querySelector<HTMLElement>('input') || items()[0])?.focus({ preventScroll: true })
    }
  }, [children])

  useEffect(() => {
    const originalAnchor = anchor.getBoundingClientRect()
    const outside = (event: PointerEvent) => {
      if (!ref.current?.contains(event.target as Node) && !anchor.contains(event.target as Node)) close.current()
    }
    const escape = (event: KeyboardEvent) => {
      if (event.key === 'Escape') { event.preventDefault(); close.current(true) }
    }
    const scroll = (event: Event) => {
      if (ref.current?.contains(event.target as Node)) return
      // Revealing the trigger can queue a scroll event before this menu opens.
      // Close only when a subsequent scroll actually moves its anchor.
      const bounds = anchor.getBoundingClientRect()
      if (bounds.x !== originalAnchor.x || bounds.y !== originalAnchor.y) close.current()
    }
    const resize = () => close.current()
    document.addEventListener('pointerdown', outside, true)
    document.addEventListener('keydown', escape)
    window.addEventListener('scroll', scroll, true)
    window.addEventListener('resize', resize)
    return () => {
      document.removeEventListener('pointerdown', outside, true)
      document.removeEventListener('keydown', escape)
      window.removeEventListener('scroll', scroll, true)
      window.removeEventListener('resize', resize)
    }
  }, [anchor])

  return createPortal(<div ref={ref} className="context-menu result-context-menu" role="menu" aria-label={label} style={position} onKeyDown={event => {
    if (event.key === 'Tab') { close.current(true); return }
    if ((event.target as HTMLElement).matches('input,textarea') && !['ArrowDown', 'ArrowUp', 'Escape'].includes(event.key)) return
    if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key)) return
    event.preventDefault()
    const options = items(), current = options.indexOf(document.activeElement as HTMLElement)
    if (!options.length) return
    const index = event.key === 'Home' ? 0 : event.key === 'End' ? options.length - 1 : (current + (event.key === 'ArrowUp' ? -1 : 1) + options.length) % options.length
    options[index]?.focus()
  }}>{children}</div>, document.body)
}
