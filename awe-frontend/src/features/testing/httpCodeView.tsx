import type { ReactElement } from 'react'
import { HttpMessageView } from './HttpMessageView'

export function createClientId(): string {
  const browserCrypto = globalThis.crypto
  if (typeof browserCrypto?.randomUUID === 'function') return browserCrypto.randomUUID()
  if (typeof browserCrypto?.getRandomValues === 'function') {
    const bytes = new Uint8Array(16)
    browserCrypto.getRandomValues(bytes)
    bytes[6] = (bytes[6] & 0x0f) | 0x40
    bytes[8] = (bytes[8] & 0x3f) | 0x80
    const hex = Array.from(bytes, (value) => value.toString(16).padStart(2, '0')).join('')
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`
  }
  return `awe-${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`
}


export function HighlightedCode({ value, className = '' }: { value: string | ReactElement; className?: string }) {
  return typeof value === 'string' ? <HttpMessageView value={value} className={className} /> : value
}

export function HighlightedEditor({ value, onChange, className = '' }: { value: string; onChange: (value: string) => void; className?: string; spellCheck?: boolean }) {
  return <HttpMessageView value={value} onChange={onChange} className={className} />
}
