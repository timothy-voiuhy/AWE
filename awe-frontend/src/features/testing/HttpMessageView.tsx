import { lazy, Suspense } from 'react'
import type { BodyFormat } from './httpMessage'
import './http-message.css'

export interface HttpMessageProps { value: string; onChange?: (value: string) => void; bodyOnly?: boolean; headersOnly?: boolean; contentType?: string; language?: BodyFormat; label?: string; className?: string }
const MessageEditor = lazy(() => import('./HttpMessageEditor'))

export function HttpMessageView(props: HttpMessageProps) {
  return <Suspense fallback={<section className={`http-message ${props.className || ''}`} aria-label={`${props.label || 'HTTP message'} viewer`}><p className="http-message-note" role="status">Loading message viewer…</p></section>}><MessageEditor {...props} /></Suspense>
}
