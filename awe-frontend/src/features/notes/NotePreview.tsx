import { Children, createContext, isValidElement, useContext, useState, type ReactNode } from 'react'
import ReactMarkdown, { defaultUrlTransform, type Components } from 'react-markdown'
import remarkGfm from 'remark-gfm'
import { JsonAttachmentDialog } from './JsonAttachmentDialog'
import { Link } from 'react-router-dom'
import { notesApi, type Attachment, type Note, type NoteSummary } from './client'
import { attachmentFor, headingId, resolveNote, transformWikilinks } from './links'

const TaskContext = createContext<{ label: string; toggle?: (checked: boolean) => void } | null>(null)
function TaskInput({ type, checked }: { type?: string; checked?: boolean }) {
  const task = useContext(TaskContext)
  return <input type={type} checked={checked} disabled={!task?.toggle} aria-label={task?.label || 'Task'} onChange={event => task?.toggle?.(event.target.checked)} />
}
function decoded(value: string) { try { return decodeURIComponent(value) } catch { return value } }
function textOf(children: ReactNode): string {
  return Children.toArray(children).map(child => typeof child === 'string' || typeof child === 'number' ? String(child) : isValidElement<{ children?: ReactNode }>(child) ? textOf(child.props.children) : '').join('')
}
export function NotePreview({ note, notes, attachments, projectId, onOpen, onMissing, onContentChange }: { note: Note; notes: NoteSummary[]; attachments: Attachment[]; projectId: string; onOpen: (id: string, heading?: string) => void; onMissing: (target: string) => void; onContentChange?: (content: string) => void }) {
  const [jsonAttachment, setJsonAttachment] = useState<Attachment | null>(null)
  const lines = note.content.split('\n')
  const components: Components = {
    input: ({ type, checked }) => <TaskInput type={type} checked={checked} />,
    li: ({ node, children, className }) => {
      const line = (node?.position?.start.line || 0) - 1
      const match = lines[line]?.match(/^\s*(?:>\s*)*(?:[-*+]|\d+[.)])\s+\[[ xX]\]\s*(.*)$/)
      const task = match ? { label: match[1] || 'Task', toggle: onContentChange ? (checked: boolean) => {
        const updated = [...lines]; updated[line] = updated[line].replace(/\[[ xX]\]/, checked ? '[x]' : '[ ]')
        onContentChange(updated.join('\n'))
      } : undefined } : null
      return <TaskContext.Provider value={task}><li className={className}>{children}</li></TaskContext.Provider>
    },
    a: ({ href = '', children }) => {
      const wiki = href.startsWith('#awe-wiki=')
      const target = wiki ? decoded(href.slice(10)) : href
      const attachment = attachmentFor(target, note.folder, attachments)
      if (attachment && /\.json$/i.test(attachment.name)) return <a href={notesApi.attachmentUrl(projectId, attachment)} onClick={event => { event.preventDefault(); setJsonAttachment(attachment) }}>{children}</a>
      if (attachment) return <a href={notesApi.attachmentUrl(projectId, attachment)} target="_blank" rel="noreferrer">{children}</a>
      if (!wiki && /^\/(projects(?:\/|$)|vault(?:\/|$)|database(?:\/|$)|docker(?:\?|$))/.test(href)) return <Link to={href}>{children}</Link>
      if (!wiki && /^(https?:|mailto:|tel:)/i.test(href)) return <a href={href} target="_blank" rel="noopener noreferrer">{children}</a>
      if (!wiki && href.startsWith('#')) return <a href={href} onClick={event => { event.preventDefault(); document.getElementById(headingId(decoded(href.slice(1))))?.scrollIntoView({ block: 'start' }) }}>{children}</a>
      const resolved = target.startsWith('#') ? { note, heading: target.slice(1) } : resolveNote(target, note.folder, notes, !wiki)
      return <a href={href} className={resolved.note ? 'note-internal-link' : 'note-missing-link'} onClick={event => { event.preventDefault(); if (resolved.note) onOpen(resolved.note.id, resolved.heading); else onMissing(target) }}>{children}</a>
    },
    img: ({ src = '', alt = '' }) => {
      const wiki = src.startsWith('#awe-wiki=')
      const target = wiki ? decoded(src.slice(10)) : src
      const attachment = attachmentFor(target, note.folder, attachments)
      if (attachment && attachment.media_type.startsWith('image/')) return <img src={notesApi.attachmentUrl(projectId, attachment)} alt={alt || attachment.name} loading="lazy" />
      if (attachment && /\.json$/i.test(attachment.name)) return <a href={notesApi.attachmentUrl(projectId, attachment)} onClick={event => { event.preventDefault(); setJsonAttachment(attachment) }}>{alt || attachment.name}</a>
      if (attachment) return <a href={notesApi.attachmentUrl(projectId, attachment)} target="_blank" rel="noreferrer">{attachment.name}</a>
      if (wiki) {
        const linked = resolveNote(target, note.folder, notes).note
        return <span className="note-transclusion"><button type="button" onClick={() => linked ? onOpen(linked.id) : onMissing(target)}>{linked?.title || target}</button><span>{linked?.excerpt || 'Linked note'}</span></span>
      }
      return src ? <img src={src} alt={alt} loading="lazy" /> : <span>{alt}</span>
    },
    h1: ({ children }) => <h1 id={headingId(textOf(children))}>{children}</h1>,
    h2: ({ children }) => <h2 id={headingId(textOf(children))}>{children}</h2>,
    h3: ({ children }) => <h3 id={headingId(textOf(children))}>{children}</h3>,
    h4: ({ children }) => <h4 id={headingId(textOf(children))}>{children}</h4>,
  }
  return <><article className="markdown-content notebook-preview" aria-label="Note preview"><ReactMarkdown remarkPlugins={[remarkGfm]} components={components} urlTransform={value => value.startsWith('#awe-wiki=') ? value : defaultUrlTransform(value)}>{transformWikilinks(note.content)}</ReactMarkdown></article>{jsonAttachment && <JsonAttachmentDialog projectId={projectId} attachment={jsonAttachment} onClose={() => setJsonAttachment(null)} />}</>
}
