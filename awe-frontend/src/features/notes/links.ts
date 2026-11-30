import type { Attachment, NoteSummary } from './client'
export function normalizePath(value: string) {
  const parts: string[] = []
  for (const part of value.split('/')) { if (part === '..') parts.pop(); else if (part && part !== '.') parts.push(part) }
  return parts.join('/')
}
export function resolveNote(target: string, sourceFolder: string, notes: NoteSummary[], markdown = false) {
  let decoded: string
  try { decoded = decodeURIComponent(target) } catch { decoded = target }
  const [raw, ...parts] = decoded.split('#')
  const name = raw.replace(/\.md$/i, '')
  const heading = parts.join('#')
  const active = notes.filter(note => !note.deleted_at)
  const path = (note: NoteSummary) => note.path.replace(/\.md$/i, '').toLocaleLowerCase()
  const candidates = markdown ? [normalizePath(`${sourceFolder}/${name}`), name] : [name, normalizePath(`${sourceFolder}/${name}`)]
  for (const candidate of candidates) {
    const match = active.find(note => path(note) === candidate.toLocaleLowerCase())
    if (match) return { note: match, heading }
  }
  const matches = active.filter(note => [note.title, ...note.aliases].some(alias => alias.toLocaleLowerCase() === name.toLocaleLowerCase()))
  return { note: matches.length === 1 ? matches[0] : undefined, heading }
}
export function relativePath(target: string, folder: string) {
  const source = folder.split('/').filter(Boolean), destination = target.split('/')
  while (source.length && source[0] === destination[0]) { source.shift(); destination.shift() }
  return [...source.map(() => '..'), ...destination].join('/')
}
export function attachmentFor(href: string, folder: string, attachments: Attachment[]) {
  let value: string
  try { value = decodeURIComponent(href) } catch { value = href }
  const path = normalizePath(`${folder}/${value}`)
  return attachments.find(item => item.path === path || item.path === value)
}
export const headingId = (value: string) => value.trim().toLocaleLowerCase().replace(/[^\p{L}\p{N}\s_-]/gu, '').replace(/\s+/g, '-')
export function transformWikilinks(source: string) {
  let fence = ''
  return source.split('\n').map(line => {
    const boundary = line.match(/^[ \t]*(`{3,}|~{3,})/)
    if (boundary) {
      if (!fence) fence = boundary[1]
      else if (boundary[1][0] === fence[0] && boundary[1].length >= fence.length) fence = ''
      return line
    }
    if (fence) return line
    return line.split(/(`+[^`]*`+)/g).map((part, index) => index % 2 ? part : part.replace(/(!?)\[\[([^\]\n]+)\]\]/g, (_match, embed: string, raw: string) => {
      const [target, label] = raw.split('|', 2)
      const text = (label || target).replace(/[[\]\\]/g, '\\$&')
      return `${embed}[${text}](#awe-wiki=${encodeURIComponent(target)})`
    })).join('')
  }).join('\n')
}

export function markdownHeadings(source: string) {
  let fence = ''
  const result: Array<{ text: string; level: number }> = []
  for (const line of source.split('\n')) {
    const boundary = line.match(/^[ \t]*(`{3,}|~{3,})/)
    if (boundary) { if (!fence) fence = boundary[1]; else if (boundary[1][0] === fence[0] && boundary[1].length >= fence.length) fence = ''; continue }
    const heading = !fence && line.match(/^(#{1,4})\s+(.+)$/)
    if (heading) result.push({ text: heading[2], level: heading[1].length })
  }
  return result
}
