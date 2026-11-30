import type { Attachment } from './client'
import { attachmentFor } from './links'

export const MAX_NOTE_CHARACTERS = 500_000
export const MAX_JSON_BYTES = 20 * 1024 * 1024
export function fitsNote(content: string) {
  return content.length <= MAX_NOTE_CHARACTERS && new TextEncoder().encode(content).length <= 900_000
}

// Validate JSON, but retain original tokens: stringify would round large integers,
// change exponent notation, and discard duplicate object keys in target evidence.
export function prettyJson(source: string): string {
  JSON.parse(source)
  const tokens = source.match(/"(?:\\[\s\S]|[^"\\])*"|[{}[\],:]|[^\s{}[\],:]+/g) || []
  const output: string[] = []
  let depth = 0, length = 0
  const append = (text: string) => {
    length += text.length
    if (length > MAX_JSON_BYTES) throw new Error('Formatted JSON exceeds 20 MiB. Attach the original JSON file instead.')
    output.push(text)
  }
  const newline = () => append('\n' + '  '.repeat(depth))
  tokens.forEach((token, index) => {
    if (token === '{' || token === '[') {
      append(token); depth += 1
      if (tokens[index + 1] !== (token === '{' ? '}' : ']')) newline()
    } else if (token === '}' || token === ']') {
      depth -= 1
      if (tokens[index - 1] !== (token === '}' ? '{' : '[')) newline()
      append(token)
    } else if (token === ',') { append(','); newline() }
    else append(token === ':' ? ': ' : token)
  })
  return output.join('')
}
export function jsonBlock(content: string) {
  const fence = '`'.repeat(Array.from(content.matchAll(/`+/g), match => match[0].length + 1).reduce((maximum, length) => Math.max(maximum, length), 3))
  return `${fence}json\n${content}\n${fence}`
}
export function codeBlockAt(content: string, position: number) {
  const opening = /^([ \t]*)(`{3,}|~{3,})([^\n]*)\n/gm
  let match: RegExpExecArray | null
  while ((match = opening.exec(content))) {
    const from = match.index, bodyFrom = from + match[0].length
    const fence = match[2]
    const close = new RegExp(`^[ \\t]*${fence[0]}{${fence.length},}[ \\t]*(?:\\n|$)`, 'gm')
    close.lastIndex = bodyFrom
    const end = close.exec(content)
    const to = end?.index ?? content.length
    if (position >= from && position < (end ? end.index + end[0].length : to + 1)) return { from: bodyFrom, to, language: match[3].trim().toLowerCase() }
    if (position < from) break
    opening.lastIndex = end ? end.index + end[0].length : content.length
  }
  return undefined
}

/** Resolve a JSON attachment reference, keeping Markdown out of the JSON parser. */
export function jsonAttachmentInSelection(content: string, from: number, to: number, folder: string, attachments: Attachment[]) {
  const references = Array.from(content.matchAll(/!?\[(?:\\.|[^\]\\])*\]\((<[^>\n]+>|[^\s)\n]+)\)/g)).flatMap(match => {
    if (codeBlockAt(content, match.index!)) return []
    const attachment = attachmentFor(match[1].replace(/^<|>$/g, ''), folder, attachments)
    return attachment && /\.json$/i.test(attachment.name) ? [{ from: match.index!, to: match.index! + match[0].length, attachment }] : []
  })
  const selected = references.filter(reference => from === to ? from >= reference.from && from <= reference.to : from < reference.to && to > reference.from)
  const unique = (values: typeof references) => [...new Map(values.map(value => [value.attachment.id, value.attachment])).values()]
  const matches = unique(selected)
  if (matches.length === 1) return matches[0]
  // A single linked JSON document is also unambiguous when the caret is in prose.
  if (!matches.length && from === to && !codeBlockAt(content, from)) {
    const all = unique(references)
    if (all.length === 1) return all[0]
  }
  return undefined
}
