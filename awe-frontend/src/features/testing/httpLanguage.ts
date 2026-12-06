import { HighlightStyle, StreamLanguage, syntaxHighlighting, type StreamParser } from '@codemirror/language'
import { javascript, json } from '@codemirror/legacy-modes/mode/javascript'
import { xml, html } from '@codemirror/legacy-modes/mode/xml'
import { css } from '@codemirror/legacy-modes/mode/css'
import { Tag, tags } from '@lezer/highlight'
import type { BodyFormat } from './httpMessage'

const headerKey = Tag.define(), headerValue = Tag.define(), method = Tag.define(), address = Tag.define(), status = Tag.define()
export const messageHighlighting = syntaxHighlighting(HighlightStyle.define([
  { tag: headerKey, color: 'var(--awe-purple, #cba6f7)', fontWeight: '600', class: 'http-header-name' },
  { tag: headerValue, color: 'var(--awe-success, #a6e3a1)', class: 'http-header-value' },
  { tag: method, color: 'var(--awe-accent, #89b4fa)', fontWeight: '600' },
  { tag: address, color: 'var(--awe-orange, #fab387)' },
  { tag: status, color: 'var(--awe-warning, #f9e2af)', fontWeight: '600' },
  { tag: [tags.string, tags.attributeValue], color: 'var(--awe-success, #a6e3a1)' },
  { tag: [tags.propertyName, tags.attributeName], color: 'var(--awe-accent, #89b4fa)' },
  { tag: [tags.number, tags.bool, tags.null], color: 'var(--awe-orange, #fab387)' },
  { tag: [tags.keyword, tags.tagName], color: 'var(--awe-purple, #cba6f7)' },
  { tag: [tags.comment, tags.meta], color: 'var(--awe-muted, #7f849c)' },
  { tag: [tags.punctuation, tags.bracket], color: 'var(--awe-muted, #94a4bb)' },
  { tag: tags.invalid, color: 'var(--awe-danger, #f38ba8)', textDecoration: 'underline wavy' },
]))

export function messageLanguage(format: BodyFormat, bodyOnly = false) {
  // Legacy stream modes compose well here: the HTTP head has its own tokens,
  // while the selected body lexer keeps multiline strings/comments intact.
  const body: StreamParser<unknown> = format === 'json' ? json : format === 'javascript' ? javascript : format === 'html' ? html : format === 'xml' ? xml : format === 'css' ? css : { token: stream => { stream.skipToEnd(); return null } }
  return StreamLanguage.define({
    name: 'HTTP message',
    startState: (indent: number) => ({ phase: bodyOnly ? 'body' : 'head', first: true, body: body.startState?.(indent) }),
    copyState: state => ({ ...state, body: body.copyState ? body.copyState(state.body) : state.body && { ...(state.body as object) } }),
    blankLine(state, indent) { state.phase = 'body'; body.blankLine?.(state.body, indent) },
    token(stream, state) {
      if (state.phase === 'body') {
        const token = body.token(stream, state.body)
        return token?.split(' ').includes('property') ? 'propertyName' : token
      }
      if (stream.sol()) {
        if (state.first) {
          state.first = false
          if (stream.match(/HTTP\/\S+/)) { state.phase = 'status'; return 'meta' }
          if (stream.match(/[A-Z]+(?=\s)/)) { state.phase = 'url'; return 'httpMethod' }
        }
        if (stream.match(/[!#$%&'*+.^_`|~\w-]+(?=:)/)) return 'httpHeaderKey'
      }
      if (stream.eatSpace()) return null
      if (state.phase === 'status') { state.phase = 'head'; if (stream.match(/\d{3}/)) return 'httpStatus' }
      if (state.phase === 'url') { state.phase = 'head'; stream.eatWhile(/\S/); return 'httpAddress' }
      if (stream.eat(':')) return 'punctuation'
      stream.skipToEnd(); return 'httpHeaderValue'
    },
    tokenTable: { httpHeaderKey: headerKey, httpHeaderValue: headerValue, httpMethod: method, httpAddress: address, httpStatus: status },
  })
}
