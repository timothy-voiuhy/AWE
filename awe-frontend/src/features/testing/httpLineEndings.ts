import { Decoration, ViewPlugin, WidgetType, type DecorationSet, type EditorView, type ViewUpdate } from '@codemirror/view'

// Mixed messages commonly have CRLF headers and LF bodies. Keep their CRs in
// the document so editing or copying never normalizes the body accidentally.
export function messageLineSeparator(value: string) {
  return value.includes('\r\n') && !value.replaceAll('\r\n', '').includes('\n') ? '\r\n' : '\n'
}

class LineEnding extends WidgetType {
  constructor(readonly ending: string) { super() }
  eq(other: LineEnding) { return this.ending === other.ending }
  toDOM() {
    const span = document.createElement('span')
    span.className = 'http-line-ending'
    span.textContent = this.ending === '\r\n' ? '\\r\\n' : '\\n'
    span.title = this.ending === '\r\n' ? 'CRLF' : 'LF'
    span.setAttribute('aria-hidden', 'true')
    span.contentEditable = 'false'
    return span
  }
}

function markers(view: EditorView, visible: boolean): DecorationSet {
  const ranges = [], seen = new Set<number>()
  for (const { from, to } of view.visibleRanges) {
    for (let line = view.state.doc.lineAt(from); line.from <= to;) {
      if (!seen.has(line.number) && line.number < view.state.doc.lines) {
        seen.add(line.number)
        const trailingCR = view.state.lineBreak === '\n' && line.text.endsWith('\r')
        const widget = visible ? new LineEnding(trailingCR ? '\r\n' : view.state.lineBreak) : undefined
        if (trailingCR) ranges.push(Decoration.replace({ widget }).range(line.to - 1, line.to))
        else if (widget) ranges.push(Decoration.widget({ widget, side: 1 }).range(line.to))
      }
      if (line.number === view.state.doc.lines) break
      line = view.state.doc.line(line.number + 1)
    }
  }
  return Decoration.set(ranges, true)
}

export function lineEndingMarkers(visible: boolean) {
  return ViewPlugin.fromClass(class {
    decorations: DecorationSet
    constructor(view: EditorView) { this.decorations = markers(view, visible) }
    update(update: ViewUpdate) { if (update.docChanged || update.viewportChanged) this.decorations = markers(update.view, visible) }
  }, { decorations: plugin => plugin.decorations })
}
