import { forwardRef, useEffect, useImperativeHandle, useRef } from 'react'
import { HighlightStyle, syntaxHighlighting } from '@codemirror/language'
import { tags } from '@lezer/highlight'
import { basicSetup } from 'codemirror'
import { EditorView, keymap } from '@codemirror/view'
import { EditorState, Transaction } from '@codemirror/state'
import { indentWithTab, undo, redo } from '@codemirror/commands'
import { markdown } from '@codemirror/lang-markdown'
import { jsonLanguage } from '@codemirror/lang-json'
import { codeBlockAt, fitsNote, jsonBlock, prettyJson } from './json'
import { autocompletion, type CompletionContext } from '@codemirror/autocomplete'
import type { NoteSummary } from './client'

export interface MarkdownEditorHandle { insert: (text: string) => void; format: (before: string, after?: string) => void; focus: () => void; heading: (text: string) => void; undo: () => void; redo: () => void; prettyPrintJson: () => void; selection: () => { from: number; to: number } }
interface Props { value: string; onChange: (value: string) => void; onSave: () => void; notes: NoteSummary[]; onFiles: (files: File[]) => void; onLargeJson: (content: string) => void }
export const MarkdownEditor = forwardRef<MarkdownEditorHandle, Props>(function MarkdownEditor({ value, onChange, onSave, notes, onFiles, onLargeJson }, ref) {
  const host = useRef<HTMLDivElement>(null)
  const editor = useRef<EditorView>()
  const callbacks = useRef({ onChange, onSave, notes, onFiles, onLargeJson }); callbacks.current = { onChange, onSave, notes, onFiles, onLargeJson }
  const initial = useRef(value)
  const replacing = useRef(false)
  function format(before: string, after = '') {
    const view = editor.current; if (!view) return
    const { from, to } = view.state.selection.main
    const selected = view.state.sliceDoc(from, to)
    view.dispatch({ changes: { from, to, insert: before + selected + after }, selection: { anchor: from + before.length, head: from + before.length + selected.length } })
    view.focus()
  }
  function prettyPrintJson() {
    const view = editor.current; if (!view) return
    const content = view.state.doc.toString(), selection = view.state.selection.main
    const block = codeBlockAt(content, selection.from)
    let from = selection.from, to = selection.to
    if (selection.empty) { from = block?.from ?? 0; to = block?.to ?? content.length }
    const formatted = prettyJson(content.slice(from, to).trim())
    const insert = block ? formatted + (selection.empty ? '\n' : '') : jsonBlock(formatted)
    const updated = content.slice(0, from) + insert + content.slice(to)
    if (!fitsNote(updated)) throw new Error('Formatted JSON exceeds the note size limit. Attach it as a JSON file instead.')
    view.dispatch({ changes: { from, to, insert }, selection: { anchor: from + (block ? 0 : insert.indexOf('\n') + 1) } }); view.focus()
  }
  useImperativeHandle(ref, () => ({ prettyPrintJson, selection: () => { const range = editor.current?.state.selection.main; return { from: range?.from ?? 0, to: range?.to ?? 0 } }, insert: text => { const view = editor.current; if (view) { view.dispatch(view.state.replaceSelection(text)); view.focus() } }, format, focus: () => editor.current?.focus(), heading: text => { const view = editor.current; if (!view) return; for (let number = 1; number <= view.state.doc.lines; number += 1) { const line = view.state.doc.line(number); const heading = line.text.match(/^#{1,6}\s+(.+)$/); if (heading?.[1].trim() === text.trim()) { view.dispatch({ selection: { anchor: line.from }, effects: EditorView.scrollIntoView(line.from, { y: 'start' }) }); view.focus(); break } } }, undo: () => { if (editor.current) undo(editor.current) }, redo: () => { if (editor.current) redo(editor.current) } }))
  useEffect(() => {
    const complete = (context: CompletionContext) => {
      const match = context.matchBefore(/\[\[[^\]\n]*/)
      if (!match) return null
      return { from: match.from + 2, options: callbacks.current.notes.filter(note => !note.deleted_at).flatMap(note => {
        const target = note.path.replace(/\.md$/, '')
        const apply = (view: EditorView, _completion: unknown, from: number, to: number) => {
          const closing = view.state.sliceDoc(to, to + 2) === ']]' ? '' : ']]'
          view.dispatch({ changes: { from, to, insert: target + closing }, selection: { anchor: from + target.length + 2 } })
        }
        return [{ label: target, detail: note.folder || 'Note', type: 'text', apply }, ...note.aliases.map(alias => ({ label: alias, detail: target, type: 'text', apply }))]
      }) }
    }
    const view = new EditorView({ parent: host.current!, state: EditorState.create({ doc: initial.current, extensions: [
      keymap.of([{ key: 'Mod-s', run: () => { callbacks.current.onSave(); return true } }, { key: 'Mod-b', run: () => { format('**', '**'); return true } }, { key: 'Mod-i', run: () => { format('*', '*'); return true } }, indentWithTab]),
      basicSetup, markdown({ codeLanguages: info => /^(json|application\/json)$/i.test(info) ? jsonLanguage : null }), syntaxHighlighting(HighlightStyle.define([{ tag: tags.heading, color: 'var(--awe-accent, #cba6f7)', fontWeight: 'bold' }, { tag: tags.strong, color: 'var(--awe-warning, #f2d5a2)', fontWeight: 'bold' }, { tag: tags.emphasis, color: 'var(--awe-accent, #b4befe)', fontStyle: 'italic' }, { tag: [tags.link, tags.url], color: 'var(--awe-accent, #89b4fa)' }, { tag: tags.monospace, color: 'var(--awe-success, #a6e3a1)' }, { tag: tags.quote, color: 'var(--awe-success, #94e2d5)' }, { tag: tags.string, color: 'var(--awe-success, #a6e3a1)' }, { tag: tags.propertyName, color: 'var(--awe-accent, #89b4fa)' }, { tag: tags.number, color: 'var(--awe-warning, #fab387)' }, { tag: [tags.bool, tags.null], color: 'var(--awe-accent, #cba6f7)' }])), autocompletion({ override: [complete] }), EditorView.lineWrapping,
      EditorView.contentAttributes.of({ 'aria-label': 'Note content', role: 'textbox', 'aria-multiline': 'true', spellcheck: 'true' }),
      EditorView.theme({ '&': { color: 'var(--awe-text, #cdd6f4)', backgroundColor: 'var(--awe-bg, #13141c)', height: '100%' }, '.cm-scroller': { fontFamily: 'var(--font-mono, monospace)', fontSize: '13px', lineHeight: '1.8', overflow: 'auto' }, '.cm-content': { padding: '20px 18px', minHeight: '400px' }, '.cm-gutters': { backgroundColor: 'var(--awe-bg, #13141c)', color: 'var(--awe-subtle, #61667f)', border: 'none' }, '&.cm-focused .cm-cursor': { borderLeftColor: 'var(--awe-accent, #cba6f7)' }, '&.cm-focused .cm-selectionBackground, .cm-selectionBackground': { backgroundColor: 'var(--awe-selection, #41415a) !important' }, '.cm-activeLine, .cm-activeLineGutter': { backgroundColor: 'var(--awe-hover, #1d1e2b)' }, '.cm-panels': { backgroundColor: 'var(--awe-raised, #242535)', color: 'var(--awe-text, #cdd6f4)' }, '.cm-tooltip': { backgroundColor: 'var(--awe-raised, #242535)', borderColor: 'var(--awe-border, #45475a)' } }, { dark: true }),
      EditorView.updateListener.of(update => { if (update.docChanged && !replacing.current) callbacks.current.onChange(update.state.doc.toString()) }),
      EditorView.domEventHandlers({ paste: (event, view) => {
        const files = Array.from(event.clipboardData?.files || [])
        if (files.length) { event.preventDefault(); callbacks.current.onFiles(files); return true }
        const source = event.clipboardData?.getData('text/plain')?.trim() || ''
        if (!/^[{[]/.test(source)) return false
        let formatted: string
        try { formatted = prettyJson(source) } catch { return false }
        const content = view.state.doc.toString(), { from, to } = view.state.selection.main
        const block = codeBlockAt(content, from)
        const insert = block ? formatted : `\n\n${jsonBlock(formatted)}\n\n`
        event.preventDefault()
        if (!fitsNote(content.slice(0, from) + insert + content.slice(to))) callbacks.current.onLargeJson(formatted)
        else view.dispatch(view.state.replaceSelection(insert))
        return true
      }, drop: event => { const files = Array.from(event.dataTransfer?.files || []); if (!files.length) return false; event.preventDefault(); callbacks.current.onFiles(files); return true } }),
    ] }) })
    editor.current = view
    return () => { view.destroy(); editor.current = undefined }
  }, [])
  useEffect(() => {
    const view = editor.current
    if (view && view.state.doc.toString() !== value) {
      replacing.current = true
      view.dispatch({ changes: { from: 0, to: view.state.doc.length, insert: value }, annotations: Transaction.addToHistory.of(false) })
      replacing.current = false
    }
  }, [value])
  return <div className="notebook-code-editor" ref={host} />
})
