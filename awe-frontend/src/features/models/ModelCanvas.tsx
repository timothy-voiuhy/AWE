import { useAppSettings } from '../settings/preferences'
import { forwardRef, useImperativeHandle, useRef } from 'react'
import { useNavigate } from 'react-router-dom'
import { Excalidraw, MainMenu, WelcomeScreen, CaptureUpdateAction, exportToBlob, exportToSvg, serializeAsJSON, restoreElements } from '@excalidraw/excalidraw'
import type { ExcalidrawImperativeAPI, LibraryItems } from '@excalidraw/excalidraw/types'
import type { ExcalidrawElement } from '@excalidraw/excalidraw/element/types'
import '@excalidraw/excalidraw/index.css'
import { annotation, downloadBlob, referencePath, type ModelAnnotation, type ModelReference, type ModelScene } from './client'
import { createComponent, sceneFromEditor, updatedAnnotation, type ComponentKind } from './scene'

export interface CanvasHandle {
  insert: (kind: ComponentKind, label?: string, reference?: ModelReference) => void
  annotate: (patch: Partial<ModelAnnotation>) => void
  select: (id: string) => void
  image: () => Promise<Blob>
  fit: () => void
  export: (format: 'png' | 'svg' | 'excalidraw', title: string) => Promise<void>
}
export const ModelCanvas = forwardRef<CanvasHandle, { project: string; initial: ModelScene; readOnly?: boolean; onChange: (scene: ModelScene) => void; onSelection: (element?: ExcalidrawElement) => void; onError: (message: string) => void }>(function ModelCanvas({ project, initial, readOnly = false, onChange, onSelection, onError }, ref) {
  const navigate = useNavigate()
  useAppSettings()
  const canvasTheme = document.documentElement.dataset.aweTheme === 'light' ? 'light' : 'dark'
  const fingerprint = useRef('')
  const needsFit = useRef(readOnly || !initial.appState.zoom)
  const api = useRef<ExcalidrawImperativeAPI>(), library = useRef<LibraryItems>(initial.libraryItems || [])
  const callbacks = useRef({ onChange, onSelection, onError }); callbacks.current = { onChange, onSelection, onError }
  const initialData = useRef({ ...initial, elements: restoreElements(initial.elements, null), appState: { ...initial.appState, currentItemFontFamily: 2, currentItemRoughness: 0 } })
  function changed() { if (api.current) callbacks.current.onChange(sceneFromEditor(api.current.getSceneElementsIncludingDeleted(), api.current.getAppState(), api.current.getFiles(), library.current)) }
  useImperativeHandle(ref, () => ({
    insert(kind, label, reference) {
      const editor = api.current; if (!editor || readOnly) return
      const state = editor.getAppState()
      const x = (state.width / 2) / state.zoom.value - state.scrollX - 95
      const y = (state.height / 2) / state.zoom.value - state.scrollY - 45
      const inserted = createComponent(kind, label || kind[0].toUpperCase() + kind.slice(1), x, y, reference).map(element => reference && element.type !== 'text' ? { ...element, link: referencePath(project, reference) } : element)
      const root = inserted.find(element => element.type !== 'text') || inserted[0]
      editor.updateScene({ elements: [...editor.getSceneElementsIncludingDeleted(), ...inserted], appState: { selectedElementIds: { [root.id]: true } }, captureUpdate: CaptureUpdateAction.IMMEDIATELY })
    },
    annotate(patch) {
      const editor = api.current; if (!editor || readOnly) return
      const selected = editor.getAppState().selectedElementIds
      editor.updateScene({ elements: editor.getSceneElementsIncludingDeleted().map(element => {
        if (!selected[element.id]) return element
        const next = updatedAnnotation(element, patch)
        return 'reference' in patch ? { ...next, link: patch.reference ? referencePath(project, patch.reference) : null } : next
      }), captureUpdate: CaptureUpdateAction.IMMEDIATELY })
    },
    select(id) {
      const editor = api.current, element = editor?.getSceneElements().find(item => item.id === id)
      if (editor && !id) { editor.updateScene({ appState: { selectedElementIds: {} } }); callbacks.current.onSelection(undefined); return }
      if (editor && element) { editor.updateScene({ appState: { selectedElementIds: { [id]: true } } }); editor.scrollToContent(element, { animate: document.documentElement.dataset.aweMotion !== 'reduce' }) }
    },
    async image() {
      const editor = api.current
      if (!editor || !editor.getSceneElements().length) throw Error('Add something to the canvas before publishing a model image.')
      return exportToBlob({ elements: editor.getSceneElements(), files: editor.getFiles(), appState: { ...editor.getAppState(), exportWithDarkMode: false, exportBackground: true }, mimeType: 'image/png', maxWidthOrHeight: 2048 })
    },
    fit() { api.current?.scrollToContent(undefined, { fitToContent: true, animate: document.documentElement.dataset.aweMotion !== 'reduce' }) },
    async export(format, title) {
      const editor = api.current; if (!editor) return
      const elements = editor.getSceneElements(), files = editor.getFiles(), appState = { ...editor.getAppState(), exportWithDarkMode: false, exportBackground: true }
      if (format === 'excalidraw') { downloadBlob(new Blob([serializeAsJSON(elements, appState, files, 'local')], { type: 'application/json' }), title+'.excalidraw'); return }
      if (!elements.length) throw Error('Add something to the canvas before exporting an image.')
      if (format === 'png') downloadBlob(await exportToBlob({ elements, files, appState, mimeType: 'image/png', maxWidthOrHeight: 4096 }), title+'.png')
      else downloadBlob(new Blob([(await exportToSvg({ elements, files, appState, exportPadding: 24 })).outerHTML], { type: 'image/svg+xml' }), title+'.svg')
    },
  }), [readOnly, project])
  return <div className="model-canvas" aria-label="System modeling canvas"><Excalidraw
    excalidrawAPI={value => { api.current = value }} initialData={initialData.current} theme={canvasTheme} viewModeEnabled={readOnly} handleKeyboardGlobally={false} aiEnabled={false} validateEmbeddable={() => false}
    UIOptions={{ canvasActions: { loadScene: false, saveToActiveFile: false, export: false, saveAsImage: false, toggleTheme: false } }}
    onChange={(elements, state, files) => {
      if (needsFit.current && api.current && state.width > 0 && state.height > 0 && elements.some(item => !item.isDeleted)) {
        needsFit.current = false
        requestAnimationFrame(() => api.current?.scrollToContent(undefined, { fitToContent: true, animate: false }))
        return
      }
      const signature = elements.map(item => `${item.id}:${item.versionNonce}:${item.isDeleted}`).join('|') + JSON.stringify([state.scrollX, state.scrollY, state.zoom.value, state.viewBackgroundColor, state.gridSize, Object.keys(files)])
      if (!readOnly && fingerprint.current !== signature) {
        fingerprint.current = signature
        callbacks.current.onChange(sceneFromEditor(elements, state, files, library.current))
      }
      callbacks.current.onSelection(elements.find(element => state.selectedElementIds[element.id] && !element.isDeleted))
    }}
    onLibraryChange={items => { library.current = items; changed() }}
    onLinkOpen={(element, event) => {
      event.preventDefault()
      const reference = annotation(element).reference
      if (reference) { navigate(referencePath(project, reference)); return }
      const link = element.link || ''
      if (link.startsWith(`/projects/${project}/` ) || link.startsWith(`/projects/${project}?`)) navigate(link)
      else if (/^https?:\/\//i.test(link)) {
        if (window.aweDesktop) void window.aweDesktop.invoke('open-external', { project, url: link }).catch(error => callbacks.current.onError((error as Error).message))
        else window.open(link, '_blank', 'noopener,noreferrer')
      }
    }}>
    <MainMenu><MainMenu.DefaultItems.ClearCanvas /><MainMenu.DefaultItems.ChangeCanvasBackground /><MainMenu.DefaultItems.Help /></MainMenu>
    <WelcomeScreen><WelcomeScreen.Center><WelcomeScreen.Center.Heading>Map the system</WelcomeScreen.Center.Heading><WelcomeScreen.Center.MenuItem onSelect={() => api.current?.setActiveTool({ type: 'rectangle' })}>Draw your first component</WelcomeScreen.Center.MenuItem></WelcomeScreen.Center></WelcomeScreen>
  </Excalidraw></div>
})
