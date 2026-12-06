import { convertToExcalidrawElements } from '@excalidraw/excalidraw'
import type { ExcalidrawElementSkeleton } from '@excalidraw/excalidraw/data/transform'
import type { ExcalidrawElement } from '@excalidraw/excalidraw/element/types'
import type { AppState, BinaryFiles, LibraryItems } from '@excalidraw/excalidraw/types'
import { emptyScene, type ModelAnnotation, type ModelReference, type ModelScene } from './client'

export const COMPONENTS = [
  { id: 'actor', label: 'Actor', hint: 'User, operator, or external actor', color: '#7048e8' },
  { id: 'service', label: 'Service', hint: 'Application, API, worker, or function', color: '#1971c2' },
  { id: 'datastore', label: 'Data store', hint: 'Database, cache, queue, or file store', color: '#099268' },
  { id: 'external', label: 'External system', hint: 'Provider or integration outside your control', color: '#d9480f' },
  { id: 'boundary', label: 'Trust boundary', hint: 'Group components in a security boundary', color: '#e03131' },
  { id: 'hypothesis', label: 'Hypothesis', hint: 'Capture an assumption or testing question', color: '#e67700' },
] as const
export type ComponentKind = typeof COMPONENTS[number]['id']
export const TEMPLATES = [
  { id: 'blank', label: 'Blank canvas', detail: 'Start with your own mental model.' },
  { id: 'architecture', label: 'System architecture', detail: 'Client, gateway, service, database, and a trust boundary.' },
  { id: 'authentication', label: 'Authentication flow', detail: 'Identity provider, client, session, and protected API.' },
  { id: 'attack-path', label: 'Attack path', detail: 'Entry point, assumptions, sensitive service, and impact.' },
  { id: 'data-flow', label: 'Data flow', detail: 'Sources, processing, storage, and external integrations.' },
]
const identifier = () => globalThis.crypto?.randomUUID?.().replaceAll('-', '') || Math.random().toString(36).slice(2) + Date.now().toString(36)
function component(kind: ComponentKind, label: string, x: number, y: number, id = identifier()): ExcalidrawElementSkeleton {
  const palette = COMPONENTS.find(item => item.id === kind)!
  if (kind === 'boundary') return { type: 'frame', id, name: label, children: [], x, y, width: 570, height: 350, customData: { awe: { component: kind, confidence: 'assumed', status: 'unexplored' } } }
  return { type: kind === 'actor' || kind === 'datastore' ? 'ellipse' : 'rectangle', id, x, y, width: kind === 'hypothesis' ? 240 : 190, height: kind === 'hypothesis' ? 120 : 90, roughness: 0, strokeWidth: 2, strokeColor: palette.color, backgroundColor: kind === 'hypothesis' ? '#fff3bf' : '#edf2ff', fillStyle: 'solid', roundness: { type: 3 }, strokeStyle: kind === 'external' ? 'dashed' : 'solid', label: { text: label, fontFamily: 2, fontSize: 18, strokeColor: '#1f2937' }, customData: { awe: { component: kind, confidence: 'assumed', status: 'unexplored', risk: 'none' } } }
}
export function createComponent(kind: ComponentKind, label: string, x: number, y: number, reference?: ModelReference) {
  const elements = convertToExcalidrawElements([component(kind, label, x, y)], { regenerateIds: false })
  if (reference) return elements.map(element => element.type === 'text' ? element : { ...element, customData: { ...element.customData, awe: { ...(element.customData?.awe || {}), confidence: 'observed', reference } } })
  return elements
}
export function templateScene(template: string): ModelScene {
  if (template === 'blank') return emptyScene()
  const labels = template === 'authentication' ? ['User', 'Client application', 'Identity provider', 'Protected API', 'Session / tokens'] : template === 'attack-path' ? ['External actor', 'Entry point', 'Sensitive service', 'Sensitive data', 'What must be true for this path to work?'] : template === 'data-flow' ? ['Data source', 'Ingress / API', 'Processing worker', 'Data store', 'External integration'] : ['User', 'Web client', 'API gateway', 'Application service', 'Database']
  const skeleton: ExcalidrawElementSkeleton[] = [
    component('actor', labels[0], 60, 170, 'model-actor'),
    component('service', labels[1], 320, 170, 'model-client'),
    component(template === 'authentication' ? 'external' : 'service', labels[2], 580, 170, 'model-gateway'),
    component(template === 'architecture' || template === 'authentication' ? 'service' : 'datastore', labels[3], 840, 170, 'model-data'),
    component(template === 'attack-path' ? 'hypothesis' : template === 'architecture' || template === 'authentication' ? 'datastore' : 'external', labels[4], 580, 390, 'model-integration'),
  ]
  const arrow = (id: string, x: number, y: number, from: string, to: string, label: string): ExcalidrawElementSkeleton => ({ type: 'arrow', id, x, y, width: 70, height: 0, roughness: 0, strokeColor: '#495057', strokeWidth: 2, start: { id: from }, end: { id: to }, label: { text: label, fontFamily: 2, fontSize: 14 } })
  skeleton.push(arrow('flow-one', 255, 215, 'model-actor', 'model-client', template === 'attack-path' ? 'Input' : 'HTTPS'))
  skeleton.push(arrow('flow-two', 515, 215, 'model-client', 'model-gateway', template === 'authentication' ? 'Authenticate' : 'Request'))
  skeleton.push(arrow('flow-three', 775, 215, 'model-gateway', 'model-data', template === 'attack-path' ? 'Access' : 'Read / write'))
  skeleton.push({ type: 'arrow', id: 'flow-four', x: 675, y: 265, width: 0, height: 120, roughness: 0, start: { id: 'model-gateway' }, end: { id: 'model-integration' }, label: { text: template === 'authentication' ? 'Validate token' : 'Integration', fontFamily: 2, fontSize: 14 } })
  skeleton.unshift({ type: 'frame', id: 'model-boundary', name: template === 'authentication' ? 'Authentication boundary' : 'Application trust boundary', x: 545, y: 95, width: 525, height: 470, children: ['model-gateway', 'model-data', 'model-integration'], customData: { awe: { component: 'boundary', confidence: 'assumed', status: 'unexplored' } } })
  return { ...emptyScene(), elements: convertToExcalidrawElements(skeleton, { regenerateIds: false }) }
}
export function sceneFromEditor(elements: readonly ExcalidrawElement[], appState: AppState, files: BinaryFiles, libraryItems: LibraryItems): ModelScene {
  return { elements, files, libraryItems, appState: { viewBackgroundColor: appState.viewBackgroundColor, gridSize: appState.gridSize, scrollX: appState.scrollX, scrollY: appState.scrollY, zoom: appState.zoom } }
}
export function updatedAnnotation(element: ExcalidrawElement, patch: Partial<ModelAnnotation>) {
  const current = element.customData?.awe as ModelAnnotation | undefined
  return { ...element, customData: { ...element.customData, awe: { ...current, ...patch } }, version: element.version + 1, versionNonce: Math.floor(Math.random() * 2147483647), updated: Date.now() }
}
