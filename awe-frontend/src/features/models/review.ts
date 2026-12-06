import type { ExcalidrawElement } from '@excalidraw/excalidraw/element/types'
import { annotation, type ModelInput, type ModelScene } from './client'
export function elementLabel(element: ExcalidrawElement, scene: ModelScene) {
  if (element.type === 'text') return element.text
  if (element.type === 'frame') return element.name || 'Trust boundary'
  const label = scene.elements.find(item => item.type === 'text' && item.containerId === element.id)
  return label?.type === 'text' ? label.text : annotation(element).component || element.type
}
export function reviewElements(scene: ModelScene) { return scene.elements.filter(item => !item.isDeleted && !['text', 'freedraw', 'line', 'arrow'].includes(item.type)) }
export function modelReviewMarkdown(model: ModelInput & { id: string }, project: string) {
  const cell = (value: string) => value.replace(/\|/g, '\\|').replace(/\n/g, ' ').slice(0, 500)
  const rows = reviewElements(model.scene).slice(0, 500).map(element => { const info = annotation(element); return `| ${cell(elementLabel(element, model.scene))} | ${info.confidence || 'assumed'} | ${info.status || 'unexplored'} | ${info.risk || 'none'} | ${cell(info.notes || '')} |` })
  return `# ${model.title}\n\n${model.description}\n\n[Open editable model](/projects/${project}/models?model=${model.id})\n\n## Component review\n\n| Component | Confidence | Testing | Risk | Assumptions / notes |\n| --- | --- | --- | --- | --- |\n${rows.join('\n')}\n\nThis review records the tester's assessment of the model; it is not an automated verification.\n`
}
