import { compareInputs, type CompareInput, type CompareOptions } from './engine'
self.onmessage = (event: MessageEvent<{ id: number; left: CompareInput; right: CompareInput; options: CompareOptions }>) => {
  try { self.postMessage({ id: event.data.id, result: compareInputs(event.data.left, event.data.right, event.data.options) }) }
  catch (error) { self.postMessage({ id: event.data.id, error: error instanceof Error ? error.message : 'Comparison failed.' }) }
}
