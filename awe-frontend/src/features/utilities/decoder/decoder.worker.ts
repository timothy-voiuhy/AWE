import { detectEncodings, parseInput, runRecipe, type InputFormat, type Step } from './engine'
import { smartDecode, type SearchMode } from './autoDecode'
self.onmessage = async (event: MessageEvent<{ id: number; input: string; format: InputFormat; steps: Step[]; smart?: boolean; mode?: SearchMode; until?: string }>) => {
  const { id, input, format, steps, smart, mode, until } = event.data
  try {
    const suggestions = detectEncodings(parseInput(input, format))
    const decoded = smart ? await smartDecode(input, format, { mode, onProgress: progress => self.postMessage({ id, progress }) }) : null
    const result = decoded?.result || await runRecipe(input, format, steps, until)
    self.postMessage({ id, result, suggestions, steps: decoded?.steps, report: decoded?.report })
  } catch (error) { self.postMessage({ id, result: { bytes: new Uint8Array(), trace: [], error: error instanceof Error ? error.message : 'Invalid input.', milliseconds: 0 }, suggestions: [] }) }
}
