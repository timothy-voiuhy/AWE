import { LAYOUT_TIMEOUT_MS, type LayoutRequest, type LayoutResult } from './graphPerformance'

/** A hard deadline can terminate even a stuck native layout loop. Cancellation
 * also prevents late results from a previous view moving the current graph. */
export function startGraphLayout(request: LayoutRequest, done: (result: LayoutResult) => void, fallback: () => void): () => void {
  let worker: Worker | undefined, timer: ReturnType<typeof setTimeout> | undefined, stopped = false
  const stop = () => { stopped = true; if (timer) clearTimeout(timer); worker?.terminate() }
  const fail = () => { if (stopped) return; stop(); fallback() }
  try {
    worker = new Worker(new URL('./graphLayout.worker.ts', import.meta.url), { type: 'module' })
    worker.onmessage = (event: MessageEvent<LayoutResult>) => {
      if (stopped) return
      if (event.data.error) { fail(); return }
      stop(); done(event.data)
    }
    worker.onerror = fail
    worker.onmessageerror = fail
    timer = setTimeout(fail, LAYOUT_TIMEOUT_MS)
    worker.postMessage(request)
  } catch { fail() }
  return stop
}
