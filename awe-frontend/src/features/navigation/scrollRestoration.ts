import { readNavigationValue, writeNavigationValue } from './navigationStore'
export interface ScrollPosition { top: number; left: number }
export type ScrollPositions = Record<string, ScrollPosition>
function validPositions(value: unknown): value is ScrollPositions {
  return !!value && typeof value === 'object' && !Array.isArray(value) && Object.values(value).every(position => position && Number.isFinite(position.top) && position.top >= 0 && Number.isFinite(position.left) && position.left >= 0)
}
const ignored = 'dialog,.cm-editor,.excalidraw,.model-canvas,[data-view-scroll="ignore"]'
function selectorFor(element: HTMLElement, root: HTMLElement): string {
  const parts: string[] = []
  let node: HTMLElement | null = element
  while (node && node !== root) {
    if (node.id) { parts.unshift('#' + CSS.escape(node.id)); break }
    let part = node.tagName.toLowerCase()
    const classes = [...node.classList].filter(name => !/^(selected|active|open|loading|pending|expanded|collapsed|is-.*)$/.test(name))
    if (classes.length) part += classes.map(name => '.' + CSS.escape(name)).join('')
    else {
      const siblings = [...(node.parentElement?.children || [])].filter(sibling => sibling.tagName === node!.tagName)
      if (siblings.length > 1) part += `:nth-of-type(${siblings.indexOf(node) + 1})`
    }
    parts.unshift(part); node = node.parentElement
  }
  return parts.join(' > ')
}
/** Capture nested scroll roots without keeping routes or their network subscriptions mounted. */
export function restoreRouteScroll(root: HTMLElement, storageKey: string, restore = true): () => void {
  const positions = { ...readNavigationValue<ScrollPositions>(storageKey, {}, validPositions) }
  const states = new Map<HTMLElement, { key: string; pending?: ScrollPosition }>()
  let frame = 0, timer = 0, disposed = false
  const keyFor = (element: HTMLElement) => element === root ? 'root' : element === document.scrollingElement ? 'document' : element.dataset.viewScroll !== undefined ? 'view:' + element.dataset.viewScroll : 'selector:' + selectorFor(element, root)
  const save = () => { clearTimeout(timer); writeNavigationValue(storageKey, positions) }
  const remember = (element: HTMLElement) => {
    const state = states.get(element)
    if (!state || state.pending) return
    delete positions[state.key]
    positions[state.key] = { top: element.scrollTop, left: element.scrollLeft }
    const keys = Object.keys(positions)
    for (const key of keys.slice(0, Math.max(0, keys.length - 80))) delete positions[key]
    clearTimeout(timer); timer = window.setTimeout(save, 120)
  }
  function attempt(element: HTMLElement) {
    const state = states.get(element)
    if (!state?.pending || element.dataset.viewReady === 'false' || !element.isConnected) return
    const desired = state.pending
    const maxTop = Math.max(0, element.scrollHeight - element.clientHeight), maxLeft = Math.max(0, element.scrollWidth - element.clientWidth)
    const top = Math.min(desired.top, maxTop), left = Math.min(desired.left, maxLeft)
    if (Math.abs(element.scrollTop - top) > 1 || Math.abs(element.scrollLeft - left) > 1) element.scrollTo({ top, left, behavior: 'instant' })
    if ((maxTop >= desired.top && maxLeft >= desired.left) || element.dataset.viewReady === 'true') {
      state.pending = undefined
      remember(element)
    }
  }
  const sizes = new ResizeObserver(() => schedule())
  function register(element: HTMLElement) {
    if (element.closest(ignored)) return
    const key = keyFor(element), previous = states.get(element)
    if (previous?.key === key) { attempt(element); return }
    // A reused scroll node may now represent a different filter/category/page.
    const desired = restore ? positions[key] || (element === document.scrollingElement ? { top: 0, left: 0 } : undefined) : undefined
    states.set(element, { key, pending: desired || (previous ? { top: 0, left: 0 } : undefined) })
    sizes.observe(element)
    if (element.firstElementChild) sizes.observe(element.firstElementChild)
    attempt(element)
  }
  function scan() {
    frame = 0
    if (disposed) return
    register(root)
    if (document.scrollingElement instanceof HTMLElement) register(document.scrollingElement)
    root.querySelectorAll<HTMLElement>('[data-view-scroll]').forEach(register)
    for (const key of Object.keys(positions)) {
      if (!key.startsWith('selector:')) continue
      try { const element = root.querySelector<HTMLElement>(key.slice(9)); if (element) register(element) } catch { /* Obsolete selectors are optional state. */ }
    }
    for (const [element] of states) if (!element.isConnected) { sizes.unobserve(element); states.delete(element) }
  }
  function schedule() { if (!frame && !disposed) frame = requestAnimationFrame(scan) }
  function scroll(event: Event) {
    const element = event.target === document ? document.scrollingElement : event.target
    if (!(element instanceof HTMLElement) || (element !== document.scrollingElement && !root.contains(element)) || element.closest(ignored)) return
    // A filter's DOM attribute can change before its mutation observer fires.
    register(element); remember(element)
  }
  function interact(event: Event) {
    // User scrolling always wins over a delayed restoration.
    if (event.type === 'keydown' && !['ArrowUp', 'ArrowDown', 'PageUp', 'PageDown', 'Home', 'End', ' '].includes((event as KeyboardEvent).key)) return
    for (const [element, state] of states) {
      if (event.target instanceof Node && (element.contains(event.target) || element === document.scrollingElement)) state.pending = undefined
    }
  }
  const mutations = new MutationObserver(schedule)
  mutations.observe(root, { childList: true, subtree: true, attributes: true, attributeFilter: ['data-view-scroll', 'data-view-ready', 'open'] })
  root.addEventListener('scroll', scroll, true)
  window.addEventListener('scroll', scroll, true)
  for (const type of ['wheel', 'touchstart', 'pointerdown', 'keydown']) root.addEventListener(type, interact, true)
  window.addEventListener('pagehide', save)
  scan()
  return () => {
    for (const [element] of states) if (element.isConnected) remember(element)
    disposed = true; cancelAnimationFrame(frame); clearTimeout(timer); mutations.disconnect(); sizes.disconnect()
    root.removeEventListener('scroll', scroll, true); window.removeEventListener('scroll', scroll, true)
    for (const type of ['wheel', 'touchstart', 'pointerdown', 'keydown']) root.removeEventListener(type, interact, true)
    window.removeEventListener('pagehide', save); save()
  }
}
