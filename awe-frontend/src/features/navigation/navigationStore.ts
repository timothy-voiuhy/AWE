/** Tab-local navigation memory. Records contain view settings and IDs, never response bodies. */
const PREFIX = 'awe-navigation:v1:'
const LIMIT = 200
const memory = new Map<string, unknown>()
export function navigationKey(owner: string, key: string): string { return PREFIX + JSON.stringify([owner, key]) }
export function readNavigationValue<T>(key: string, fallback: T, valid?: (value: unknown) => boolean): T {
  let value = memory.get(key)
  if (!memory.has(key)) {
    try { const raw = sessionStorage.getItem(key); if (raw !== null) value = JSON.parse(raw) } catch { /* Memory works without browser storage. */ }
  }
  const accepted = value !== undefined && (valid ? valid(value) : typeof value === typeof fallback)
  const result = accepted ? value as T : fallback
  memory.delete(key); memory.set(key, result)
  while (memory.size > LIMIT) memory.delete(memory.keys().next().value!)
  return result
}
export function writeNavigationValue(key: string, value: unknown) {
  memory.delete(key); memory.set(key, value)
  while (memory.size > LIMIT) memory.delete(memory.keys().next().value!)
  try {
    sessionStorage.setItem(key, JSON.stringify(value))
    const keys = Object.keys(sessionStorage).filter(item => item.startsWith(PREFIX))
    for (const old of keys.filter(item => item !== key).slice(0, Math.max(0, keys.length - LIMIT))) sessionStorage.removeItem(old)
  } catch { /* Storage quotas/private mode must not break navigation. */ }
}
export function validStringArray(value: unknown): value is string[] { return Array.isArray(value) && value.every(item => typeof item === 'string') }

export function scrollRouteKey(pathname: string): string {
  // The history rail belongs to the workspace, rather than a single inspected run.
  return pathname.replace(/^(\/projects\/[^/]+\/runs)\/[^/]+$/, '$1')
}
