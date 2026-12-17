/** Durable acknowledgement markers, separate from tab-local scroll and selection state. */
const PREFIX = 'awe-nav-activity:v1:'
const LIMIT = 200
const memory = new Map<string, string>()
const listeners = new Map<string, Set<() => void>>()

export function activitySeenKey(owner: string, project: string, feature: string): string {
  return PREFIX + JSON.stringify([owner, project, feature])
}
export function readActivitySeen(key: string): string | null {
  try {
    const raw = localStorage.getItem(key)
    if (raw !== null) {
      const value: unknown = JSON.parse(raw)
      return typeof value === 'string' && value.length <= 8192 ? value : null
    }
  } catch { /* Keep acknowledgements in memory if storage is blocked. */ }
  return memory.get(key) ?? null
}
export function writeActivitySeen(key: string, revision: string) {
  memory.delete(key); memory.set(key, revision)
  while (memory.size > LIMIT) memory.delete(memory.keys().next().value!)
  try {
    localStorage.setItem(key, JSON.stringify(revision))
    const keys = Object.keys(localStorage).filter(item => item.startsWith(PREFIX) && item !== key)
    for (const old of keys.slice(0, Math.max(0, keys.length + 1 - LIMIT))) localStorage.removeItem(old)
  } catch { /* Storage failure must not keep a noticed indicator lit. */ }
  listeners.get(key)?.forEach(listener => listener())
}
export function subscribeActivitySeen(key: string, listener: () => void): () => void {
  const subscribers = listeners.get(key) || new Set<() => void>()
  subscribers.add(listener); listeners.set(key, subscribers)
  const onStorage = (event: StorageEvent) => {
    if (event.key !== null && event.key !== key) return
    memory.delete(key)
    listener()
  }
  window.addEventListener('storage', onStorage)
  return () => {
    subscribers.delete(listener)
    if (!subscribers.size) listeners.delete(key)
    window.removeEventListener('storage', onStorage)
  }
}
