import { useEffect, useState, type Dispatch, type SetStateAction } from 'react'

export function readStoredValue<T>(key: string | undefined, fallback: T, valid?: (value: unknown) => boolean): T {
  if (!key) return fallback
  try {
    const persisted = typeof window !== 'undefined' && /^awe-(sitemap|models):/.test(key) ? window.aweDesktop?.getPreference?.(key) : undefined
    let value: unknown = persisted
    if (persisted === undefined) {
      const raw = localStorage.getItem(key)
      if (raw === null) return fallback
      value = JSON.parse(raw)
    }
    return (valid ? valid(value) : typeof value === typeof fallback) ? value as T : fallback
  } catch { return fallback }
}

export function writeStoredValue(key: string, value: unknown) {
  try { if (typeof window !== 'undefined' && /^awe-(sitemap|models):/.test(key)) window.aweDesktop?.setPreference?.(key, value) } catch { /* Web deployments use browser storage below. */ }
  try { localStorage.setItem(key, JSON.stringify(value)) } catch { /* View preferences are optional. */ }
}

export function useStoredState<T>(key: string | undefined, fallback: T, valid?: (value: unknown) => boolean): [T, Dispatch<SetStateAction<T>>] {
  const [value, setValue] = useState<T>(() => readStoredValue(key, fallback, valid))
  useEffect(() => { if (key) writeStoredValue(key, value) }, [key, value])
  return [value, setValue]
}
