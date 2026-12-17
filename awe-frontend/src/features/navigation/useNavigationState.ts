import { createContext, useCallback, useContext, useRef, useState, type Dispatch, type SetStateAction } from 'react'
import { navigationKey, readNavigationValue, writeNavigationValue } from './navigationStore'

export const NavigationOwner = createContext('')
/** Read the new key synchronously on project changes; save before a navigation can unmount us. */
export function useNavigationState<T>(key: string, fallback: T, valid?: (value: unknown) => boolean): [T, Dispatch<SetStateAction<T>>] {
  const owner = useContext(NavigationOwner), storageKey = navigationKey(owner, key)
  const [record, setRecord] = useState(() => ({ key: storageKey, value: readNavigationValue(storageKey, fallback, valid) }))
  const value = record.key === storageKey ? record.value : readNavigationValue(storageKey, fallback, valid)
  const current = useRef({ key: storageKey, value }); current.current = { key: storageKey, value }
  const setValue = useCallback<Dispatch<SetStateAction<T>>>(update => {
    // A stale async callback must not write another project's view state.
    if (current.current.key !== storageKey) return
    const next = typeof update === 'function' ? (update as (previous: T) => T)(current.current.value) : update
    if (Object.is(next, current.current.value)) return
    current.current = { key: storageKey, value: next }
    writeNavigationValue(storageKey, next)
    setRecord(current.current)
  }, [storageKey])
  return [value, setValue]
}
