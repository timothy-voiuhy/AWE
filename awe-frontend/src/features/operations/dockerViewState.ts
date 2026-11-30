import { useLayoutEffect } from 'react'
import { readStoredValue, writeStoredValue } from '../../hooks/useStoredState'

export function useDockerScroll(tab: string, ready: boolean) {
  useLayoutEffect(() => {
    if (!ready) return
    const key = `awe-docker-scroll:${tab}`
    let position = readStoredValue(key, 0, value => typeof value === 'number' && Number.isFinite(value) && value >= 0)
    let saveFrame = 0
    const save = () => {
      position = window.scrollY
      if (!saveFrame) saveFrame = requestAnimationFrame(() => { writeStoredValue(key, position); saveFrame = 0 })
    }
    const restoreFrame = requestAnimationFrame(() => {
      window.scrollTo({ top: position, behavior: 'instant' })
      position = window.scrollY
      window.addEventListener('scroll', save, { passive: true })
    })
    return () => {
      cancelAnimationFrame(restoreFrame)
      cancelAnimationFrame(saveFrame)
      window.removeEventListener('scroll', save)
      writeStoredValue(key, position)
    }
  }, [tab, ready])
}
