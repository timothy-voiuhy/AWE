import { useEffect, useState } from 'react'
import { navigationProjectId, projectNavigationState } from './projectNavigation'

const storageKey = 'awe-navigation-project:v1'

export function useNavigationProject(pathname: string, state: unknown) {
 const [rememberedProject, setRememberedProject] = useState<string | undefined>(() => {
  try { return projectNavigationState(sessionStorage.getItem(storageKey))?.projectId }
  catch { return undefined }
 })
 const projectId = navigationProjectId(pathname, state, rememberedProject)
 useEffect(() => {
  if (!projectId) return
  setRememberedProject(projectId)
  try { sessionStorage.setItem(storageKey, projectId) } catch { /* Navigation still works without storage. */ }
 }, [projectId])
 function clearProject() {
  setRememberedProject(undefined)
  try { sessionStorage.removeItem(storageKey) } catch { /* Storage may be unavailable. */ }
 }
 return [projectId, clearProject] as const
}
