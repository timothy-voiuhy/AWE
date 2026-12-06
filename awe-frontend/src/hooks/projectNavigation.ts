export function projectNavigationState(projectId: unknown): { projectId: string }|null {
 return typeof projectId === 'string' && /^[a-zA-Z0-9_-]{1,128}$/.test(projectId) ? { projectId } : null
}
export function readProjectNavigation(state: unknown) {
 return state && typeof state === 'object' ? projectNavigationState((state as { projectId?: unknown }).projectId) : null
}
export function navigationProjectId(pathname: string, state: unknown, rememberedProject?: unknown): string|undefined {
 const project = projectNavigationState(pathname.match(/^\/projects\/([^/]+)/)?.[1])?.projectId
 return project || readProjectNavigation(state)?.projectId || projectNavigationState(rememberedProject)?.projectId
}
