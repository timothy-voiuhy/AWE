import { useContext, useLayoutEffect, useRef, type ReactNode } from 'react'
import { navigationKey, scrollRouteKey } from './navigationStore'
import { NavigationOwner } from './useNavigationState'
import { restoreRouteScroll } from './scrollRestoration'

export function RouteContent({ route, restore = true, children }: { route: string; restore?: boolean; children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null), owner = useContext(NavigationOwner)
  const initialRestore = useRef(restore)
  useLayoutEffect(() => restoreRouteScroll(ref.current!, navigationKey(owner, `scroll:${scrollRouteKey(route)}`), initialRestore.current), [owner, route])
  return <div ref={ref} className="route-content">{children}</div>
}
