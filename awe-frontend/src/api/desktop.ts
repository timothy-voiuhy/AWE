import type { BrowserSession } from './client'
export interface DesktopBridge {
  loadPreferences?: () => Promise<Record<string, unknown>>
  saveAppSettings?: (value: unknown) => Promise<{ saved: boolean }>
  chooseDownloadDirectory?: () => Promise<string | null>
  clearBrowserPermissions?: () => Promise<{ cleared: boolean }>
  supportsModelDrafts?: boolean
  loadComparerWorkspace?: (key: string) => Promise<unknown>
  saveComparerWorkspace?: (key: string, value: unknown) => Promise<{ saved: boolean }>
  loadDecoderWorkspace?: (key: string) => Promise<unknown>
  saveDecoderWorkspace?: (key: string, value: unknown) => Promise<{ saved: boolean }>
  getPreference?: (key: string) => unknown
  setPreference?: (key: string, value: unknown) => void
  invoke<T = unknown>(operation: string, payload?: Record<string, unknown>): Promise<T>
  subscribe(callback: (state: unknown) => void): () => void
}
declare global { interface Window { aweDesktop?: DesktopBridge } }
export const desktop = () => window.aweDesktop
export function browserRequest<T>(operation: string, payload: Record<string, unknown>) {
  return window.aweDesktop!.invoke<T>(operation, payload)
}
export type DesktopTab = BrowserSession & { context: string; routing_mode?:'direct'|'tor'; zoomOffset?: number; active?: boolean; loading?: boolean; error?: string; in_scope?: boolean; can_go_back?: boolean; can_go_forward?: boolean }
export interface DesktopExtension {
  id: string
  name: string
  version: string
  source: 'store' | 'unpacked' | 'archive'
  enabled: boolean
  loaded: boolean
  pinned: boolean
  icon: string
  error: string
  hasAction: boolean
  hasOptions: boolean
  permissions: string[]
  title: string
  badge: string
}
export interface DesktopExtensionState { context: string; error: string; extensions: DesktopExtension[] }
