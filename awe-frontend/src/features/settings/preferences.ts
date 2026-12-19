import { useSyncExternalStore } from 'react'
import schema from '../../../../awe-desktop/src/settings-schema.json'
import '../../api/desktop'

export { schema }
export const settingsKey = 'awe-settings:v1'
export interface AppSettings {
 version: 1
 appearance: { theme: 'dark'|'light'|'system'|'midnight'|'contrast'; accent: 'blue'|'teal'|'violet'|'amber'|'rose'; uiFont: 'plex'|'system'|'arial'|'serif'; monoFont: 'plex'|'system'|'courier'; uiScale: number; density: 'compact'|'comfortable'; motion: 'system'|'reduce'|'full' }
 editor: { fontSize: number; lineHeight: number; tabSize: number; wrap: boolean; lineNumbers: boolean; lineEndings: boolean; pretty: boolean }
 terminal: { fontSize: number; scrollback: number; cursorBlink: boolean; cursorStyle: 'block'|'bar'|'underline' }
 browser: { startPage: string; defaultSession: string; zoom: number; restoreTabs: boolean; popups: 'tabs'|'block'; downloadMode: 'ask'|'automatic'; downloadDirectory: string; spellcheck: boolean; javascript: boolean; autoplay: 'gesture'|'allow'; userAgent: string; userAgents: string[]; permissions: 'ask'|'deny'; mediaPermission: 'ask'|'deny'; locationPermission: 'ask'|'deny'; notificationPermission: 'ask'|'deny'; clipboardPermission: 'ask'|'deny' }
 workspace: { sidebarCollapsed: boolean; confirmQuit: boolean }
}
export type SettingsSection = Exclude<keyof AppSettings, 'version'>
export interface SettingsField { type: string; default: string|number|boolean|string[]; optional?: boolean; maxItems?: number; choices?: (string|number)[][]; min?: number; max?: number; step?: number; maxLength?: number; label: string; description: string; unit?: string }
export const settingsSchema = schema as Record<SettingsSection, Record<string, SettingsField>>
export function defaultSettings(): AppSettings { return { version: 1, ...Object.fromEntries(Object.entries(schema).map(([section, fields]) => [section, Object.fromEntries(Object.entries(fields).map(([key, field]) => [key, Array.isArray(field.default) ? [...field.default] : field.default]))])) } as AppSettings }
export function validateSettings(value: unknown, partial = false): AppSettings {
 if (!value || typeof value !== 'object' || Array.isArray(value) || (value as AppSettings).version !== 1) throw Error('Unsupported settings file. Expected AWE preferences version 1.')
 const input = value as Record<string, unknown>, result = defaultSettings()
 if (Object.keys(input).some(key => key !== 'version' && !Object.prototype.hasOwnProperty.call(schema, key))) throw Error('Unknown settings section.')
 for (const [section, fields] of Object.entries(settingsSchema)) {
  const group = input[section] as Record<string, unknown> | undefined
  if (partial && group === undefined) continue
  if (!group || typeof group !== 'object' || Array.isArray(group) || Object.keys(group).some(key => !Object.prototype.hasOwnProperty.call(fields, key))) throw Error(`Invalid ${section} settings.`)
  for (const [key, field] of Object.entries(fields)) {
   const entry = group[key]
   if ((partial || field.optional) && entry === undefined) continue
   // eslint-disable-next-line no-control-regex -- HTTP user agents must not contain control characters.
   let valid = field.type === 'user-agent-list' ? Array.isArray(entry) && entry.length <= field.maxItems! && entry.every(agent => typeof agent === 'string' && agent.length > 0 && agent.length <= field.maxLength! && agent.trim() === agent && !/[\x00-\x1f\x7f]/.test(agent)) : field.type === 'boolean' ? typeof entry === 'boolean' : field.type === 'number' ? typeof entry === 'number' && Number.isFinite(entry) && entry >= field.min! && entry <= field.max! && Math.abs((entry - field.min!) / field.step! - Math.round((entry - field.min!) / field.step!)) < 0.00001 : field.choices ? field.choices.some(([choice]) => entry === choice) : typeof entry === 'string' && entry.length <= field.maxLength! && !/[\r\n\0]/.test(entry)
   // eslint-disable-next-line no-control-regex -- Apply the same HTTP constraint to the selected custom value.
   if (valid && section === 'browser' && key === 'userAgent') valid = !/[\x00-\x1f\x7f]/.test(entry as string)
   if (valid && field.type === 'url' && entry !== 'about:blank') { try { const url = new URL(entry as string); valid = ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password } catch { valid = false } }
   if (valid && field.type === 'session') valid = /^[a-zA-Z0-9_-]{1,80}$/.test(entry as string)
   if (valid && field.type === 'path' && entry) valid = /^(\/|[a-z]:[\\/]|\\\\)/i.test(entry as string)
   if (!valid) throw Error(`Invalid setting: ${field.label}.`)
   ;(result[section as SettingsSection] as unknown as Record<string, unknown>)[key] = field.type === 'user-agent-list' ? [...new Set(entry as string[])] : entry
  }
 }
 return result
}
export const uiFonts = { plex: '"IBM Plex Sans", sans-serif', system: 'system-ui, -apple-system, "Segoe UI", sans-serif', arial: 'Arial, "Liberation Sans", sans-serif', serif: 'Georgia, "Times New Roman", serif' }
export const monoFonts = { plex: '"IBM Plex Mono", monospace', system: 'ui-monospace, "Cascadia Code", "SFMono-Regular", Consolas, monospace', courier: '"Courier New", "Liberation Mono", monospace' }
const themes = {
 dark: ['#10151c','#0c1118','#181f29','#1e2a3b','#182330','#1a2b3d','#303d4c','#26323f','#e1e8f2','#9ba9bb','#798ba3','#f38ba8','#a6e3a1','#f9e2af','#cba6f7','#fab387','#36202a','#1b3328','#383121','#31425c'],
 light: ['#f4f7fb','#e9eff7','#ffffff','#eef3f9','#e0e9f5','#d6e6ff','#bfccdb','#d9e2ed','#182438','#53647a','#677b93','#b02145','#146638','#855500','#7243a2','#a04c16','#fce6ed','#e1f4e7','#fff1cf','#c5d9fa'],
 midnight: ['#05070c','#020409','#0b1019','#131e2d','#111d2a','#142c42','#293a50','#182536','#e1eafa','#a0b1ca','#7a8da8','#ff8bab','#9de5ad','#ffe19d','#c9a5ff','#ffbc88','#301321','#0f2c20','#312715','#294363'],
 contrast: ['#000000','#000000','#080808','#141414','#202020','#233545','#c4ccda','#687080','#ffffff','#e1e6ef','#b0bbcf','#ff9ab3','#a9f7a0','#ffeb85','#e1b6ff','#ffc48b','#3b0b1b','#092e10','#352900','#365577'],
}
const tokenNames = ['bg','sidebar','panel','raised','hover','selected','border','border-soft','text','muted','subtle','danger','success','warning','purple','orange','danger-bg','success-bg','warning-bg','selection']
const accents = { blue: ['#8eb9ff','#245cba'], teal: ['#67d8c2','#087c70'], violet: ['#bc9bff','#7444ba'], amber: ['#f4c16b','#825200'], rose: ['#f39fbc','#ad3760'] }
function mixColor(front: string, back: string, amount: number) { return '#' + [1, 3, 5].map(index => Math.round(parseInt(front.slice(index, index + 2), 16) * amount + parseInt(back.slice(index, index + 2), 16) * (1 - amount)).toString(16).padStart(2, '0')).join('') }
export function applySettings(value: AppSettings) {
 if (typeof document === 'undefined') return
 const root = document.documentElement, darkSystem = window.matchMedia?.('(prefers-color-scheme: dark)').matches ?? true
 const theme = value.appearance.theme === 'system' ? darkSystem ? 'dark' : 'light' : value.appearance.theme
 root.dataset.aweTheme = theme; root.dataset.aweDensity = value.appearance.density
 root.dataset.aweMotion = value.appearance.motion === 'system' ? (window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ? 'reduce' : 'full') : value.appearance.motion
 themes[theme].forEach((color, index) => root.style.setProperty(`--awe-${tokenNames[index]}`, color))
 root.style.setProperty('--awe-accent', accents[value.appearance.accent][theme === 'light' ? 1 : 0])
 root.style.setProperty('--awe-accent-text', theme === 'light' ? '#ffffff' : '#08121d')
 root.style.setProperty('--awe-selected', mixColor(accents[value.appearance.accent][theme === 'light' ? 1 : 0], themes[theme][0], .17))
 root.style.setProperty('--awe-selection', mixColor(accents[value.appearance.accent][theme === 'light' ? 1 : 0], themes[theme][0], .30))
 root.style.setProperty('--font-ui', uiFonts[value.appearance.uiFont]); root.style.setProperty('--font-mono', monoFonts[value.appearance.monoFont])
 root.style.setProperty('--editor-font-size', `${value.editor.fontSize}px`); root.style.setProperty('--editor-line-height', String(value.editor.lineHeight))
 root.style.setProperty('--button-height', value.appearance.density === 'comfortable' ? '34px' : '26px')
 root.style.setProperty('--button-padding-block', value.appearance.density === 'comfortable' ? '7px' : '3px')
 root.style.setProperty('--awe-row-padding', value.appearance.density === 'comfortable' ? '11px' : '6px')
 root.style.colorScheme = theme === 'light' ? 'light' : 'dark'
 root.style.setProperty('--awe-ui-scale', String(value.appearance.uiScale / 100))
 root.style.setProperty('--awe-vh', `${window.innerHeight / (value.appearance.uiScale / 100)}px`); root.style.setProperty('--awe-vw', `${window.innerWidth / (value.appearance.uiScale / 100)}px`)
 root.style.setProperty('zoom', String(value.appearance.uiScale / 100))
}
function load(): AppSettings {
 try { const native = window.aweDesktop?.getPreference?.(settingsKey); return validateSettings(native ?? JSON.parse(localStorage.getItem(settingsKey) || 'null'), true) } catch { return defaultSettings() }
}
let current: AppSettings = typeof window === 'undefined' ? defaultSettings() : load()
const listeners = new Set<() => void>()
export const getSettings = () => current
export const interfaceScale = () => current.appearance.uiScale / 100
export function useAppSettings() { return useSyncExternalStore(listener => { listeners.add(listener); return () => listeners.delete(listener) }, getSettings, getSettings) }
function replace(value: AppSettings) { current = value; applySettings(value); listeners.forEach(listener => listener()) }
export async function saveSettings(value: AppSettings) {
 const clean = validateSettings(value)
 if (window.aweDesktop?.saveAppSettings) {
  const result = await window.aweDesktop.saveAppSettings(clean)
  if (!result?.saved) throw Error('The desktop did not acknowledge saving these preferences.')
  try { localStorage.setItem(settingsKey, JSON.stringify(clean)) } catch { /* Native settings have already been saved. */ }
 } else {
  try { localStorage.setItem(settingsKey, JSON.stringify(clean)) } catch { throw Error('Preferences could not be saved. Browser storage may be full or unavailable.') }
 }
 replace(clean)
}
export async function initializeSettings() {
 if (window.aweDesktop?.loadPreferences) { await window.aweDesktop.loadPreferences(); current = load() }
 applySettings(current)
 window.addEventListener('resize', () => applySettings(current))
 window.addEventListener('storage', event => { if (event.key === settingsKey) replace(load()) })
 for (const query of ['(prefers-color-scheme: dark)', '(prefers-reduced-motion: reduce)']) window.matchMedia?.(query).addEventListener('change', () => replace({ ...current }))
}
export function terminalOptions(value = getSettings()) {
 const root = getComputedStyle(document.documentElement)
 return { fontFamily: monoFonts[value.appearance.monoFont], fontSize: value.terminal.fontSize, scrollback: value.terminal.scrollback, cursorBlink: value.terminal.cursorBlink && document.documentElement.dataset.aweMotion !== 'reduce', cursorStyle: value.terminal.cursorStyle, theme: { background: root.getPropertyValue('--awe-bg').trim(), foreground: root.getPropertyValue('--awe-text').trim(), cursor: root.getPropertyValue('--awe-accent').trim(), selectionBackground: root.getPropertyValue('--awe-selection').trim() } }
}
