const { contextBridge, ipcRenderer } = require('electron')
let preferences = {}
try { if (process.argv.includes('--awe-persisted-preferences') && !process.argv.includes('--awe-app-settings')) preferences = ipcRenderer.sendSync('awe:preferences:get') || {} } catch { /* Older development hosts do not provide persisted preferences. */ }
contextBridge.exposeInMainWorld('aweDesktop', Object.freeze({
  supportsModelDrafts: Boolean(typeof process !== 'undefined' && process.argv.includes('--awe-model-drafts')),
  getPreference: key => typeof key === 'string' && (/^awe-(sitemap|models):/.test(key) || key === 'awe-settings:v1') ? preferences[key] : undefined,
  setPreference: (key, value) => {
    if (typeof key !== 'string' || !/^awe-(sitemap|models):/.test(key)) return
    preferences[key] = value
    ipcRenderer.send('awe:preferences:set', { key, value })
  },
  ...(process.argv.includes('--awe-app-settings') ? {
    loadPreferences: async () => { preferences = await ipcRenderer.invoke('awe:preferences:load'); return preferences },
    saveAppSettings: async value => { const result = await ipcRenderer.invoke('awe:settings:save', value); preferences['awe-settings:v1'] = value; return result },
    chooseDownloadDirectory: () => ipcRenderer.invoke('awe:settings:download-directory'),
    clearBrowserPermissions: () => ipcRenderer.invoke('awe:settings:clear-permissions'),
  } : {}),
  ...(process.argv.includes('--awe-decoder-workspaces') ? {
    loadDecoderWorkspace: key => ipcRenderer.invoke('awe:decoder:load', key),
    saveDecoderWorkspace: (key, value) => ipcRenderer.invoke('awe:decoder:save', key, value),
  } : {}),
  ...(process.argv.includes('--awe-comparer-workspaces') ? {
    loadComparerWorkspace: key => ipcRenderer.invoke('awe:comparer:load', key),
    saveComparerWorkspace: (key, value) => ipcRenderer.invoke('awe:comparer:save', key, value),
  } : {}),
  invoke: (operation, payload = {}) => ipcRenderer.invoke('awe:desktop', operation, payload),
  subscribe: callback => {
    const listener = (_event, value) => callback(value)
    ipcRenderer.on('awe:browser-state', listener)
    return () => ipcRenderer.removeListener('awe:browser-state', listener)
  },
}))

// Startup status is receive-only and never exposes runtime credentials.
contextBridge.exposeInMainWorld('aweStartup', Object.freeze({
  subscribe: callback => {
    const listener = (_event, status) => callback(status)
    ipcRenderer.on('awe:startup', listener)
    return () => ipcRenderer.removeListener('awe:startup', listener)
  },
}))
