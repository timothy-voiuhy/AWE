const { contextBridge, ipcRenderer } = require('electron')
let preferences = {}
try { if (process.argv.includes('--awe-persisted-preferences')) preferences = ipcRenderer.sendSync('awe:preferences:get') || {} } catch { /* Older development hosts do not provide persisted preferences. */ }
contextBridge.exposeInMainWorld('aweDesktop', Object.freeze({
  getPreference: key => typeof key === 'string' && key.startsWith('awe-sitemap:') ? preferences[key] : undefined,
  setPreference: (key, value) => {
    if (typeof key !== 'string' || !key.startsWith('awe-sitemap:')) return
    preferences[key] = value
    ipcRenderer.send('awe:preferences:set', { key, value })
  },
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
