const {contextBridge,ipcRenderer} = require('electron')

if (contextBridge.executeInMainWorld({func:() => globalThis.location?.protocol === 'chrome-extension:'})) {
  const listeners = {installed:new Set(),startup:new Set()}, pending = new Map()
  ipcRenderer.on('awe:extension-lifecycle', (_event, events) => {
    for (const name of ['installed','startup']) if (name in events) {
      pending.set(name,events[name])
      for (const callback of listeners[name]) callback(events[name])
    }
  })
  contextBridge.exposeInMainWorld('__aweExtensionLifecycle', {
    on(name,callback) { if (!listeners[name]) return; listeners[name].add(callback); if (pending.has(name)) queueMicrotask(() => callback(pending.get(name))) },
    off(name,callback) { listeners[name]?.delete(callback) },
  })
  contextBridge.executeInMainWorld({func:() => {
    const lifecycle = globalThis.__aweExtensionLifecycle
    delete globalThis.__aweExtensionLifecycle
    function event(name,native) {
      const callbacks = new Map()
      return {
        addListener(callback) {
          if (callbacks.has(callback)) return
          let delivered = false
          const once = detail => { if (delivered) return; delivered = true; name === 'startup' ? callback() : callback(detail) }
          callbacks.set(callback,once)
          native?.addListener(once)
          lifecycle.on(name,once)
        },
        removeListener(callback) { const wrapped = callbacks.get(callback); if (wrapped) { native?.removeListener(wrapped); lifecycle.off(name,wrapped); callbacks.delete(callback) } },
        hasListener(callback) { return callbacks.has(callback) },
        hasListeners() { return callbacks.size > 0 },
      }
    }
    chrome.runtime.onInstalled = event('installed',chrome.runtime.onInstalled)
    chrome.runtime.onStartup = event('startup',chrome.runtime.onStartup)
  }})
}
