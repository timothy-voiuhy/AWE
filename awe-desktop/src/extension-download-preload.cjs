const {contextBridge,ipcRenderer} = require('electron')

if (contextBridge.executeInMainWorld({func:() => globalThis.location?.protocol === 'chrome-extension:'})) {
  contextBridge.exposeInMainWorld('__aweExtensionDownload', {download:options => ipcRenderer.invoke('awe:extension-download',options)})
  contextBridge.executeInMainWorld({func:() => {
    const bridge = globalThis.__aweExtensionDownload
    delete globalThis.__aweExtensionDownload
    chrome.downloads.download = function(options,callback) {
        const result = bridge.download(options)
        if (!callback) return result
        result.then(id => callback(id),error => {
          const previous = chrome.runtime.lastError
          try { chrome.runtime.lastError = {message:error.message}; callback() }
          finally { chrome.runtime.lastError = previous }
        })
    }
  }})
}
