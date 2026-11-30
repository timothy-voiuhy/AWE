const path = require('node:path')
const owners = new WeakMap(), items = new WeakMap()
let registered = false, nextId = 1

function validateDownload(extension,options,granted) {
  if (!granted?.permissions?.includes('downloads')) throw Error('The extension has not been granted the downloads permission.')
  if (!options || typeof options.url !== 'string') throw Error('A download URL is required.')
  const url = new URL(options.url)
  const extensionOrigin = `chrome-extension://${extension.id}`
  if (!['https:','http:','data:'].includes(url.protocol) && !(url.protocol === 'blob:' && url.pathname.startsWith(extensionOrigin + '/')) && !(url.protocol === 'chrome-extension:' && url.hostname === extension.id)) throw Error('This extension cannot download that URL.')
  if (options.filename !== undefined && typeof options.filename !== 'string') throw Error('Invalid download filename.')
  const filename = options.filename ? path.basename(options.filename.replaceAll('\\','/')) : ''
  if (filename === '.' || filename === '..' || filename.includes('\0')) throw Error('Invalid download filename.')
  return {url:options.url,filename}
}

async function download(state,source,contents,options) {
  const url = new URL(source)
  const extension = url.protocol === 'chrome-extension:' && state.ses.extensions.getExtension(url.hostname)
  if (!extension) throw Error('Only an installed extension in this session can request downloads.')
  const granted = state.bridge.api.permissions.getAll({extension})
  const details = validateDownload(extension,options,granted)
  return new Promise((resolve,reject) => {
    const cleanup = () => { clearTimeout(timer); state.ses.removeListener('will-download',received) }
    const received = (_event,item,sender) => {
      if (item.getURL() !== details.url || (contents && sender !== contents) || items.has(item)) return
      const id = nextId++
      items.set(item,{id,filename:details.filename,extensionId:extension.id})
      cleanup(); resolve(id)
    }
    const timer = setTimeout(() => { cleanup(); reject(Error('The extension download did not start.')) },30000)
    timer.unref()
    state.ses.prependListener('will-download',received)
    try { (contents || state.ses).downloadURL(details.url) }
    catch (error) { cleanup(); reject(error) }
  })
}

function registerExtensionDownloads(state) {
  const {ipcMain} = require('electron')
  owners.set(state.ses,state)
  if (!registered) {
    registered = true
    ipcMain.handle('awe:extension-download',(event,options) => {
      const state = owners.get(event.sender.session)
      if (!state || !event.senderFrame?.url.startsWith('chrome-extension://')) throw Error('Untrusted extension download request.')
      return download(state,event.senderFrame.url,event.sender,options)
    })
  }
  const filePath = path.join(__dirname,'extension-download-preload.cjs')
  state.ses.registerPreloadScript({id:'awe-extension-download-frame',type:'frame',filePath})
  state.ses.registerPreloadScript({id:'awe-extension-download-worker',type:'service-worker',filePath})
  state.ses.serviceWorkers.on('running-status-changed',({runningStatus,versionId}) => {
    if (runningStatus !== 'starting') return
    const worker = state.ses.serviceWorkers.getWorkerFromVersionID(versionId)
    if (worker?.scope.startsWith('chrome-extension://')) worker.ipc.handle('awe:extension-download',(_event,options) => download(state,worker.scope,null,options))
  })
}

const extensionDownloadInfo = item => items.get(item)
module.exports = {registerExtensionDownloads,extensionDownloadInfo,validateDownload}
