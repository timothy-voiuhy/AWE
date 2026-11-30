async function openStorageInspector(contents, context = 'default') {
  const options = {mode:'detach', title:`Session storage · ${context}`}
  if (contents.isDevToolsOpened()) contents.openDevTools(options)
  else await new Promise((resolve, reject) => {
    const cleanup = () => {
      contents.removeListener('devtools-opened', opened)
      contents.removeListener('devtools-closed', closed)
      contents.removeListener('destroyed', closed)
    }
    const opened = () => { cleanup(); resolve() }
    const closed = () => { cleanup(); reject(Error('The browser tab or storage inspector was closed.')) }
    contents.once('devtools-opened', opened)
    contents.once('devtools-closed', closed)
    contents.once('destroyed', closed)
    try { contents.openDevTools(options) } catch (error) { cleanup(); reject(error) }
  })
  const inspector = contents.devToolsWebContents
  if (!inspector || inspector.isDestroyed()) throw Error('The storage inspector was closed.')
  // Chromium's Application panel edits the inspected tab's actual storage,
  // including HttpOnly cookies, IndexedDB, caches, and tab-local sessionStorage.
  await inspector.executeJavaScript("DevToolsAPI.showPanel('resources')")
  if (!inspector.isDestroyed()) inspector.focus()
}

module.exports = {openStorageInspector}
