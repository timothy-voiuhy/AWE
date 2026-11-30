// Window-local shortcuts also work while a native browser tab has focus.
function installWindowShortcuts(contents, window) {
  const handle = (event, input) => {
    if (input.type !== 'keyDown' || input.isAutoRepeat) return
    if (input.key === 'F11') {
      event.preventDefault()
      window.setFullScreen(!window.isFullScreen())
    } else if (input.key === 'F12') {
      event.preventDefault()
      if (contents.isDevToolsOpened()) contents.closeDevTools()
      else contents.openDevTools({ mode: 'detach' })
    }
  }
  contents.on('before-input-event', handle)
  // F12 can close the inspector while its own window has keyboard focus.
  contents.on('devtools-opened', () => contents.devToolsWebContents?.on('before-input-event', handle))
}
module.exports = { installWindowShortcuts }
