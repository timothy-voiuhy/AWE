const { WorkspaceStore } = require('./workspace-store.cjs')
function validWorkspace(value) {
  return value && value.version === 1 && typeof value.activeId === 'string' && Array.isArray(value.buffers) && value.buffers.length > 0 && value.buffers.length <= 8 && Array.isArray(value.recipes) && value.recipes.length <= 50 && value.buffers.every(buffer => buffer && typeof buffer.id === 'string' && typeof buffer.name === 'string' && typeof buffer.input === 'string' && ['text', 'hex', 'base64'].includes(buffer.format) && Array.isArray(buffer.steps) && buffer.steps.length <= 32)
}
class DecoderWorkspaces extends WorkspaceStore {
  constructor(directory) { super(directory, { prefix: 'awe-decoder:v1:', valid: validWorkspace, label: 'Decoder' }) }
}
function installDecoderWorkspaces(ipcMain, directory, trusted) {
  const store = new DecoderWorkspaces(directory)
  ipcMain.handle('awe:decoder:load', (event, key) => { if (!trusted(event)) throw Error('Decoder workspace access denied'); return store.get(key) })
  ipcMain.handle('awe:decoder:save', (event, key, value) => { if (!trusted(event)) throw Error('Decoder workspace access denied'); return store.set(key, value) })
  return store
}
module.exports = { DecoderWorkspaces, installDecoderWorkspaces }
