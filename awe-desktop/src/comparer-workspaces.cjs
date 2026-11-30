const { WorkspaceStore } = require('./workspace-store.cjs')
function validWorkspace(value) {
 return value && value.version === 1 && typeof value.activeId === 'string' && Array.isArray(value.comparisons) && value.comparisons.length > 0 && value.comparisons.length <= 8 && value.comparisons.every(pair => pair && typeof pair.id === 'string' && typeof pair.name === 'string' && pair.options && ['left', 'right'].every(side => pair[side] && typeof pair[side].value === 'string' && pair[side].value.length <= 6 * 1048576 && typeof pair[side].name === 'string' && ['text', 'hex', 'base64'].includes(pair[side].format)))
}
class ComparerWorkspaces extends WorkspaceStore {
 constructor(directory) { super(directory, { prefix: 'awe-comparer:v1:', valid: validWorkspace, label: 'Comparer' }) }
}
function installComparerWorkspaces(ipcMain, directory, trusted) {
 const store = new ComparerWorkspaces(directory)
 ipcMain.handle('awe:comparer:load', (event, key) => { if (!trusted(event)) throw Error('Comparer workspace access denied'); return store.get(key) })
 ipcMain.handle('awe:comparer:save', (event, key, value) => { if (!trusted(event)) throw Error('Comparer workspace access denied'); return store.set(key, value) })
 return store
}
module.exports = { ComparerWorkspaces, installComparerWorkspaces }
