import type { ModelInput } from './client'
export interface ModelDraft { project: string; id: string; values: ModelInput; baseRevision: string; updatedAt: string }
let database: Promise<IDBDatabase> | undefined
function open() {
  if (!database) database = new Promise((resolve, reject) => {
    const request = indexedDB.open('awe-model-recovery', 1)
    request.onupgradeneeded = () => request.result.createObjectStore('drafts')
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => { database = undefined; reject(request.error) }
  })
  return database
}
async function operation(project: string, id: string, value?: ModelDraft | null): Promise<ModelDraft | undefined> {
  if (window.aweDesktop?.supportsModelDrafts) return window.aweDesktop.invoke('model-draft', { project, id, action: value === undefined ? 'get' : value === null ? 'delete' : 'set', draft: value })
  const db = await open()
  return new Promise((resolve, reject) => {
    const transaction = db.transaction('drafts', value === undefined ? 'readonly' : 'readwrite')
    const store = transaction.objectStore('drafts'), key = `${project}:${id}`
    const request = value === undefined ? store.get(key) : value === null ? store.delete(key) : store.put(value, key)
    transaction.oncomplete = () => resolve(request.result as ModelDraft | undefined)
    transaction.onerror = transaction.onabort = () => reject(transaction.error || Error('Recovery storage is unavailable'))
  })
}

const queues = new Map<string, Promise<unknown>>()
export function modelDraft(project: string, id: string, value?: ModelDraft | null): Promise<ModelDraft | undefined> {
  const key = `${project}:${id}`
  const next = (queues.get(key) || Promise.resolve()).catch(() => {}).then(() => operation(project, id, value))
  queues.set(key, next)
  return next.finally(() => { if (queues.get(key) === next) queues.delete(key) })
}
