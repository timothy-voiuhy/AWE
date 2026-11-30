import type { NoteInput } from './client'
export interface NoteDraft { key: string; baseRevision: string; values: NoteInput; updatedAt: string }
export interface JsonAttachmentDraft { key: string; baseRevision: string; content: string; updatedAt: string }
let database: Promise<IDBDatabase> | undefined
function open() {
  if (!database) database = new Promise((resolve, reject) => {
    const request = indexedDB.open('awe-notebook-recovery', 1)
    request.onupgradeneeded = () => { request.result.createObjectStore('drafts', { keyPath: 'key' }) }
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => { database = undefined; reject(request.error || new Error('Draft recovery storage unavailable')) }
  })
  return database
}
export async function draftOperation<T>(key: string, value?: NoteDraft | JsonAttachmentDraft | null): Promise<T | undefined> {
  const db = await open()
  return new Promise((resolve, reject) => {
    const transaction = db.transaction('drafts', value === undefined ? 'readonly' : 'readwrite')
    const store = transaction.objectStore('drafts')
    const request = value === undefined ? store.get(key) : value === null ? store.delete(key) : store.put(value)
    transaction.oncomplete = () => resolve(request.result as T | undefined)
    transaction.onerror = () => reject(transaction.error || new Error('Could not preserve local note edits'))
    transaction.onabort = () => reject(transaction.error || new Error('Could not preserve local note edits'))
  })
}
