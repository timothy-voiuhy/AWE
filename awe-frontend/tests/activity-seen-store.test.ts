import { beforeEach, describe, expect, it, vi } from 'vitest'

beforeEach(() => {
  vi.resetModules()
  vi.stubGlobal('localStorage', {})
})

describe('durable activity acknowledgements', () => {
  it('retains acknowledgements across app instances and isolates users, projects and features', async () => {
    const storage: Record<string, string> = {}
    vi.stubGlobal('localStorage', { getItem: (key: string) => storage[key] ?? null, setItem: (key: string, value: string) => { storage[key] = value } })
    const first = await import('../src/features/navigation/activitySeenStore')
    const key = first.activitySeenKey('alice', 'one', 'websockets')
    first.writeActivitySeen(key, 'connection-one')
    vi.resetModules()
    const restarted = await import('../src/features/navigation/activitySeenStore')
    expect(restarted.readActivitySeen(key)).toBe('connection-one')
    expect(restarted.readActivitySeen(restarted.activitySeenKey('bob', 'one', 'websockets'))).toBeNull()
    expect(restarted.readActivitySeen(restarted.activitySeenKey('alice', 'two', 'websockets'))).toBeNull()
    expect(restarted.readActivitySeen(restarted.activitySeenKey('alice', 'one', 'sse'))).toBeNull()
  })

  it('distinguishes an empty successful baseline from an uninitialized or corrupt record', async () => {
    const storage: Record<string, string> = {}
    vi.stubGlobal('localStorage', { getItem: (key: string) => storage[key] ?? null, setItem: (key: string, value: string) => { storage[key] = value } })
    const { activitySeenKey, readActivitySeen, writeActivitySeen } = await import('../src/features/navigation/activitySeenStore')
    const key = activitySeenKey('alice', 'one', 'static-analysis')
    expect(readActivitySeen(key)).toBeNull()
    writeActivitySeen(key, '')
    expect(readActivitySeen(key)).toBe('')
    storage[key] = '{bad'
    // A damaged persistent record can still use this instance's last valid marker.
    expect(readActivitySeen(key)).toBe('')
    storage[key] = '{"not":"a revision"}'
    expect(readActivitySeen(key)).toBeNull()
  })

  it('continues acknowledging in memory when persistent storage is blocked', async () => {
    vi.stubGlobal('localStorage', { getItem: () => { throw Error('blocked') }, setItem: () => { throw Error('quota') } })
    const { activitySeenKey, readActivitySeen, writeActivitySeen } = await import('../src/features/navigation/activitySeenStore')
    const key = activitySeenKey('alice', 'one', 'sse')
    expect(readActivitySeen(key)).toBeNull()
    writeActivitySeen(key, 'noticed')
    expect(readActivitySeen(key)).toBe('noticed')
  })

  it('notifies local and other-tab subscribers and cleans up subscriptions', async () => {
    const events = new EventTarget()
    vi.stubGlobal('window', events)
    const storage: Record<string, string> = {}
    vi.stubGlobal('localStorage', { getItem: (key: string) => storage[key] ?? null, setItem: (key: string, value: string) => { storage[key] = value } })
    const { activitySeenKey, readActivitySeen, writeActivitySeen, subscribeActivitySeen } = await import('../src/features/navigation/activitySeenStore')
    const key = activitySeenKey('alice', 'one', 'sse'), listener = vi.fn()
    const unsubscribe = subscribeActivitySeen(key, listener)
    writeActivitySeen(key, 'local')
    expect(listener).toHaveBeenCalledTimes(1)
    storage[key] = JSON.stringify('other-tab')
    const event = new Event('storage'); Object.assign(event, { key }); events.dispatchEvent(event)
    expect(listener).toHaveBeenCalledTimes(2)
    expect(readActivitySeen(key)).toBe('other-tab')
    delete storage[key]
    events.dispatchEvent(event)
    expect(readActivitySeen(key)).toBeNull()
    unsubscribe()
    writeActivitySeen(key, 'after-unsubscribe'); events.dispatchEvent(event)
    expect(listener).toHaveBeenCalledTimes(3)
  })

  it('bounds stored markers without deleting unrelated browser preferences', async () => {
    const storage: Record<string, string> = { 'other-preference': 'keep' }
    Object.defineProperties(storage, {
      getItem: { value: (key: string) => storage[key] ?? null },
      setItem: { value: (key: string, value: string) => { storage[key] = value } },
      removeItem: { value: (key: string) => { delete storage[key] } },
    })
    vi.stubGlobal('localStorage', storage)
    const { activitySeenKey, readActivitySeen, writeActivitySeen } = await import('../src/features/navigation/activitySeenStore')
    for (let i = 0; i < 205; i++) writeActivitySeen(activitySeenKey('alice', `project-${i}`, 'sse'), `revision-${i}`)
    expect(Object.keys(storage)).toHaveLength(201)
    expect(storage['other-preference']).toBe('keep')
    expect(readActivitySeen(activitySeenKey('alice', 'project-0', 'sse'))).toBeNull()
    expect(readActivitySeen(activitySeenKey('alice', 'project-204', 'sse'))).toBe('revision-204')
  })
})
