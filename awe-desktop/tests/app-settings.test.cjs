const { test } = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs'), path = require('node:path'), os = require('node:os'), vm = require('node:vm')
const { EventEmitter } = require('node:events')
const { defaults, validateSettings, readSettings, deniedPermission, SETTINGS_KEY } = require('../src/app-settings.cjs')
const { Preferences, installPreferences } = require('../src/preferences.cjs')
const { Tabs } = require('../src/tabs.cjs')
function temporary(t) { const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'awe-app-settings-')); t.after(() => fs.rmSync(directory, { recursive: true, force: true })); return directory }

test('settings validate, upgrade missing fields, and survive a native restart beside existing view preferences', t => {
 const file = path.join(temporary(t), 'preferences.json'), store = new Preferences(file), settings = defaults()
 settings.appearance.theme = 'light'; settings.browser.defaultSession = 'research'; settings.terminal.scrollback = 20000
 settings.browser.userAgents = ['Research browser/1', 'Research browser/2']; settings.browser.userAgent = settings.browser.userAgents[1]
 store.set('awe-sitemap:alpha:expanded', ['saved']); store.set(SETTINGS_KEY, validateSettings(settings))
 const restored = new Preferences(file).snapshot()
 assert.deepEqual(readSettings(restored), settings); assert.deepEqual(restored['awe-sitemap:alpha:expanded'], ['saved'])
 assert.equal(readSettings({ [SETTINGS_KEY]: { version: 1, appearance: { theme: 'contrast' } } }).appearance.theme, 'contrast')
 assert.equal(readSettings({ [SETTINGS_KEY]: { version: 2 } }).appearance.theme, 'dark')
})

test('large user-agent collections survive disk persistence and older exports retain their selected agent', t => {
 const settings = defaults(), file = path.join(temporary(t), 'preferences.json')
 settings.browser.userAgents = Array.from({ length: 1500 }, (_, index) => `Mozilla/5.0 (AWE test browser ${index}) ${'x'.repeat(80)}`)
 settings.browser.userAgent = settings.browser.userAgents[1499]
 const store = new Preferences(file); store.set(SETTINGS_KEY, validateSettings(settings))
 assert.ok(fs.statSync(file).size > 65536)
 assert.deepEqual(readSettings(new Preferences(file).snapshot()).browser, settings.browser)
 const old = { ...settings, browser: { ...settings.browser } }; delete old.browser.userAgents
 assert.equal(validateSettings(old).browser.userAgent, settings.browser.userAgent)
 assert.deepEqual(validateSettings(old).browser.userAgents, [])
 const normalized = validateSettings({ ...settings, browser: { ...settings.browser, userAgents: ['A', 'A', 'B'] } })
 assert.deepEqual(normalized.browser.userAgents, ['A', 'B']); normalized.browser.userAgents.push('C')
 assert.deepEqual(defaults().browser.userAgents, [])
})

test('invalid values, unknown options, executable URLs, and control characters cannot enter native settings', () => {
 for (const [section, key, value] of [['appearance','theme','invented'], ['appearance','uiScale',0], ['appearance','uiScale',101], ['editor','fontSize',Infinity], ['editor','tabSize',3], ['browser','startPage','javascript:alert(1)'], ['browser','startPage','https://user:pass@example.test'], ['browser','userAgent','bad\nHeader: injected'], ['browser','userAgent','bad\x01agent'], ['browser','userAgents',['bad\nagent']], ['browser','userAgents',[42]], ['browser','userAgents',Array(10001).fill('agent')], ['browser','defaultSession','../outside'], ['browser','downloadDirectory','relative/path'], ['browser','nodeIntegration',true], ['workspace','confirmQuit','yes']]) {
  const settings = defaults(); settings[section][key] = value
  assert.throws(() => validateSettings(settings), undefined, `${section}.${key}`)
 }
 assert.throws(() => validateSettings({ ...defaults(), unknown: {} }))
 assert.throws(() => validateSettings(JSON.parse('{"version":1,"__proto__":{"bad":true}}'), true))
})

test('settings IPC acknowledges durable saves, preserves prior values on disk errors, and rejects untrusted senders', async t => {
 const file = path.join(temporary(t), 'preferences.json'), handlers = new Map(), updates = []
 const store = installPreferences({ on() {}, handle: (name, handler) => handlers.set(name, handler) }, file, event => event.trusted, { onChange: value => updates.push(value) })
 const save = handlers.get('awe:settings:save'), settings = defaults()
 await assert.rejects(save({ trusted: false }, settings), /Untrusted/)
 await save({ trusted: true }, settings)
 const rename = fs.renameSync
 try { fs.renameSync = () => { throw Error('Disk unavailable') }; const next = defaults(); next.appearance.theme = 'light'; await assert.rejects(save({ trusted: true }, next), /Disk unavailable/) } finally { fs.renameSync = rename }
 assert.equal(updates.length, 1); assert.equal(readSettings(store.snapshot()).appearance.theme, 'dark'); assert.equal(readSettings(new Preferences(file).snapshot()).appearance.theme, 'dark')
 assert.throws(() => handlers.get('awe:settings:clear-permissions')({ trusted: false }), /Untrusted/)
})

test('the preload only updates its settings cache after a successful save acknowledgement', async () => {
 const exposed = {}, old = defaults(), next = defaults(); next.appearance.theme = 'light'; let fail = true
 const source = fs.readFileSync(path.join(__dirname, '../src/preload.cjs'), 'utf8')
 const electron = { contextBridge: { exposeInMainWorld: (key, value) => exposed[key] = value }, ipcRenderer: { sendSync: () => { throw Error('New hosts must load preferences asynchronously') }, invoke: async channel => { if (channel === 'awe:preferences:load') return { [SETTINGS_KEY]: old }; if (fail) throw Error('Disk unavailable'); return { saved: true } } } }
 vm.runInNewContext(source, { require: () => electron, process: { argv: ['--awe-persisted-preferences', '--awe-app-settings'] } })
 await exposed.aweDesktop.loadPreferences()
 await assert.rejects(exposed.aweDesktop.saveAppSettings(next), /Disk unavailable/)
 assert.equal(exposed.aweDesktop.getPreference(SETTINGS_KEY).appearance.theme, 'dark')
 fail = false; await exposed.aweDesktop.saveAppSettings(next)
 assert.equal(exposed.aweDesktop.getPreference(SETTINGS_KEY).appearance.theme, 'light')
})

test('browser defaults apply to new tabs and disabling restore retains website profile data', async t => {
 const data = temporary(t), settings = defaults()
 fs.writeFileSync(path.join(data, 'tabs.json'), JSON.stringify([{ id: 'old', project_id: 'alpha', context: 'default' }]))
 fs.mkdirSync(path.join(data, 'browser')); fs.writeFileSync(path.join(data, 'browser', 'retained'), 'website data')
 settings.browser.restoreTabs = false; settings.browser.defaultSession = 'research'; settings.browser.startPage = 'https://example.test/'
 const tabs = new Tabs({ isDestroyed: () => false, webContents: { send() {} } }, { data }, async () => ({}), () => settings)
 assert.equal(tabs.list('alpha').length, 0)
 const row = await tabs.create('alpha')
 assert.equal(row.context, 'research'); assert.equal(row.url, 'https://example.test/'); assert.equal(fs.readFileSync(path.join(data, 'browser', 'retained'), 'utf8'), 'website data')
})

test('browser preferences update existing views and policies override earlier permission grants', t => {
 const settings = defaults(), calls = [], tabs = new Tabs({ isDestroyed: () => false, webContents: { send() {} } }, { data: temporary(t) }, async () => ({}), () => settings)
 tabs.rows.set('tab', { zoomOffset: 1 }); tabs.views.set('tab', { webContents: { isDestroyed: () => false, setZoomFactor: factor => calls.push(['zoom', factor]), setUserAgent: agent => calls.push(['agent', agent]), session: { getUserAgent: () => 'original' } } }); tabs.sessions.set('profile', { setSpellCheckerEnabled: value => calls.push(['spellcheck', value]) })
 settings.browser.zoom = 150; settings.browser.spellcheck = false; settings.browser.userAgent = 'Research browser'
 tabs.applySettings(); assert.deepEqual(calls[0], ['spellcheck', false]); assert.ok(Math.abs(calls[1][1] - 1.8) < 1e-10); assert.deepEqual(calls[2], ['agent', 'Research browser'])
 assert.equal(deniedPermission(settings, 'media'), false); settings.browser.mediaPermission = 'deny'; assert.equal(deniedPermission(settings, 'media'), true); settings.browser.permissions = 'deny'; assert.equal(deniedPermission(settings, 'unknown-permission'), true)
 const grants = new Set(['media:https://example.test']); tabs.permissionGrants.set('profile', grants); tabs.clearPermissionGrants(); assert.equal(grants.size, 0)
})

test('automatic downloads preserve existing files and reserve unique names for simultaneous downloads', t => {
 const data = temporary(t), settings = defaults(); settings.browser.downloadMode = 'automatic'
 const tabs = new Tabs({ isDestroyed: () => false, webContents: { send() {} } }, { data }, async () => ({}), () => settings)
 fs.mkdirSync(path.join(data, 'downloads')); fs.writeFileSync(path.join(data, 'downloads', 'capture.txt'), 'original')
 const make = () => Object.assign(new EventEmitter(), { getFilename: () => 'capture.txt', getURL: () => 'https://example.test/capture.txt', setSavePath(value) { this.destination = value }, getSavePath() { return this.destination } })
 const first = make(), second = make(); tabs.download(first); tabs.download(second)
 assert.equal(path.basename(first.destination), 'capture (1).txt'); assert.equal(path.basename(second.destination), 'capture (2).txt'); assert.equal(fs.readFileSync(path.join(data, 'downloads', 'capture.txt'), 'utf8'), 'original')
 first.emit('done', {}, 'cancelled'); assert.equal(tabs.downloadPaths.has(first.destination), false)
})

test('project user agents stay isolated, override global changes, and support explicit Chromium defaults', async t => {
 const settings = defaults(); settings.browser.userAgent = 'Global/1'
 const overrides = new Map([['alpha','Alpha/1'], ['beta','Beta/1'], ['inherited',null], ['chromium','']])
 const actual = new Map(), tabs = new Tabs({ isDestroyed: () => false, webContents: { send() {} } }, { data: temporary(t) }, async route => ({ browser_user_agent: overrides.get(route.split('/')[2]) }), () => settings)
 for (const project of overrides.keys()) {
  tabs.rows.set(project, { project_id: project })
  tabs.views.set(project, { webContents: { session: { getUserAgent: () => 'Chromium/1' }, isDestroyed: () => false, setZoomFactor() {}, setUserAgent: value => actual.set(project, value) } })
 }
 await Promise.all([...overrides.keys()].map(project => tabs.refreshProjectSettings(project)))
 assert.deepEqual(Object.fromEntries(actual), { alpha: 'Alpha/1', beta: 'Beta/1', inherited: 'Global/1', chromium: 'Chromium/1' })
 settings.browser.userAgent = 'Global/2'; tabs.applySettings()
 assert.deepEqual(Object.fromEntries(actual), { alpha: 'Alpha/1', beta: 'Beta/1', inherited: 'Global/2', chromium: 'Chromium/1' })
 overrides.set('alpha', null); await tabs.refreshProjectSettings('alpha')
 assert.equal(actual.get('alpha'), 'Global/2'); assert.equal(actual.get('beta'), 'Beta/1')
 overrides.set('beta', 'bad\nagent'); await assert.rejects(tabs.refreshProjectSettings('beta'), /Invalid project/)
 assert.equal(actual.get('beta'), 'Beta/1'); assert.equal(tabs.projectUserAgents.get('beta'), 'Beta/1')
})

test('concurrent project preference reads share one request and failures can be retried', async t => {
 let resolve, calls = 0
 const response = new Promise(done => { resolve = done })
 const tabs = new Tabs({ isDestroyed: () => false, webContents: { send() {} } }, { data: temporary(t) }, async () => { calls++; return response })
 const first = tabs.refreshProjectSettings('alpha'), second = tabs.refreshProjectSettings('alpha')
 resolve({ browser_user_agent: 'Alpha/1' }); await Promise.all([first, second]); assert.equal(calls, 1)
 tabs.api = async () => { throw Error('Unavailable') }
 await assert.rejects(tabs.refreshProjectSettings('alpha'), /Unavailable/)
 tabs.api = async () => ({ browser_user_agent: null }); await tabs.refreshProjectSettings('alpha')
 assert.equal(tabs.projectUserAgents.get('alpha'), null)
})
