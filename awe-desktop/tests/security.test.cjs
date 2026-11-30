const {test} = require('node:test'), assert = require('node:assert/strict')
const {webURL, addressURL, ownedTab, verifyProxyCertificate} = require('../src/security.cjs')
test('address navigation adds a scheme while preserving paths, ports, and explicit URLs', () => {
  const cases = [
    [' example.com/path?q=one#section ', 'https://example.com/path?q=one#section'],
    ['example.com:8080/path','https://example.com:8080/path'],
    ['example.com:80/path','https://example.com:80/path'],
    ['//example.com/path','https://example.com/path'],
    ['localhost:3000/path','http://localhost:3000/path'],
    ['localhost:443/path','http://localhost:443/path'],
    ['app.localhost/path','http://app.localhost/path'],
    ['127.0.0.1:9000/path','http://127.0.0.1:9000/path'],
    ['192.168.1.2','http://192.168.1.2/'],
    ['[::1]:8080/path','http://[::1]:8080/path'],
    ['http://example.com/path','http://example.com/path'],
    ['https://localhost:8443/path','https://localhost:8443/path'],
  ]
  for (const [input,expected] of cases) assert.equal(webURL(addressURL(input)),expected,input)
  for (const input of ['', ' ', 'not a valid host', 'file:///etc/passwd', 'javascript:alert(1)', 'data:text/html,x', 'user:pass@example.com', 'user@example.com']) assert.throws(() => webURL(addressURL(input)),input)
})
test('target URLs cannot invoke local protocols or embed credentials', () => {
  for (const url of ['file:///etc/passwd', 'javascript:alert(1)', 'data:text/html,x', 'http://user:pass@example.com']) assert.throws(() => webURL(url))
  assert.equal(webURL('https://example.com/path'), 'https://example.com/path')
})
test('tab operations enforce project identity', () => {
  const row = {id:'a',project_id:'one'}, tabs = new Map([['a',row]])
  assert.equal(ownedTab(tabs,'one','a'),row)
  assert.throws(() => ownedTab(tabs,'two','a'))
})
test('browser previews cannot capture a tab from another project', async () => {
  const {Tabs} = require('../src/tabs.cjs')
  const tabs = Object.create(Tabs.prototype)
  tabs.rows = new Map([['a',{id:'a',project_id:'one'}]])
  tabs.views = new Map([['a',{webContents:{capturePage:() => assert.fail('Unauthorized capture')}}]])
  await assert.rejects(tabs.capture('two','a'), /Browser tab not found in this project/)
})
test('storage inspection cannot access a tab from another project', async () => {
  const {Tabs} = require('../src/tabs.cjs')
  const tabs = Object.create(Tabs.prototype)
  tabs.rows = new Map([['a',{id:'a',project_id:'one'}]])
  tabs.view = () => assert.fail('Unauthorized storage inspection')
  await assert.rejects(tabs.action('two','a','storage'), /Browser tab not found in this project/)
})
test('extension management cannot access another project or initialize its browser session', async () => {
  const {BrowserExtensions} = require('../src/extensions.cjs')
  const manager = new BrowserExtensions({rows:new Map([['a',{id:'a',project_id:'one'}]]),view:() => assert.fail('Unauthorized extension management')})
  for (const command of ['list','install-store','remove','action']) await assert.rejects(manager.request('two','a',command),/Browser tab not found in this project/)
})
test('malformed and unrelated proxy certificates fail closed', () => {
  assert.equal(verifyProxyCertificate({hostname:'example.com',certificate:{data:'invalid'}},'invalid'),false)
})
test('development startup has no packaging dependency', () => {
  const fs=require('node:fs'),path=require('node:path')
  const pkg=require('../package.json')
  assert.equal(pkg.scripts.dev,'electron .')
  assert.ok(!fs.readFileSync(path.join(__dirname,'../src/runtime.cjs'),'utf8').includes('prepare-runtime'))
  const workflow=fs.readFileSync(path.join(__dirname,'../../.github/workflows/desktop-packaging.yml'),'utf8')
  assert.match(workflow,/workflow_dispatch/); assert.doesNotMatch(workflow,/pull_request|push:/)
})
