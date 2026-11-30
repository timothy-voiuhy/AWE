const {test} = require('node:test')
const assert = require('node:assert/strict')
const {validateDownload} = require('../src/extension-downloads.cjs')
const extension = {id:'a'.repeat(32)}, granted = {permissions:['downloads']}

test('downloads require a grant and cannot read local files or another extension blob', () => {
  assert.throws(() => validateDownload(extension,{url:'https://example.test/file'},{}),/permission/)
  for (const url of ['file:///etc/passwd','javascript:alert(1)',`blob:chrome-extension://${'b'.repeat(32)}/blob`,`chrome-extension://${'b'.repeat(32)}/file`]) assert.throws(() => validateDownload(extension,{url},granted),/cannot download/)
  const url = `blob:chrome-extension://${extension.id}/blob`
  assert.equal(validateDownload(extension,{url},granted).url,url)
})

test('extension filenames cannot escape the chosen downloads folder', () => {
  const options = {url:'https://example.test/file',filename:'../../outside/export.csv'}
  assert.equal(validateDownload(extension,options,granted).filename,'export.csv')
  assert.equal(validateDownload(extension,{...options,filename:'..\\outside\\export.csv'},granted).filename,'export.csv')
  assert.throws(() => validateDownload(extension,{...options,filename:'..'},granted),/filename/)
  assert.throws(() => validateDownload(extension,{...options,filename:'bad\0.csv'},granted),/filename/)
})
