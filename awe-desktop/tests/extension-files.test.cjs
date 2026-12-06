const {test} = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs'), os = require('node:os'), path = require('node:path')
const {generateKeyPairSync,sign,createHash} = require('node:crypto')
const AdmZip = require('adm-zip')
const {storeId,resourcePath,copyDirectory,unpackArchive,manifestAt} = require('../src/extension-files.cjs')
const manifest = {manifest_version:3,name:'Fixture',version:'1.0.0'}
function directory(t) { const root = fs.mkdtempSync(path.join(os.tmpdir(),'awe-extension-files-')); t.after(() => fs.rmSync(root,{recursive:true,force:true})); return root }
function zip() { const zip = new AdmZip(); zip.addFile('manifest.json',Buffer.from(JSON.stringify(manifest))); zip.addFile('safe.txt',Buffer.from('fixture')); return zip.toBuffer() }

test('only Chrome Web Store links or extension IDs are accepted', () => {
  const id = 'gppongmhjkpfnbhagpmjfkannfbllamg'
  assert.equal(storeId(id),id)
  assert.equal(storeId(`https://chromewebstore.google.com/detail/wappalyzer/${id}?hl=en`),id)
  assert.equal(storeId(`https://chrome.google.com/webstore/detail/wappalyzer/${id}`),id)
  for (const value of ['https://attacker.test/'+id,'file:///tmp/'+id,'https://chromewebstore.google.com.attacker.test/'+id,'not-an-extension']) assert.throws(() => storeId(value),/Chrome Web Store/)
})

test('ZIP installs retain their resources and reject directory traversal', t => {
  const root = directory(t), file = path.join(root,'fixture.zip')
  fs.writeFileSync(file,zip())
  const unpacked = unpackArchive(file,path.join(root,'unpacked'))
  assert.equal(manifestAt(unpacked).name,'Fixture')
  assert.equal(fs.readFileSync(resourcePath(unpacked,'safe.txt'),'utf8'),'fixture')
  const unsafe = Buffer.from(zip())
  for (let offset = 0; (offset = unsafe.indexOf('safe.txt',offset)) !== -1; offset += 8) unsafe.write('../x.txt',offset)
  fs.writeFileSync(file,unsafe)
  assert.throws(() => unpackArchive(file,path.join(root,'unsafe')),/unsafe file path/)
  assert.equal(fs.existsSync(path.join(root,'x.txt')),false)
})

test('unpacked installs copy resources and do not follow symbolic links', async t => {
  const root = directory(t), source = path.join(root,'source')
  fs.mkdirSync(source);fs.writeFileSync(path.join(source,'manifest.json'),JSON.stringify(manifest));fs.writeFileSync(path.join(source,'file.js'),'original')
  await copyDirectory(source,path.join(root,'managed'))
  fs.writeFileSync(path.join(source,'file.js'),'edited')
  assert.equal(fs.readFileSync(path.join(root,'managed','file.js'),'utf8'),'original')
  fs.symlinkSync(path.join(root,'managed'),path.join(source,'link'),'dir')
  await assert.rejects(copyDirectory(source,path.join(root,'unsafe')),/symbolic links/)
  assert.throws(() => resourcePath(source,'../managed/file.js'),/inside/)
  assert.throws(() => resourcePath(source,'link/file.js'),/outside/)
})

test('signed CRX2 files preserve the signing key and reject tampering', t => {
  const root = directory(t), {publicKey,privateKey} = generateKeyPairSync('rsa',{modulusLength:2048})
  const key = publicKey.export({format:'der',type:'spki'}), contents = zip(), signature = sign('sha1',contents,privateKey)
  const header = Buffer.alloc(16);header.write('Cr24');header.writeUInt32LE(2,4);header.writeUInt32LE(key.length,8);header.writeUInt32LE(signature.length,12)
  const buffer = Buffer.concat([header,key,signature,contents]), file = path.join(root,'fixture.crx')
  fs.writeFileSync(file,buffer)
  assert.equal(manifestAt(unpackArchive(file,path.join(root,'unpacked'))).key,key.toString('base64'))
  buffer[buffer.length-1] ^= 1;fs.writeFileSync(file,buffer)
  assert.throws(() => unpackArchive(file,path.join(root,'invalid')),/signature/)
})

test('CRX3 identity and signature are checked before extracting extension code', t => {
  const root = directory(t), {publicKey,privateKey} = generateKeyPairSync('rsa',{modulusLength:2048})
  const key = publicKey.export({format:'der',type:'spki'}), contents = zip()
  function integer(value) { const bytes=[];do { let byte=value&127;value=Math.floor(value/128);if(value)byte|=128;bytes.push(byte) } while(value);return Buffer.from(bytes) }
  function field(id,value) { return Buffer.concat([integer(id*8+2),integer(value.length),value]) }
  const signed = field(1,createHash('sha256').update(key).digest().subarray(0,16)), size = Buffer.alloc(4);size.writeUInt32LE(signed.length)
  const signature = sign('sha256',Buffer.concat([Buffer.from('CRX3 SignedData\0'),size,signed,contents]),privateKey)
  const proof = Buffer.concat([field(1,key),field(2,signature)]), metadata = Buffer.concat([field(2,proof),field(10000,signed)])
  const header = Buffer.alloc(12);header.write('Cr24');header.writeUInt32LE(3,4);header.writeUInt32LE(metadata.length,8)
  const buffer = Buffer.concat([header,metadata,contents]), file = path.join(root,'fixture.crx')
  fs.writeFileSync(file,buffer)
  assert.equal(manifestAt(unpackArchive(file,path.join(root,'unpacked'))).key,key.toString('base64'))
  const keyOffset = buffer.indexOf(key);buffer[keyOffset + key.length - 1] ^= 1;fs.writeFileSync(file,buffer)
  assert.throws(() => unpackArchive(file,path.join(root,'invalid')),/signing key/)
})
