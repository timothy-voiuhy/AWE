const { _electron, expect }=require('@playwright/test')
const fs=require('node:fs/promises'),path=require('node:path'),os=require('node:os'),assert=require('node:assert/strict')
async function main(){
 const data=await fs.mkdtemp(path.join(os.tmpdir(),'awe-comparer-native-'));let app
 async function launch(){const env={...process.env,AWE_COMPARER_TEST_ROOT:data};delete env.ELECTRON_RUN_AS_NODE;app=await _electron.launch({args:[path.join(__dirname,'decoder-fixture.cjs')],env,chromiumSandbox:true,timeout:60000});const page=await app.firstWindow();await page.getByLabel('Original input',{exact:true}).waitFor();return page}
 try{
  let page=await launch(),firstOrigin=new URL(page.url()).origin
  await page.getByLabel('Original input',{exact:true}).fill('one\ntwo\nend\n');await page.getByLabel('Modified input',{exact:true}).fill('one\ninserted\ntwo\nend\n')
  await expect(page.getByText('1 added · 0 removed · 0 modified lines · 1 change groups')).toBeVisible()
  await expect(page.getByRole('status').filter({hasText:'Saved locally'})).toBeVisible();await app.close();app=null
  page=await launch();assert.notEqual(new URL(page.url()).origin,firstOrigin)
  await expect(page.getByLabel('Original input',{exact:true})).toHaveValue('one\ntwo\nend\n');await expect(page.getByLabel('Modified input',{exact:true})).toHaveValue('one\ninserted\ntwo\nend\n')
  await page.getByLabel('Modified input',{exact:true}).fill('last edit');await app.close();app=null
  const {ComparerWorkspaces}=require('../src/comparer-workspaces.cjs'),saved=await new ComparerWorkspaces(path.join(data,'comparer-workspaces')).get('awe-comparer:v1:global');assert.equal(saved.comparisons[0].right.value,'last edit')
  console.log('Native Comparer restart, changing origin, exact input persistence and immediate-close flush passed.')
 }finally{await app?.close();await fs.rm(data,{recursive:true,force:true})}
}
main().catch(error=>{console.error(error);process.exitCode=1})
