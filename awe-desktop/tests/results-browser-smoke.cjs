const {_electron,expect}=require('@playwright/test')
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict')

async function main(){
  const data=fs.mkdtempSync(path.join(os.tmpdir(),'awe-results-browser-'))
  let app
  try{
    const env={...process.env,AWE_EXTENSION_TEST_ROOT:data,AWE_RESULTS_BROWSER_TEST:'1'};delete env.ELECTRON_RUN_AS_NODE
    app=await _electron.launch({args:[path.join(__dirname,'extensions-fixture.cjs')],env,chromiumSandbox:true,timeout:60000})
    const page=await app.firstWindow()
    page.setDefaultTimeout(30000)
    page.on('pageerror',error=>console.error('Renderer error:',error))
    page.on('console',message=>{if(message.type()==='error')console.error('Renderer:',message.text())})
    await expect.poll(()=>app.evaluate(()=>!!global.extensionFixture)).toBe(true)
    const fixture=await app.evaluate(()=>({project:global.extensionFixture.project,origin:global.extensionFixture.origin}))
    console.log('Electron fixture ready; opening Results.')
    await page.goto(`${fixture.origin}/projects/${fixture.project}/results`)
    console.log('Results loaded; opening its target in Browser.')
    await page.getByRole('button',{name:/^Actions for /}).click()
    console.log('Context menu opened.')
    await page.getByRole('menuitem',{name:'Open in browser',exact:true}).click({noWaitAfter:true})
    console.log('Open command selected; waiting for the browser workbench.')
    await expect(page).toHaveURL(/\/browser\?session=/)
    const id=new URL(page.url()).searchParams.get('session')
    await expect(page.getByLabel('Browser tabs',{exact:true})).toHaveValue(id)
    await expect.poll(()=>app.evaluate(()=>!!global.extensionFixture.pendingImage)).toBe(true)
    const selected=await app.evaluate((_electron,id)=>{
      const {tabs,window,navigationCompleted}=global.extensionFixture,view=tabs.views.get(id)
      return {active:tabs.active,attached:!!view&&window.contentView.children.includes(view),title:view?.webContents.getTitle(),bounds:view?.getBounds(),completed:!!navigationCompleted}
    },id)
    assert.equal(selected.active,id)
    assert.equal(selected.attached,true)
    assert.ok(selected.bounds.width>0&&selected.bounds.height>0)
    assert.equal(selected.completed,false,'The native view must appear before the page finishes loading')
    await expect.poll(()=>app.evaluate((_electron,id)=>global.extensionFixture.tabs.views.get(id).webContents.getTitle(),id)).toBe('Slow browser target')
    console.log('PASS: Results opens Browser, selects the new tab and attaches the real native view while the destination is still loading.')
    await app.evaluate(()=>{const response=global.extensionFixture.pendingImage;response.setHeader('Content-Type','image/svg+xml');response.end('<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"/>')})
    await expect.poll(()=>app.evaluate(()=>global.extensionFixture.navigationCompleted)).toBe(true)
    assert.equal(await app.evaluate(()=>global.extensionFixture.tabs.rows.size),2)
    console.log('PASS: navigation completes in the foreground tab without creating a duplicate.')
  }finally{
    if(app){await app.evaluate(async()=>{const fixture=global.extensionFixture;fixture?.pendingImage?.end();await fixture?.tabs.shutdown()}).catch(()=>{});await app.close()}
    fs.rmSync(data,{recursive:true,force:true})
  }
}
main().catch(error=>{console.error(error);process.exitCode=1})
