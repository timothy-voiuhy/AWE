import { expect,test,type Page } from '@playwright/test'

async function fixture(page:Page,status='paused'){
  const options={mode:'hybrid',personas:[{name:'Anonymous'},{name:'Member',password:'original-password',headers:{Authorization:'Bearer original-token'}}],field_values:{password:'form-value'},max_requests:5000,max_seconds:1800,seeds:['https://example.test/?token=original%2fvalue']}
  let run={id:'a'.repeat(32),name:'Application fixture',status,message:'Crawl '+status,created_at:new Date().toISOString(),requests_sent:75,elapsed_seconds:12,states:48,responses:75,skipped:8,auth_recoveries:1,tasks:{queued:4,done:40,uncertain:1},options}
  let total=48
  let submitted:Record<string,unknown>|undefined,action=''
  await page.route('**/api/v1/**',route=>{
    const url=new URL(route.request().url()),path=url.pathname.replace('/api/v1',''),method=route.request().method(),reply=(json:unknown)=>route.fulfill({json})
    if(path==='/auth/setup-status')return reply({configured:true})
    if(path==='/auth/session')return reply({username:'fixture'})
    if(path==='/projects')return reply([{id:'crawl-project',name:'Fixture',target:'https://example.test'}])
    if(path==='/projects/crawl-project')return reply({id:'crawl-project',name:'Fixture',target:'https://example.test'})
    if(path.endsWith('/routing'))return reply({mode:'direct',state:'ready',scopes:{},scope_states:{}})
    if(path.endsWith('/capabilities'))return reply({browser:true,proxy_enabled:true,message:''})
    const recorder={id:'recorder',url:'https://example.test/login',width:1100,height:700,steps_count:1,image:'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jZuoAAAAASUVORK5CYII='}
    if(path.endsWith('/recorders'))return reply(recorder)
    if(path.endsWith('/recorders/recorder/command')){
      if(route.request().postDataJSON().operation==='save')return reply({name:'Recorded login',steps:[{action:'navigate',value:'https://example.test/login'},{action:'fill',selector:'#password',value:'fixture-password'}],storage_state:{cookies:[]}})
      return reply(recorder)
    }
    if(path.endsWith('/crawler/runs')){if(method==='POST'){submitted=route.request().postDataJSON();run={...run,name:String(submitted!.name),status:'running'};return reply(run)}return reply([run])}
    if(path.match(/\/(pause|resume|cancel)$/)){action=path.split('/').pop()!;run={...run,status:action==='pause'?'paused':action==='resume'?'running':'cancelled'};return reply(run)}
    if(path.match(/\/requests\/\d+$/))return reply({id:1,data:{method:'GET',url:'https://example.test/api/items',status:200,http_version:'HTTP/2',request_headers:[['accept','application/json']],headers:[['content-type','application/json']],body:btoa('{"items":[]}'),request_body:''}})
    if(path.match(/\/(states|edges|requests|tasks|events)$/)){
      const dataset=path.split('/').pop()!,offset=Number(url.searchParams.get('offset')||0)
      return reply({items:Array.from({length:20},(_,i)=>({id:offset+i+1,url:`https://example.test/page/${offset+i+1}`,persona:0,title:`State ${offset+i+1}`,method:'GET',status:200,kind:'document',source:'https://example.test',target:`https://example.test/page/${i}`,reason:i?'':'outside_scope',level:'info',message:'Application state discovered',data:{mode:'browser',start_url:'https://example.test',steps:[{action:'click',selector:'#open'}]}})),total,offset,limit:20,dataset})
    }
    return reply([])
  })
  return {submitted:()=>submitted,action:()=>action,complete:()=>{total=49;run={...run,status:'completed',message:'Crawl complete',states:49,responses:76}}}
}

test('a completed background crawl displays its final saved records',async({page})=>{
  const state=await fixture(page,'running')
  await page.goto('/projects/crawl-project/crawler')
  await expect(page.locator('.crawler-pagination')).toContainText('of 48')
  state.complete()
  await expect(page.getByRole('status')).toContainText('Crawl complete')
  await expect(page.locator('.crawler-pagination')).toContainText('of 49')
  await expect(page.getByRole('button',{name:'Pause',exact:true})).toHaveCount(0)
})

test('saved settings expose original values and export bodies are included by default',async({page})=>{
  await fixture(page)
  await page.goto('/projects/crawl-project/crawler')
  await page.getByLabel('Crawl options',{exact:true}).click()
  await expect(page.getByLabel('Include bodies in exports',{exact:true})).toBeChecked()
  await page.getByRole('button',{name:'Inspect saved settings',exact:true}).click()
  const dialog=page.getByRole('dialog',{name:'Saved crawl settings'})
  for(const value of ['original-password','Bearer original-token','form-value','token=original%2fvalue']){
    await expect(dialog.locator('pre')).toContainText(value)
  }
  await dialog.getByRole('button',{name:'Close dialog'}).click()
  await expect(dialog).not.toBeVisible()
})

test('crawl records paginate and transactions open in a dialog',async({page})=>{
  const state=await fixture(page)
  await page.goto('/projects/crawl-project/crawler')
  await expect(page.getByLabel('Crawler controls',{exact:true})).toBeVisible()
  await expect(page.getByRole('heading',{name:'Application crawler'})).toHaveCount(0)
  await expect(page.getByRole('button',{name:'https://example.test/page/1',exact:true})).toBeVisible()
  await page.getByRole('button',{name:'Next crawl records'}).click()
  await expect(page.getByRole('button',{name:'https://example.test/page/21',exact:true})).toBeVisible()
  await page.getByRole('button',{name:'Network',exact:true}).click()
  await page.getByRole('button',{name:'https://example.test/page/1',exact:true}).click()
  const dialog=page.getByRole('dialog')
  await expect(dialog.getByRole('heading',{name:'Captured crawl transaction'})).toBeVisible()
  await expect(dialog.getByRole('button',{name:'Send to Repeater'})).toBeVisible()
  await expect(dialog.getByText('HTTP/2 200',{exact:false})).toBeVisible()
  await dialog.getByRole('button',{name:'Close dialog'}).click()
  await page.getByRole('button',{name:'Resume',exact:true}).click()
  await page.getByRole('dialog').getByRole('button',{name:'Resume crawl'}).click()
  await expect.poll(state.action).toBe('resume')
  await expect(page.getByRole('button',{name:'Pause',exact:true})).toBeVisible()
})

test('new crawl validates and submits discovery, personas and API definitions',async({page})=>{
  const state=await fixture(page)
  await page.goto('/projects/crawl-project/crawler')
  await page.getByRole('button',{name:'New crawl',exact:true}).click()
  const dialog=page.getByRole('dialog')
  await dialog.getByLabel('Crawl name',{exact:true}).fill('Authenticated API crawl')
  await dialog.getByLabel('Submit forms with fresh tokens').check()
  await dialog.getByRole('button',{name:'Authentication',exact:true}).click()
  await dialog.getByLabel('Personas JSON').fill('[{"name":"Member","headers":{"Authorization":"Bearer fixture"}}]')
  await dialog.getByRole('button',{name:'API definitions',exact:true}).click()
  await dialog.getByLabel('Import definitions').setInputFiles({name:'openapi.json',mimeType:'application/json',buffer:Buffer.from('{"openapi":"3.1.0","paths":{}}')})
  await expect(dialog.getByText('openapi.json',{exact:false})).toBeVisible()
  await dialog.getByRole('button',{name:'Start crawl',exact:true}).click()
  await expect.poll(()=>state.submitted()?.name).toBe('Authenticated API crawl')
  expect(state.submitted()?.forms).toBe(true)
  expect(state.submitted()?.personas).toEqual([{name:'Member',headers:{Authorization:'Bearer fixture'}}])
  await expect(dialog).not.toBeVisible()
})

for(const viewport of [{width:1440,height:900},{width:1024,height:600},{width:390,height:844}])test(`crawl panes scroll at ${viewport.width}×${viewport.height}`,async({page})=>{
  await fixture(page);await page.setViewportSize(viewport);await page.goto('/projects/crawl-project/crawler')
  const records=page.getByLabel('Crawl records',{exact:true})
  await expect(records).toBeVisible()
  await expect(page.getByRole('button',{name:'https://example.test/page/1',exact:true})).toBeVisible()
  expect(await records.evaluate(element=>element.scrollHeight>element.clientHeight)).toBe(true)
  await records.hover();await page.mouse.wheel(0,500)
  await expect.poll(()=>records.evaluate(element=>element.scrollTop)).toBeGreaterThan(0)
  await expect(page.getByRole('button',{name:'Next crawl records'})).toBeInViewport()
  expect(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth)).toBe(true)
  if(viewport.width===1440)await page.screenshot({path:'/tmp/awe-crawler-workbench.png'})
  await page.getByRole('button',{name:'New crawl',exact:true}).click()
  const options=page.locator('.crawler-option')
  await expect(options).toHaveCount(12)
  for(const option of await options.all()){
    const input=await option.locator('input').boundingBox(),text=await option.locator('span').boundingBox()
    expect(input!.width).toBe(16)
    expect(text!.x-input!.x-input!.width).toBeGreaterThanOrEqual(8)
    expect(text!.x-input!.x-input!.width).toBeLessThanOrEqual(12)
    expect(text!.width).toBeGreaterThan(100)
  }
  if(viewport.width===1440){await page.getByLabel('Submit forms with fresh tokens').scrollIntoViewIfNeeded();await page.screenshot({path:'/tmp/awe-crawler-options.png'})}
  const scroll=page.locator('.crawler-dialog-scroll');expect(await scroll.evaluate(element=>element.scrollHeight>element.clientHeight)).toBe(true)
  await expect(page.getByRole('button',{name:'Start crawl',exact:true})).toBeInViewport()
})

test('visual login recorder supplies a replayable persona to the crawl',async({page})=>{
  const state=await fixture(page);await page.goto('/projects/crawl-project/crawler')
  await page.getByRole('button',{name:'New crawl',exact:true}).click()
  await page.getByRole('button',{name:'Authentication',exact:true}).click()
  await page.getByRole('button',{name:'Record login in browser'}).click()
  const recorder=page.locator('.crawler-recorder')
  await recorder.getByRole('button',{name:'Open login page'}).click()
  await expect(recorder.getByAltText('Login page preview; click to select a control')).toBeVisible()
  await recorder.getByLabel('Login success selector').fill('#account-menu')
  await recorder.getByRole('button',{name:'Use recorded login'}).click()
  await expect(recorder).not.toBeVisible()
  await expect(page.getByLabel('Personas JSON')).toContainText('')
  await page.getByRole('button',{name:'Start crawl',exact:true}).click()
  await expect.poll(()=>state.submitted()?.personas).toEqual([{name:'Recorded login',steps:[{action:'navigate',value:'https://example.test/login'},{action:'fill',selector:'#password',value:'fixture-password'}],storage_state:{cookies:[]},success_selector:'#account-menu'}])
})
