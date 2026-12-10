import { expect, test, type Page } from '@playwright/test'

async function fixture(page:Page) {
  const id='aaaaaaaaaaaaaaaaaaaaaaaa', manual='bbbbbbbbbbbbbbbbbbbbbbbb', project='sse-project'
  const event={id:'event-one',sequence:201,kind:'event',event:'update',data:'{"name":"研究者","ok":true}',last_event_id:'42',retry:500,timestamp:'2026-12-10T10:00:00Z',comments:[],raw_b64:Buffer.from('id: 42\nevent: update\ndata: {"name":"研究者","ok":true}\n\n').toString('base64'),byte_length:72,decision:'forward',truncated:false}
  const row={id,project_id:project,url:'https://example.test/events',host:'example.test',path:'/events',method:'GET',source:'proxy',status:'connected',opened_at:event.timestamp,event_count:202,last_event_id:'42',request_headers:[['Accept','text/event-stream']],response_headers:[['content-type','text/event-stream']],response_status:200,http_version:'HTTP/2'}
  const state={rows:[row],active:true,intercept:false,pending:null as null|{id:string;event:string;data:string;last_event_id:string;retry:number|null;timestamp:string},created:undefined as Record<string,unknown>|undefined,decision:undefined as Record<string,unknown>|undefined,before:[] as string[]}
  await page.context().route('**/api/v1/**',route=>{
    const request=route.request(),url=new URL(request.url()),path=url.pathname.replace('/api/v1','')
    const json=(value:unknown)=>route.fulfill({json:value})
    if(path==='/auth/setup-status')return json({configured:true})
    if(path==='/auth/session')return json({username:'fixture'})
    if(path==='/projects')return json([{id:project,name:'SSE fixture',target:'https://example.test'}])
    if(path===`/projects/${project}`)return json({id:project,name:'SSE fixture',target:'https://example.test'})
    if(path.endsWith('/scope'))return json({entries:[],include_subdomains:true})
    if(path.endsWith('/sse/connections'))return json(state.rows)
    if(path.endsWith('/sse/sessions')){
      state.created=request.postDataJSON();state.rows.push({...row,id:manual,method:String(state.created!.method),source:'manual',event_count:0});state.active=true;state.intercept=true
      state.pending={id:'cccccccccccccccccccccccc',event:'update',data:'{"value":"original"}',last_event_id:'42',retry:null,timestamp:event.timestamp}
      return route.fulfill({status:201,json:state.rows[1]})
    }
    if(path.endsWith('/events')){
      state.before.push(url.searchParams.get('before')||'')
      return json({items:url.searchParams.get('before')?[{...event,id:'older',sequence:100}]:[event,{...event,id:'heartbeat',sequence:202,kind:'comment',data:'',comments:['keepalive']}],next_before:url.searchParams.get('before')?null:201,cursor:202})
    }
    if(path.endsWith('/live'))return json({active:state.active,intercept_enabled:state.intercept,pending:state.pending})
    if(path.endsWith('/intercept')){state.intercept=request.postDataJSON().enabled;return json({ok:true})}
    if(path.endsWith('/stop')){state.active=false;return json({ok:true})}
    if(path.endsWith('/decisions')){state.decision=request.postDataJSON();state.pending=null;return json({ok:true})}
    if(path.endsWith('/export'))return route.fulfill({body:JSON.stringify(event)+'\n',contentType:'application/x-ndjson',headers:{'Content-Disposition':'attachment; filename="sse-fixture.ndjson"'}})
    if(path.includes('/sse/connections/'))return json(state.rows.find(item=>path.endsWith(item.id))||row)
    return json([])
  })
  return state
}

test('SSE history pages, parses events, filters heartbeats, exports, and stays bounded on mobile',async({page})=>{
  const state=await fixture(page)
  await page.goto('/projects/sse-project/sse')
  await page.getByRole('button',{name:/GET example.test/}).click()
  await expect(page.getByRole('button',{name:'SSE event 201',exact:true})).toBeVisible()
  await expect(page.getByRole('region',{name:'SSE event payload viewer',exact:true})).toHaveCount(0)
  await page.getByRole('button',{name:'SSE event 201',exact:true}).click()
  const viewer=page.getByRole('region',{name:'SSE event payload viewer',exact:true})
  await expect(viewer.getByRole('button',{name:'Pretty',exact:true})).toHaveAttribute('aria-pressed','true')
  await expect(viewer.locator('.cm-content')).toContainText('研究者')
  await page.screenshot({path:'/tmp/awe-sse-workbench.png',fullPage:true})
  await page.getByRole('button',{name:'Raw SSE',exact:true}).click()
  await expect(viewer.locator('.cm-content')).toContainText('id: 42')
  await page.getByLabel('Heartbeats & controls',{exact:true}).check()
  await expect(page.getByRole('button',{name:'SSE event 202',exact:true})).toBeVisible()
  await page.getByLabel('Filter SSE events',{exact:true}).fill('keepalive')
  await expect(page.getByRole('button',{name:'SSE event 201',exact:true})).toHaveCount(0)
  await page.getByLabel('Filter SSE events',{exact:true}).clear()
  await page.getByRole('button',{name:'Older events',exact:true}).click()
  await expect(page.getByRole('button',{name:'SSE event 100',exact:true})).toBeVisible()
  expect(state.before).toContain('201')
  await page.getByRole('button',{name:'Latest events',exact:true}).click()
  await expect(page.getByRole('button',{name:'SSE event 201',exact:true})).toBeVisible()
  await expect(page.getByRole('link',{name:'Export NDJSON',exact:true})).toHaveAttribute('href','/api/v1/projects/sse-project/sse/connections/aaaaaaaaaaaaaaaaaaaaaaaa/export')
  await expect(page.getByRole('link',{name:'Export NDJSON',exact:true})).toHaveAttribute('download','')
  await page.setViewportSize({width:390,height:844})
  expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true)
})

test('SSE live POST supports resume, reconnect, event edits and explicit stop',async({page})=>{
  const state=await fixture(page)
  await page.goto('/projects/sse-project/sse')
  await page.getByLabel('SSE URL',{exact:true}).fill('https://example.test/events')
  await page.getByLabel('SSE request method',{exact:true}).selectOption('POST')
  await page.getByLabel('Last-Event-ID',{exact:true}).fill('41')
  await page.getByLabel('Auto reconnect',{exact:true}).check()
  await page.getByLabel('Intercept from first event',{exact:true}).check()
  await page.getByRole('button',{name:'Connect stream',exact:true}).click()
  await expect(page.getByRole('region',{name:'Paused SSE event',exact:true})).toBeVisible()
  expect(state.created).toMatchObject({method:'POST',url:'https://example.test/events',last_event_id:'41',auto_reconnect:true,intercept_events:true,verify_tls:true})
  const pending=page.getByRole('region',{name:'Paused SSE event',exact:true})
  await pending.getByLabel('Event ID',{exact:true}).fill('43')
  const data=pending.getByRole('region',{name:'Paused SSE data viewer',exact:true})
  await data.getByRole('button',{name:'Raw',exact:true}).click()
  const editor=data.getByRole('textbox',{name:'Paused SSE data',exact:true})
  await editor.click();await editor.press('ControlOrMeta+a');await page.keyboard.insertText('{"value":"edited"}')
  await pending.getByRole('button',{name:'Forward edited',exact:true}).click()
  await expect.poll(()=>state.decision).toMatchObject({decision:'forward',data:'{"value":"edited"}',event_id:'43'})
  await expect(pending).toHaveCount(0)
  await page.getByRole('button',{name:'Release event interception',exact:true}).click()
  await expect.poll(()=>state.intercept).toBe(false)
  await page.getByRole('button',{name:'Stop stream',exact:true}).click()
  await expect.poll(()=>state.active).toBe(false)
  await expect(page.getByRole('button',{name:'Stop stream',exact:true})).toBeDisabled()
})
