import { test, expect, type Page } from '@playwright/test'

const project = 'aaaaaaaaaaaaaaaa'
async function fixture(page:Page, native=false) {
  const scopes:Record<string,'direct'|'tor'> = {}
  const sentScopes:string[] = []
  await page.addInitScript(({project,native})=>{
    localStorage.setItem(`awe-repeater:v1:${project}`, JSON.stringify({version:1,activeId:'one',tabs:['one','two'].map(id=>({id,name:`Request ${id}`,method:'GET',url:'https://target.test/api',headers:{},body:'',requestMode:'structured',responseMode:'raw'}))}))
    if(native) {
      const rows = ['one','two'].map(id=>({id,project_id:project,context:'default',url:'about:blank',title:`Browser ${id}`,routing_mode:'direct'}))
      window.aweDesktop = {
        invoke:async <T,>(operation:string,payload?:Record<string,unknown>)=>{
          if(operation==='list') return rows.map(row=>({...row})) as T
          if(operation==='extensions') return {context:'default',error:'',extensions:[]} as T
          if(operation==='refresh-routing') {
            const prefs = await fetch(`/api/v1/projects/${project}/routing/preferences`).then(response=>response.json())
            const row=rows.find(row=>row.id===payload?.id)
            if(row)row.routing_mode=prefs.scopes[`browser:${row.id}`]||prefs.mode
          }
          return undefined as T
        },subscribe:()=>()=>{},
      }
    }
  },{project,native})
  const tool=(key:string)=>({key,display_name:key,image:`awe/${key}:latest`,category:'custom',description:'Fixture tool',status:'installed',image_present:true,update_status:'current',is_custom:false,param_specs:[],graph_enabled:false,execution_mode:'passive'})
  await page.route('**/api/v1/**',route=>{
    const request=route.request(),url=new URL(request.url()),path=url.pathname.replace('/api/v1','')
    if(path.endsWith('/routing/preferences')) return route.fulfill({json:{mode:'direct',state:'ready',scopes,scope_states:Object.fromEntries(Object.keys(scopes).map(key=>[key,'ready'])),gateway_state:'ready',message:''}})
    if(path.endsWith('/routing')) {
      const scope=url.searchParams.get('scope')||''
      if(request.method()==='PUT') {
        const {mode}=request.postDataJSON()
        if(mode==='inherit')delete scopes[scope];else scopes[scope]=mode
      }
      return route.fulfill({json:{mode:scopes[scope]||'direct',state:'ready',message:''}})
    }
    if(path.endsWith('/repeater/send')) {
      sentScopes.push(request.headers()['x-awe-routing-scope']||'')
      return route.fulfill({json:{status_code:200,reason:'OK',headers:{},body:'{}',elapsed_ms:5,url:request.postDataJSON().url}})
    }
    const json=path==='/auth/setup-status'?{configured:true}:path==='/auth/session'?{username:'fixture'}
      :path==='/projects'?[{id:project,name:'Tor fixture'}]:path===`/projects/${project}`?{id:project,name:'Tor fixture',target:'https://target.test'}
      :path==='/docker/tools'?[tool('first'),tool('second')]:path==='/docker/images'?[{id:'first-image',tags:['awe/first:latest'],size_mb:10},{id:'second-image',tags:['awe/second:latest'],size_mb:10}]
      :path==='/docker/status'?{available:true,version:'fixture'}:path.endsWith('/scope')?{entries:[],include_subdomains:true}:[]
    return route.fulfill({json})
  })
  return {scopes,sentScopes}
}

test('Repeater request tabs keep independent routing and send their scope to the backend',async({page})=>{
  const {scopes,sentScopes}=await fixture(page)
  await page.goto(`/projects/${project}/repeater`)
  const toggle=page.getByRole('button',{name:'Tor for this Repeater tab',exact:true})
  await expect(toggle).toBeEnabled();await expect(toggle).toHaveAttribute('aria-pressed','false')
  await toggle.click();await expect(toggle).toHaveAttribute('aria-pressed','true')
  await page.getByRole('button',{name:'Send request',exact:true}).click()
  await expect.poll(()=>sentScopes.at(-1)).toBe('repeater:one')
  await page.locator('.repeater-tabs > button').nth(1).click()
  await expect(toggle).toHaveAttribute('aria-pressed','false')
  await page.getByRole('button',{name:'Send request',exact:true}).click()
  await expect.poll(()=>sentScopes.at(-1)).toBe('repeater:two')
  await page.locator('.repeater-tabs > button').nth(0).click()
  await expect(toggle).toHaveAttribute('aria-pressed','true')
  await page.reload();await expect(toggle).toHaveAttribute('aria-pressed','true')
  await toggle.click({modifiers:['Shift']});await expect(toggle).toHaveAttribute('aria-pressed','false')
  expect(scopes['repeater:one']).toBeUndefined()
})

test('GraphQL, JWT and Intruder have separate controls and GraphQL requests carry their own scope',async({page})=>{
  const {scopes,sentScopes}=await fixture(page)
  await page.goto(`/projects/${project}/graphql`)
  const graphql=page.getByRole('button',{name:'Tor for GraphQL',exact:true})
  await graphql.click();await expect(graphql).toHaveAttribute('aria-pressed','true')
  await page.getByLabel('Endpoint',{exact:true}).fill('https://target.test/graphql')
  await page.getByRole('button',{name:'▶ Send query',exact:true}).click()
  await expect.poll(()=>sentScopes.at(-1)).toBe('graphql')
  await page.goto(`/projects/${project}/jwt`)
  const jwt=page.getByRole('button',{name:'Tor for JWT',exact:true})
  await expect(jwt).toHaveAttribute('aria-pressed','false');await jwt.click();await expect(jwt).toHaveAttribute('aria-pressed','true')
  await page.goto(`/projects/${project}/intruder`)
  await expect(page.getByRole('button',{name:'Tor for Intruder',exact:true})).toHaveAttribute('aria-pressed','false')
  expect(scopes).toEqual({graphql:'tor',jwt:'tor'})
})

test('native browser tabs expose independent routing and reopen only the toggled tab',async({page})=>{
  const {scopes}=await fixture(page,true)
  await page.goto(`/projects/${project}/browser`)
  await page.getByLabel('Browser tabs',{exact:true}).selectOption('one')
  const toggle=page.getByRole('button',{name:'Tor for this browser tab',exact:true})
  await toggle.click();await expect(toggle).toHaveAttribute('aria-pressed','true')
  await page.getByLabel('Browser tabs',{exact:true}).selectOption('two')
  await expect(toggle).toHaveAttribute('aria-pressed','false')
  expect(scopes).toEqual({'browser:one':'tor'})
})

test('each Docker image has its own project routing control',async({page})=>{
  const {scopes}=await fixture(page)
  await page.goto(`/docker?tab=images&project=${project}`)
  await page.getByRole('button',{name:'custom 2',exact:true}).click()
  const first=page.getByRole('button',{name:'Tor for first',exact:true}),second=page.getByRole('button',{name:'Tor for second',exact:true})
  await expect(first).toBeEnabled();await first.click();await expect(first).toHaveAttribute('aria-pressed','true')
  await expect(second).toHaveAttribute('aria-pressed','false')
  expect(Object.keys(scopes)).toHaveLength(1)
  expect(Object.keys(scopes)[0]).toBe('docker:'+Buffer.from('docker.io/awe/first:latest').toString('base64url'))
})
