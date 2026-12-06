import { expect, test, type Page } from '@playwright/test'

const projects = ['alpha', 'beta'].map(id => ({ id, name: id, target: `https://${id}.test`, created_at: '2026-12-04T10:00:00Z' }))

async function fixture(page: Page) {
 let signedIn = true
 await page.route('**/api/v1/**', route => {
  const path = new URL(route.request().url()).pathname.replace('/api/v1', '')
  if (path === '/auth/logout') { signedIn = false; return route.fulfill({ status: 204 }) }
  if (path === '/auth/login') signedIn = true
  if (path === '/auth/session' && !signedIn) return route.fulfill({ status: 401, json: { detail: 'Sign in required' } })
  const json = path === '/auth/setup-status' ? { configured: true }
   : path === '/auth/session' || path === '/auth/login' ? { username: 'fixture', csrf_token: 'fixture' }
   : path === '/projects' ? projects : projects.find(project => path === `/projects/${project.id}`) ||
   (path === '/dashboard' ? { projects: projects.map(project => ({ ...project, active_runs: 0, result_count: 0, session_count: 0, last_activity: project.created_at })) }
    : path === '/database/overview' ? { databases: [], traffic_database: 'traffic' }
    : path === '/docker/status' ? { available: true, version: 'fixture' }
    : path.endsWith('/scope') ? { entries: [], include_subdomains: true }
    : path.endsWith('/routing') ? { mode: 'direct', state: 'ready', message: '' } : [])
  return route.fulfill({ json })
 })
}

test('project navigation survives every general page, nested settings and refresh', async ({ page }) => {
 await fixture(page)
 await page.goto('/projects/alpha/repeater')
 const workspace = page.locator('.workspace-nav')
 const repeater = workspace.getByRole('link', { name: 'Repeater', exact: true })
 await expect(repeater).toHaveAttribute('href', '/projects/alpha/repeater')
 for (const name of ['Projects', 'Proxy', 'Decoder', 'Comparer', 'Vault', 'Database', 'Docker', 'Settings']) {
  await page.locator(`.primary-nav > a[title="${name}"]`).click()
  await expect(repeater).toHaveAttribute('href', '/projects/alpha/repeater')
  await expect(repeater).not.toHaveClass('active')
  if (name === 'Projects') await expect(page.locator('.primary-nav > a[title="Projects"]')).toHaveClass('active')
 }
 await page.getByRole('link', { name: 'Workspace', exact: true }).click()
 await expect(page).toHaveURL(/\/settings\/workspace$/)
 await expect(repeater).toHaveAttribute('href', '/projects/alpha/repeater')
 await page.reload()
 await expect(repeater).toHaveAttribute('href', '/projects/alpha/repeater')
 await repeater.click()
 await expect(page).toHaveURL(/\/projects\/alpha\/repeater$/)
})

test('opening another project changes retained navigation and browser history restores its project', async ({ page }) => {
 await fixture(page)
 await page.goto('/decoder')
 await expect(page.locator('.workspace-nav')).toHaveCount(0)
 await page.goto('/projects/alpha/repeater')
 await page.locator('.primary-nav > a[title="Projects"]').click()
 await page.locator('.dashboard-project-row').filter({ hasText: 'beta' }).click()
 await expect(page.locator('.workspace-nav a[title="Repeater"]')).toHaveAttribute('href', '/projects/beta/repeater')
 await page.locator('.primary-nav > a[title="Proxy"]').click()
 await page.reload()
 await expect(page.locator('.workspace-nav a[title="Repeater"]')).toHaveAttribute('href', '/projects/beta/repeater')
 await page.goBack()
 await expect(page).toHaveURL(/\/projects\/beta$/)
 await page.goBack()
 await page.goBack()
 await expect(page).toHaveURL(/\/projects\/alpha\/repeater$/)
 await page.locator('.primary-nav > a[title="Vault"]').click()
 await expect(page.locator('.workspace-nav a[title="Repeater"]')).toHaveAttribute('href', '/projects/alpha/repeater')
})

test('signing out clears the retained project before signing back in', async ({ page }) => {
 await fixture(page)
 await page.goto('/projects/alpha/repeater')
 await expect(page.locator('.workspace-nav')).toBeVisible()
 await page.locator('.logout-button').click()
 await expect(page).toHaveURL(/\/projects$/)
 await page.getByLabel('Password', { exact: true }).fill('fixture')
 await page.getByRole('button', { name: 'Sign in', exact: true }).click()
 await expect(page.locator('.primary-nav')).toBeVisible()
 await expect(page.locator('.workspace-nav')).toHaveCount(0)
 await page.reload()
 await expect(page.locator('.primary-nav')).toBeVisible()
 await expect(page.locator('.workspace-nav')).toHaveCount(0)
})
