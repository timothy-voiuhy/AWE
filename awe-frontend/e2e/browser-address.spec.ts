import { test, expect, type Page } from '@playwright/test'

async function fixture(page: Page, native: boolean) {
  if (native) await page.addInitScript(() => {
    const rows = [{ id: 'tab', project_id: 'address-project', context: 'default', url: 'https://example.test/start', title: 'Fixture', active: true }]
    const listeners = new Set<(value: unknown) => void>()
    const emit = () => listeners.forEach(listener => listener(rows.map(row => ({ ...row }))))
    window.addEventListener('fixture-browser-update', () => { rows[0].url = 'https://example.test/redirected'; emit() })
    window.aweDesktop = {
      invoke: async <T,>(operation: string, payload?: Record<string, unknown>) => {
        if (operation === 'list') return rows.map(row => ({ ...row })) as T
        if (operation === 'navigate') {
          localStorage.setItem('address-navigation', String(payload?.url))
          rows[0].url = String(payload?.url); emit()
          return { ...rows[0] } as T
        }
        if (operation === 'extensions') return { extensions: [], context: 'default', error: '' } as T
        return undefined as T
      },
      subscribe: listener => { listeners.add(listener); return () => { listeners.delete(listener) } },
    }
  })
  const session = { id: 'tab', project_id: 'address-project', url: 'https://example.test/start', title: 'Fixture', viewport_width: 1280, viewport_height: 800 }
  const navigations: string[] = []
  await page.route('**/api/v1/**', route => {
    const path = new URL(route.request().url()).pathname
    const reply = (json: unknown) => route.fulfill({ json })
    if (path.endsWith('/auth/setup-status')) return reply({ configured: true })
    if (path.endsWith('/auth/session')) return reply({ username: 'fixture' })
    if (path.endsWith('/browser/sessions/tab/navigate')) {
      const url = route.request().postDataJSON().url; navigations.push(url); session.url = url
      return reply(session)
    }
    if (path.endsWith('/browser/sessions')) return reply([session])
    return reply([])
  })
  await page.goto('/projects/address-project/browser?session=tab')
  await expect(page.getByRole('textbox', { name: 'Browser address' })).toBeEnabled()
  return async () => native ? page.evaluate(() => localStorage.getItem('address-navigation')) : navigations.at(-1)
}

for (const native of [true, false]) {
  test(`${native ? 'desktop' : 'remote'} address bar opens addresses and Google searches`, async ({ page }) => {
    const lastNavigation = await fixture(page, native)
    const input = page.getByRole('textbox', { name: 'Browser address' })
    await expect(input).toHaveAttribute('placeholder', 'Search Google or type a URL')
    for (const [text, expected] of [
      ['cats', 'https://www.google.com/search?q=cats'],
      ['how does HTTP/3 work?', 'https://www.google.com/search?q=how+does+HTTP%2F3+work%3F'],
      ['site:example.com C++ & Rust', 'https://www.google.com/search?q=site%3Aexample.com+C%2B%2B+%26+Rust'],
      ['example.com/path', 'https://example.com/path'],
      ['localhost:443/test', 'http://localhost:443/test'],
      ['[::1]:8080/test', 'http://[::1]:8080/test'],
    ]) {
      await input.fill(text); await input.press('Enter')
      await expect.poll(lastNavigation).toBe(expected)
      await expect(input).toHaveValue(expected)
    }
    await input.fill('javascript:alert(1)'); await input.press('Enter')
    await expect(page.getByRole('alert')).toContainText('HTTP or HTTPS')
    expect(await lastNavigation()).toBe('http://[::1]:8080/test')
  })
}

test('address selection, shortcuts, Escape, and background updates preserve editing', async ({ page }) => {
  await fixture(page, true)
  const input = page.getByRole('textbox', { name: 'Browser address' })
  await expect(input).toHaveValue('https://example.test/start')
  await page.getByRole('button', { name: 'Open new tab', exact: true }).focus()
  await input.click()
  expect(await input.evaluate(element => [element.selectionStart, element.selectionEnd])).toEqual([0, 'https://example.test/start'.length])
  await input.fill('unfinished search words')
  await page.evaluate(() => window.dispatchEvent(new Event('fixture-browser-update')))
  await expect(input).toHaveValue('unfinished search words')
  await input.press('Escape')
  await expect(input).toHaveValue('https://example.test/redirected')
  await expect(input).not.toBeFocused()
  await page.keyboard.press('Control+l')
  await expect(input).toBeFocused()
  expect(await input.evaluate(element => [element.selectionStart, element.selectionEnd])).toEqual([0, 'https://example.test/redirected'.length])
  await input.press('Escape')
  await page.keyboard.press('Alt+d')
  await expect(input).toBeFocused()
})
