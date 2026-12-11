import { expect, test } from '@playwright/test'

test('attachment management protects references, handles conflicts, and closes a deleted JSON tab', async ({ page }) => {
  const project = { id: 'aaaaaaaaaaaaaaaa', name: 'Attachment fixture', target: 'https://example.test', result_count: 0, session_count: 0, active_runs: 0 }
  const attachment = { id: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', name: 'evidence.json', path: '.attachments/evidence.json', media_type: 'application/octet-stream', size: 12, created_at: '2026-12-11T00:00:00Z' }
  let deleted = false, attempts = 0, revision = 'a'.repeat(64)
  await page.route('**/api/v1/**', async route => {
    const request = route.request(), url = new URL(request.url()), path = url.pathname.replace('/api/v1', '')
    const json = (value: unknown) => route.fulfill({ json: value })
    if (path === '/auth/setup-status') return json({ configured: true })
    if (path === '/auth/session') return json({ username: 'fixture', csrf_token: 'fixture' })
    if (path === '/projects') return json([project])
    if (path === `/projects/${project.id}`) return json(project)
    if (path.endsWith('/notebook')) return json({ notes: [], folders: [], templates: [], attachments: deleted ? [] : [attachment] })
    if (path.endsWith('/metadata')) return json({ attachment, revision, references: [{ id: 'note-one', title: 'Evidence note', path: 'Research/Evidence note.md', deleted_at: null }] })
    if (path.endsWith('/json')) return json({ attachment, revision, content: '{"test":true}' })
    if (path.endsWith(`/attachments/${attachment.id}`) && request.method() === 'DELETE') {
      expect(url.searchParams.get('force')).toBe('true')
      expect(url.searchParams.get('revision')).toBe(revision)
      if (++attempts === 1) { revision = 'b'.repeat(64); return route.fulfill({ status: 409, json: { detail: 'This attachment changed. Reload its details before deleting it.' } }) }
      deleted = true
      return route.fulfill({ status: 204 })
    }
    if (path.endsWith('/scope')) return json({ entries: [], include_subdomains: true })
    return json([])
  })
  await page.goto(`/projects/${project.id}?tab=notes&attachment=${attachment.id}`)
  await expect(page.getByRole('heading', { name: 'evidence.json', exact: true })).toBeVisible({ timeout: 30_000 })
  await page.getByLabel('Notebook options', { exact: true }).click()
  await page.getByRole('button', { name: 'Manage attachments', exact: true }).click()
  const dialog = page.getByRole('dialog', { name: 'Manage attachments', exact: true })
  await dialog.getByRole('button', { name: /evidence.json/ }).click()
  await expect(dialog.getByText('Research/Evidence note.md', { exact: true })).toBeVisible()
  const remove = dialog.getByRole('button', { name: 'Delete attachment', exact: true })
  await expect(remove).toBeDisabled()
  await dialog.getByRole('checkbox').check()
  await page.screenshot({ path: '/tmp/awe-notebook-attachment-delete.png', fullPage: true })
  await remove.click()
  await expect(dialog.getByRole('alert')).toContainText('This attachment changed')
  expect(deleted).toBe(false)
  await dialog.getByRole('button', { name: 'Refresh details', exact: true }).click()
  await expect(dialog.getByRole('checkbox')).not.toBeChecked()
  await dialog.getByRole('checkbox').check()
  await expect(remove).toBeEnabled()
  await remove.click()
  await expect(dialog.getByText('No attachments in this notebook.', { exact: true })).toBeVisible()
  await expect(page).not.toHaveURL(/attachment=/)
  expect(deleted).toBe(true)
})
