import { expect, test } from '@playwright/test'

// The stack runs with AUTH_MODE=none, so the session is the dev owner. The
// GitHub login round trip is covered by Go tests against a fake GitHub.

test('overview shows KPIs from real SQL', async ({ page }) => {
  await page.goto('/')
  await expect(page.getByText('Open critical')).toBeVisible()
  await expect(page.getByText('1 of 1 repositories scanned')).toBeVisible()
})

test('findings can be filtered and triaged, and the change persists', async ({ page }) => {
  await page.goto('/findings')
  await expect(page.getByRole('link', { name: 'AWS access key' })).toBeVisible()

  await page.getByRole('button', { name: 'high', exact: true }).click()
  await expect(page).toHaveURL(/severity=high/)
  await expect(page.getByRole('link', { name: 'AWS access key' })).toBeHidden()

  await page.getByRole('link', { name: 'GitHub token' }).click()
  await page.getByLabel('Status').selectOption('false_positive')
  await page.getByLabel('Comment').fill('test credential')
  await page.getByRole('button', { name: 'Save' }).click()
  await expect(page.getByText('test credential')).toBeVisible() // timeline

  await page.reload()
  await expect(page.getByLabel('Status')).toHaveValue('false_positive')
})

test('attacker-controlled text renders inertly', async ({ page }) => {
  let dialog = false
  page.on('dialog', async (d) => {
    dialog = true
    await d.dismiss()
  })
  await page.goto('/findings?status=open')
  await page.getByRole('link', { name: '<script>alert(1)</script>' }).click()
  await expect(page.getByText('<img src=x onerror=alert(1)>')).toBeVisible()
  expect(dialog).toBe(false)
})

test('security headers are set', async ({ request }) => {
  const res = await request.get('/')
  const h = res.headers()
  expect(h['content-security-policy']).toContain("script-src 'self'")
  expect(h['x-content-type-options']).toBe('nosniff')
  expect(h['x-frame-options']).toBe('DENY')
})

test('a cross-site style POST without the CSRF header is refused', async ({ request }) => {
  // With AUTH_MODE=none there is no cookie; this checks the logout guard,
  // which applies the same header rule.
  const res = await request.post('/auth/logout', { failOnStatusCode: false })
  expect([403, 404]).toContain(res.status())
})
