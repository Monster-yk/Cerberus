import { expect, test } from '@playwright/test'

// README screenshots. Runs only with SCREENSHOTS=1 against a stack seeded
// with e2e/demo-seed.sql; see .github/workflows/screenshots.yml.
const out = '../docs/assets/screenshots'

test.skip(!process.env.SCREENSHOTS, 'set SCREENSHOTS=1 to capture README images')
test.use({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 })

const pages: [name: string, path: string, ready: string][] = [
  ['dashboard', '/', 'Open critical'],
  ['findings', '/findings', 'SQL injection via string concatenation'],
  ['repositories', '/repositories', 'acme/payments-api'],
  ['scans', '/scans', 'acme/payments-api'],
  ['risk', '/risk', 'acme/payments-api'],
  ['policies', '/policies', 'Polic'],
]

for (const scheme of ['light', 'dark'] as const) {
  test.describe(scheme, () => {
    test.use({ colorScheme: scheme })

    for (const [name, path, ready] of pages) {
      test(name, async ({ page }) => {
        await page.goto(path)
        await expect(page.getByText(ready).first()).toBeVisible()
        await page.waitForLoadState('networkidle')
        await page.screenshot({ path: `${out}/${name}-${scheme}.png` })
      })
    }

    test('finding-trace', async ({ page }) => {
      await page.goto('/findings')
      await page.getByRole('link', { name: 'SQL injection via string concatenation' }).click()
      await expect(page.getByText('db.query(sql)').first()).toBeVisible()
      await page.waitForLoadState('networkidle')
      await page.screenshot({ path: `${out}/finding-trace-${scheme}.png`, fullPage: true })
    })
  })
}
