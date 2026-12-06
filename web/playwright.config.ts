import { defineConfig, devices } from '@playwright/test'

// Runs against a real API serving the built UI (see the e2e job in CI):
//   AUTH_MODE=none go run ./cmd/api  +  psql -f web/e2e/seed.sql
export default defineConfig({
  testDir: './e2e',
  timeout: 30_000,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  use: {
    baseURL: process.env.CERBERUS_E2E_URL ?? 'http://localhost:8080',
    trace: 'retain-on-failure',
  },
  projects: [
    { name: 'chromium', use: { ...devices['Desktop Chrome'] } },
    { name: 'mobile', use: { ...devices['Pixel 7'] } },
  ],
})
