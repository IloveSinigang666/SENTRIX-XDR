import { defineConfig, devices } from '@playwright/test'

/* Temporary config: mock-based specs only (no lab API / Postgres needed).
   Used when Docker Desktop is stopped; delete after use. */
export default defineConfig({
  testDir: './tests',
  // live-api.spec.ts needs the Postgres-backed lab backend (docker compose);
  // the other specs exercise the mock demo mode that ships with the build.
  testIgnore: /live-api\.spec\.ts/,
  timeout: 180_000,
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [['list']],
  use: {
    baseURL: 'http://127.0.0.1:4173',
    viewport: { width: 1440, height: 900 },
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  webServer: [
    {
      command: 'npm run preview',
      url: 'http://127.0.0.1:4173',
      reuseExistingServer: true,
      timeout: 120_000,
    },
  ],
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
})
