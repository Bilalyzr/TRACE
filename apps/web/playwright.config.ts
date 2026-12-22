import { defineConfig, devices } from '@playwright/test';

const port = process.env.TRACE_REUSE_DEV === '1' && !process.env.CI ? 5173 : 4173;
const baseURL = 'http://127.0.0.1:' + port;

export default defineConfig({
  testDir: './e2e',
  timeout: 45_000,
  expect: {
    timeout: 10_000,
  },
  fullyParallel: false,
  retries: 0,
  reporter: [['list']],
  use: {
    baseURL,
    trace: 'on-first-retry',
    headless: true,
  },
  projects: [
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'] },
    },
  ],
  webServer: {
    command: 'node node_modules/vite/bin/vite.js --mode demo --strictPort --host 127.0.0.1 --port ' + port,
    url: baseURL,
    reuseExistingServer: port === 5173,
    timeout: 150_000,
  },
});
