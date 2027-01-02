import { defineConfig } from '@playwright/test';

const hackathon = process.env.TRACE_HACKATHON_TEST === '1';
const baseURL = hackathon ? 'http://127.0.0.1:4197' : 'http://127.0.0.1:4187';
const issuer = process.env.VITE_OIDC_ISSUER;
if (!issuer || !new URL(issuer).pathname.endsWith('/realms/trace-b7-test'))
  throw Error('A dedicated trace-b7-test realm is required');
export default defineConfig({
  testDir: './live',
  testMatch:
    process.env.TRACE_INTAKE_LAB === '1'
      ? '**/intake.spec.ts'
      : process.env.TRACE_CA03_LAB === '1'
        ? '**/evidence.spec.ts'
        : process.env.TRACE_DASHBOARD_LAB === '1'
          ? '**/dashboard.spec.ts'
          : process.env.TRACE_GRAPH_LAB === '1'
            ? '**/graph.spec.ts'
            : process.env.TRACE_REGISTERED_LAB === '1'
              ? '**/registered.spec.ts'
              : process.env.B76_JOINED === '1'
                ? '**/b76.spec.ts'
                : '**/approval.spec.ts',
  expect: { timeout: 20000 },
  workers: 1,
  retries: 0,
  timeout: 300000,
  forbidOnly: true,
  use: {
    baseURL,
    actionTimeout: 30000,
    navigationTimeout: 45000,
    trace: 'off',
    screenshot: 'off',
    video: 'off',
  },
  webServer: hackathon ? undefined : {
    command:
      'node node_modules/vite/bin/vite.js build --mode production --outDir dist-live && node node_modules/vite/bin/vite.js preview --outDir dist-live --strictPort --host 127.0.0.1 --port 4187',
    env: { VITE_USE_MOCK_API: 'false', VITE_OIDC_ISSUER: issuer },
    url: baseURL,
    timeout: 240000,
    reuseExistingServer: false,
  },
});
