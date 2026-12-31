import { expect, test } from '@playwright/test';

test('DS-01: dashboard KPI ledger and priority review render without overflow', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 960 });
  await page.goto('/login');
  await page.getByTestId('login-persona-supervisor').click();
  await expect(page).toHaveURL(/\/dashboard$/);

  await expect(page.locator('.metrics')).toBeVisible();
  await expect(page.getByText(/Priority review/i)).toBeVisible();
  await expect(page.getByText(/Open alerts/i)).toBeVisible();

  await page.setViewportSize({ width: 375, height: 812 });
  await expect
    .poll(() => page.evaluate(() => document.documentElement.scrollWidth))
    .toBeLessThanOrEqual(375);
});

test('RV-01 & Section C / B(h): workbench displays all payment rows, AI split & saves review', async ({
  page,
}) => {
  await page.goto('/login');
  await page.getByTestId('login-persona-supervisor').click();
  await page.goto('/indicators/ind-apex-a');

  await expect(page.getByText(/Website Type \(AI\)/i)).toBeVisible();
  await expect(page.getByText(/Fraud Type \(AI\)/i)).toBeVisible();
  await expect(page.getByText(/Applicable Criteria/i)).toBeVisible();
  await expect(page.getByText(/Weighted Score/i)).toBeVisible();
  await expect(page.locator('.micro-label').filter({ hasText: /Recommended Action/i })).toBeVisible();

  // Open FRD-B(h) payment risk table and verify all 11 rows are rendered
  await page.getByRole('tab', { name: /FRD-B\(h\) Payment Risk Table/i }).click();
  for (const label of [
    /Payment Modes/i,
    /Payment Gateway Status/i,
    /Gateways/i,
    /Gateway \/ Checkout Domain/i,
    /Beneficiary Information/i,
    /Anonymous Transfer/i,
    /Illegal \/ Unauthorised Gateway/i,
    /Suspicious Payment Indicator/i,
    /UPI \/ VPA \/ Crypto/i,
    /Red Flags Breakdown/i,
    /Payment Risk %/i,
  ]) {
    await expect(page.getByRole('cell', { name: label }).first()).toBeVisible();
  }

  // Submit human verification with disposition category and remarks
  await page.getByTestId('verify-decision-select').selectOption('confirmed');
  await page.getByTestId('verify-remarks-input').fill('Verified all B(h) fields and QR evidence.');
  await page.getByTestId('submit-verification-btn').click();
  await expect(page.getByTestId('verification-saved-banner')).toBeVisible();
});

test('Graph Explorer shows non-ownership legal disclaimer', async ({ page }) => {
  await page.goto('/login');
  await page.getByTestId('login-persona-supervisor').click();
  await page.goto('/graph');
  await expect(page.getByTestId('graph-disclaimer')).toContainText(/never assumed legal ownership/i);
});

test('CF-01: config admin exposes all 9 configuration sections', async ({ page }) => {
  await page.goto('/login');
  await page.getByTestId('login-persona-config_admin').click();
  await page.goto('/config');

  for (const label of [
    'YAML Ruleset',
    'Notice Templates',
    'Threat-Intel Connectors',
    'Whitelist Conflict',
    'PSP Handles',
    'Fraud Categories',
    'Weights & Thresholds',
    'Brand Watchlist',
    'Monitoring Tiers',
  ]) {
    const btn = page.getByRole('button', { name: label });
    await expect(btn).toBeVisible();
    await btn.click();
    await expect(btn).toHaveAttribute('aria-pressed', 'true');
  }
});
