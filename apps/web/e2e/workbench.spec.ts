import { expect, test } from '@playwright/test';

test('public portal routes, auth redirects, and bilingual toggle work without auth', async ({
  page,
}) => {
  await page.goto('/');
  await expect(page.getByRole('heading', { level: 1 })).toContainText(
    /Turn Daily Cyber Complaints/i,
  );
  await expect(page.getByTestId('public-officer-login')).toBeVisible();

  // Bilingual switch on public navbar
  await page.locator('header button[lang=ta]').click();
  await expect(page.locator('html')).toHaveAttribute('lang', 'ta');
  await page.locator('header button[lang=en]').click();
  await expect(page.locator('html')).toHaveAttribute('lang', 'en');

  // Public sub-routes render without authentication
  for (const [path, headingRe] of [
    ['/process', /How TRACE Works/i],
    ['/capabilities', /Intelligence Modules & Capabilities/i],
    ['/security', /Trust-Zone Architecture/i],
  ] as const) {
    await page.goto(path);
    await expect(page.getByRole('heading', { level: 1 })).toContainText(headingRe);
  }

  // Protected route redirects to /login?next=... when unauthenticated
  await page.goto('/queue');
  await expect(page).toHaveURL(/\/login\?next=%2Fqueue/);

  // Signing in returns to original next destination (/queue)
  await page.getByTestId('login-persona-supervisor').click();
  await expect(page).toHaveURL(/\/queue$/);

  // Authenticated visitor on '/' sees Open Workbench instead of Officer Login
  await page.goto('/');
  await expect(page.getByTestId('public-open-workbench')).toBeVisible();
  await expect(page.getByTestId('public-officer-login')).toHaveCount(0);
  await page.getByTestId('public-open-workbench').click();
  await expect(page).toHaveURL(/\/dashboard$/);
});

test('login page shows expired notice when ?reason=expired', async ({ page }) => {
  await page.goto('/login?reason=expired');
  await expect(page.getByTestId('session-expired-banner')).toBeVisible();
});

test('light workspace, bilingual navigation, shortcuts and mobile drawer', async ({ page }) => {
  await page.goto('/login');
  await page.getByTestId('login-persona-supervisor').click();
  await expect(page).toHaveURL(/\/dashboard$/);
  await expect(page.locator('body')).toHaveCSS('background-color', 'rgb(238, 242, 248)');
  await page.locator('button[lang=ta]').click();
  await expect(page.locator('html')).toHaveAttribute('lang', 'ta');
  await page.locator('button[lang=en]').click();
  await page.keyboard.press('Control+k');
  await expect(page.getByRole('dialog')).toBeVisible();
  await page.keyboard.press('Escape');
  await page.locator('nav a[href="/queue"]').click();
  const rows = page.locator('tbody tr[aria-selected]');
  await expect(rows.first()).toHaveAttribute('aria-selected', 'true');
  await expect(page.locator('tbody')).toContainText('[.]');
  await page.keyboard.press('j');
  await expect(rows.nth(1)).toHaveAttribute('aria-selected', 'true');
  await page.keyboard.press('k');
  await expect(rows.first()).toHaveAttribute('aria-selected', 'true');
  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(/\/indicators\//);
  await page.setViewportSize({ width: 375, height: 812 });
  await page.getByTestId('open-drawer').click();
  await expect(page.getByRole('dialog').getByRole('navigation')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await expect
    .poll(() => page.evaluate(() => document.documentElement.scrollWidth))
    .toBeLessThanOrEqual(375);
});

test('analyst cannot open governance via direct route', async ({ page }) => {
  await page.goto('/login');
  await page.getByTestId('login-persona-analyst').click();
  await expect(page.locator('nav')).toBeVisible();
  await expect(page.locator('nav a[href="/config"],nav a[href="/auditor"]')).toHaveCount(0);
  await page.goto('/config');
  await expect(page.getByText(/Access restricted/i)).toBeVisible();
});

for (const role of [
  'analyst',
  'supervisor',
  'legal_reviewer',
  'config_admin',
  'system_admin',
  'auditor',
]) {
  test('scoped navigation for ' + role, async ({ page }, testInfo) => {
    await page.setViewportSize({ width: 1440, height: 960 });
    await page.goto('/login');
    await page.getByTestId('login-persona-' + role).click();
    await expect(page.locator('nav')).toBeVisible();
    await expect(page.locator('nav a[href="/config"]')).toHaveCount(role === 'config_admin' ? 1 : 0);
    await expect(page.locator('nav a[href="/auditor"]')).toHaveCount(role === 'auditor' ? 1 : 0);
    if (role === 'supervisor') {
      await expect(page.locator('.metrics')).toBeVisible();
      await page.screenshot({ path: testInfo.outputPath('overview.png') });
      await page.setViewportSize({ width: 768, height: 1024 });
      await expect(page.getByTestId('open-drawer')).toBeVisible();
      await expect
        .poll(() => page.evaluate(() => document.documentElement.scrollWidth))
        .toBeLessThanOrEqual(768);
    }
    if (role === 'config_admin') {
      await page.locator('nav a[href="/config"]').click();
      await expect(page.getByRole('textbox', { name: 'rulesets' })).toBeVisible();
    }
  });
}
