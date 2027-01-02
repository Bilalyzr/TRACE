import { test, expect } from '@playwright/test';
import { api, login, required, signIn } from './helpers';

test('DS-01 scoped bilingual dashboard and empty district', async ({ browser }) => {
  const supervisor = await browser.newPage();
  await signIn(supervisor, 'supervisor', 'en');
  for (const lang of ['en', 'ta']) {
    await supervisor.goto('/dashboard');
    await supervisor.locator('button[lang="' + lang + '"]').click();
    await expect(supervisor.locator('html')).toHaveAttribute('lang', lang);
    for (const [field, value] of Object.entries({
      'dashboard-pending-count': '1',
      'dashboard-confirmed-count': '1',
      'time-saved': '20',
      'sla-count': '50',
    })) {
      await expect(supervisor.getByTestId(field)).toHaveText(value);
    }
    expect((await api(supervisor, '/v1/metrics/kpi')).body.total_indicators).toBe(2);
    for (const key of ['B7_PENDING', 'B7_INDICATOR']) {
      const id = required(key);
      const row = supervisor.getByTestId('priority-' + id);
      await expect(row.locator('.pill').last()).toContainText(key === 'B7_PENDING' ? '—' : '85%');
      const start = Date.now();
      await row.locator('a').first().click();
      await expect(supervisor.getByTestId('section-c')).toContainText(
        lang === 'ta' ? 'புகார் எண்' : 'Complaint ID',
      );
      await expect(supervisor.getByTestId('section-c')).toContainText(
        key === 'B7_PENDING' ? 'DS-002' : 'B7-north',
      );
      console.log(`B6 ${lang} ${key} click to localized record: ${Date.now() - start} ms`);
      if (key === 'B7_INDICATOR') {
        const history = supervisor.locator('details').filter({
          hasText: lang === 'ta' ? 'மதிப்பாய்வு வரலாறு' : 'Review history',
        });
        await history.locator('summary').click();
        await expect(history.locator('article').first()).toContainText('confirmed');
        await expect(history).toContainText(
          lang === 'ta' ? 'பழைய மதிப்பாய்வு விவரங்கள் கிடைக்கவில்லை' : 'Legacy review details unavailable',
        );
      }
      await supervisor.goto('/dashboard');
    }
    await supervisor.getByRole('link', { name: /Synthetic payment change/ }).click();
    await expect(supervisor).toHaveURL(/monitoring/);
  }
  const analyst = await browser.newPage();
  await signIn(analyst, 'analyst', 'ta');
  await expect(analyst.getByTestId('dashboard-pending-count')).toHaveText('0');
  await expect(analyst.getByTestId('dashboard-confirmed-count')).toHaveText('0');
  expect((await api(analyst, '/v1/metrics/kpi')).body.total_indicators).toBe(0);
  await analyst.route('**/v1/metrics/kpi', (route) =>
    route.fulfill({ status: 503, json: { detail: 'fixture unavailable' } }),
  );
  await analyst.reload();
  await expect(analyst.getByRole('alert').first()).toBeVisible();
});

test('CF-01 publish in English and restore in Tamil with fresh authorization', async ({ page }) => {
  await signIn(page, 'config_admin', 'en');
  await page.goto('/config');
  const editor = page.getByLabel('rulesets', { exact: true });
  await expect(editor).toHaveValue(/version:/);
  const original = await editor.inputValue();
  await editor.fill(original.replace(/^version:.*$/m, 'version: ds-fixture-v2'));
  const preview = page.waitForResponse((r) => r.url().endsWith('/rulesets/dry-run') && r.request().method() === 'POST');
  await page.getByTestId('config-preview').click();
  const resultPreview = await preview;
  expect(resultPreview.ok(), await resultPreview.text()).toBeTruthy();
  for (const action of ['publish', 'rollback']) {
    if (action === 'rollback') await page.locator('button[lang="ta"]').click();
    await page
      .getByTestId(action === 'publish' ? 'config-publish' : 'config-restore')
      .first()
      .click();
    await page.getByTestId('config-confirm').click();
    const popup = page.waitForEvent('popup');
    const response = page.waitForResponse((r) => r.url().endsWith('/rulesets/' + action), {
      timeout: 90000,
    });
    await page.getByRole('dialog').getByRole('button').last().click();
    await login(await popup, 'config_admin');
    const result = await response;
    expect(result.ok(), await result.text()).toBeTruthy();
    await page.reload();
    await expect(editor).toHaveValue(action === 'publish' ? /ds-fixture-v2/ : /-rollback-/);
  }
});
